//! DNS resolution, callbacks and wire values. The bindings also accept unlisted numeric codes.
//! See the [IANA DNS registry](https://www.iana.org/assignments/dns-parameters/).

use crate::{
    engine,
    network::{dispatch, until_cancelled},
    types::{self, EngineError, Resolver},
};
use futures_util::stream::{self, Stream};
use std::{net::IpAddr, ops::Deref};

type Result<T> = std::result::Result<T, EngineError>;

/// Response codes for [`DnsQuery::reply`](crate::engine::DnsQueryHandle::reply).
pub mod rcode {
    pub const NOERROR: u16 = 0;
    pub const FORMERR: u16 = 1;
    pub const SERVFAIL: u16 = 2;
    pub const NXDOMAIN: u16 = 3;
    pub const NOTIMP: u16 = 4;
    pub const REFUSED: u16 = 5;
}

/// Query types for [`DnsQuery::new`] and `Question::record_type`.
pub mod record_type {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const ANY: u16 = 255;
}

/// Query classes for `Question::dns_class`.
pub mod class {
    pub const IN: u16 = 1;
    pub const CH: u16 = 3;
    pub const HS: u16 = 4;
    pub const ANY: u16 = 255;
}

/// A DNS question paired with a handle to the complete message on the host.
pub struct DnsQuery(engine::DnsQuery);

impl Deref for DnsQuery {
    type Target = engine::DnsQueryHandle;

    fn deref(&self) -> &Self::Target {
        &self.0.handle
    }
}

impl DnsQuery {
    pub fn new(name: &str, record_type: u16) -> Result<Self> {
        engine::new_query(name, record_type).map(Self)
    }

    /// Borrow the question delivered with the query, including the final dot on the name.
    pub fn question(&self) -> &engine::Question {
        &self.0.question
    }

    /// Build a reply with the addresses applicable to this question.
    pub fn reply_ips(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
        ttl: u32,
    ) -> Result<engine::DnsResponse> {
        let ips: Vec<_> = ips.into_iter().map(Into::into).collect();
        self.addresses(&ips, ttl)
    }
}

pub fn dns_handler(
    callback: impl AsyncFn(DnsQuery) -> Result<Option<engine::DnsResponse>> + 'static,
) -> Result<types::DnsHandler> {
    let registration = engine::register_dns_handler()?;
    dispatch(
        registration.requests,
        async move |engine::DnsCall { query, request }| {
            if let Some(result) =
                until_cancelled(callback(DnsQuery(query)), || request.cancelled()).await
            {
                engine::finish_dns(request, result);
            }
        },
    );
    Ok(registration.handle)
}

pub fn resolver(
    callback: impl AsyncFn(String, &engine::Lookup) -> Result<()> + 'static,
) -> Result<types::Resolver> {
    let registration = engine::register_resolver()?;
    dispatch(
        registration.requests,
        async move |engine::ResolveRequest { host, request }| {
            if let Some(Err(e)) =
                until_cancelled(callback(host, &request), || request.cancelled()).await
            {
                // Resolution events carry a diagnostic, not a debug representation
                // of a guest binding. Preserve the message across nested resolvers.
                let message = match e {
                    EngineError::Io(types::IoError { message, .. })
                    | EngineError::Other(message)
                    | EngineError::Closed(message)
                    | EngineError::InvalidConfig(message)
                    | EngineError::NotFound(message) => message,
                    EngineError::NotAccepted => "connection not accepted".into(),
                };
                let _ = request.send_error(message).await;
            }
        },
    );
    Ok(registration.handle)
}

impl types::DnsClient {
    /// Create a resolver that uses this client and its cache.
    pub fn resolver(&self) -> Result<Resolver> {
        engine::create_resolver(self)
    }

    /// Exchange one DNS message without consuming the query.
    pub async fn exchange(&self, query: &DnsQuery) -> Result<engine::DnsResponse> {
        engine::exchange_dns(self, query).await
    }
}

impl Resolver {
    /// Collect unique addresses in the engine's Happy Eyeballs order.
    /// A failed family does not discard successful answers. An empty lookup
    /// returns the first resolution failure or a no-addresses I/O error.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let ips = engine::resolve_host(self, host.to_owned()).await?;
        Ok(ips.into_iter().map(IpAddr::from).collect())
    }

    /// Yield batches in arrival order. A failure can be followed by more
    /// answers. The stream owns the lookup and cancels it when dropped.
    ///
    /// ```no_run
    /// # async fn example(resolver: &plumbd_policy_sdk::Resolver, host: &str)
    /// #     -> Result<(), plumbd_policy_sdk::EngineError> {
    /// use futures_util::StreamExt;
    /// use std::pin::pin;
    ///
    /// let mut batches = pin!(resolver.resolve_stream(host)?);
    /// while let Some(batch) = batches.next().await {
    ///     match batch {
    ///         Ok(ips) => println!("{ips:?}"),
    ///         Err(err) => eprintln!("{err:?}"),
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn resolve_stream(
        &self,
        host: &str,
    ) -> Result<impl Stream<Item = Result<Vec<IpAddr>>> + use<>> {
        let lookup = engine::resolve(self, host)?;
        Ok(stream::unfold(lookup, |lookup| async move {
            let batch = match lookup.next().await? {
                engine::ResolveEvent::Addresses(ips) => {
                    Ok(ips.into_iter().map(IpAddr::from).collect())
                }
                engine::ResolveEvent::Error(message) => Err(EngineError::Io(types::IoError {
                    kind: types::IoErrorKind::Dns,
                    message,
                })),
            };
            Some((batch, lookup))
        }))
    }
}

impl engine::Lookup {
    /// Report a failure without closing the lookup.
    pub async fn send_error(&self, message: impl Into<String>) -> Result<()> {
        self.emit(engine::ResolveEvent::Error(message.into())).await
    }

    /// Emit one batch from a custom resolver.
    pub async fn send_addresses(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<()> {
        self.emit(engine::ResolveEvent::Addresses(
            ips.into_iter().map(Into::into).collect(),
        ))
        .await
    }
}
