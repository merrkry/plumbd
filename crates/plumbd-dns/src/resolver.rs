//! Hostname resolution over a DNS message client.

use crate::{DnsClient, DnsError, Result};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use plumbd_core::{ConnectionPool, Context, ResolveStream, Resolver};
use std::{net::IpAddr, sync::Arc};

#[derive(Clone)]
pub struct DnsResolver(pub(crate) DnsClient);

impl DnsResolver {
    async fn query_family(
        &self,
        ctx: &Context,
        fqdn: Name,
        rtype: RecordType,
    ) -> Result<Vec<IpAddr>> {
        let msg = self
            .0
            .exchange_message(ctx, build_query(fqdn, rtype))
            .await?;
        if msg.metadata.truncation {
            return Err(DnsError::Protocol(
                "DNS response was truncated and TCP fallback is unavailable".into(),
            ));
        }
        if msg.metadata.response_code != ResponseCode::NoError {
            return Err(DnsError::Protocol(format!(
                "DNS {rtype} query failed with rcode {}",
                msg.metadata.response_code
            )));
        }
        Ok(msg
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(v4) => Some(IpAddr::V4(v4.0)),
                RData::AAAA(v6) => Some(IpAddr::V6(v6.0)),
                _ => None,
            })
            .collect())
    }
}

impl Resolver for DnsResolver {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        Some(Arc::new(self.0.clone()))
    }

    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ResolveStream::from_ips(vec![ip]);
        }
        let fqdn = match parse_fqdn(host) {
            Ok(name) => name,
            Err(err) => return ResolveStream::from_error(err.to_string()),
        };

        let (query_ctx, tx, stream) = ResolveStream::scoped_channel(ctx, 4);
        for rtype in [RecordType::AAAA, RecordType::A] {
            let client = self.clone();
            let task_ctx = query_ctx.clone();
            let fqdn = fqdn.clone();
            let tx = tx.clone();
            let _ = query_ctx.spawn(async move {
                match client.query_family(&task_ctx, fqdn, rtype).await {
                    Ok(ips) => {
                        let _ = tx.send_addresses(ips).await;
                    }
                    Err(err) => {
                        let _ = tx.send_error(err.to_string()).await;
                    }
                }
            });
        }
        stream
    }
}

fn parse_fqdn(host: &str) -> Result<Name> {
    let mut fqdn = Name::from_utf8(host)
        .map_err(|err| DnsError::InvalidConfig(format!("invalid domain '{host}': {err}")))?;
    fqdn.set_fqdn(true);
    Ok(fqdn)
}

fn build_query(name: Name, rtype: RecordType) -> Message {
    let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, rtype));
    msg
}
