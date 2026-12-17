use crate::{
    PolicyState,
    bindings::{
        borrow_handle, dns_client_config_from_wit, endpoint_from_wit, interface_id_from_wit,
        map_engine_error, outbound_config_from_wit, prefix_from_wit, protocol_from_wit,
        session_event_to_wit, session_id_from_wit, session_snapshot_to_wit, socket_hints_from_wit,
        tun_from_wit, types, wit_engine,
    },
    dispatch,
    dns::{DnsRequest, Query, Response},
    http_transport,
    io::{HostTcpIo, HostUdpIo},
    network::{self, DialRequest, Peer, Resolution, Stored, StoredTcp, StoredUdp},
    socket::{HostTcpListener, HostUdpSocket, Source},
    wireguard::WireGuard,
};
use plumbd_core::{
    ConnMeta, Context, CoreError, Endpoint, Resolver, ShutdownOutcome, TcpConn, UdpConn,
};
use plumbd_engine::{
    Attached, DnsClientHandle, Forward, Handler, Handlers, Inbound, IpAction, IpInterface, IpStack,
    IpStackBuilder, Origin, Outbound, ResolverHandle, Route, RouteTable, Routing, Rule, Server,
    TableId, TcpSocket, TcpUdpSockets,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc};
use wasmtime::component::{Access, Accessor, HasSelf, Resource, StreamReader};
use wasmtime_wasi_http::p3::{
    Request as WasiRequest, Response as WasiResponse, bindings::http::types::ErrorCode,
};

const SESSION_EVENT_BUFFER: usize = 256;

impl types::Host for PolicyState {}

macro_rules! host_handle {
    ($host:ident, $store:ident, $native:ty $(, $id:ty)? $(; $method:item)* $(=> $store_method:item)*) => {
        impl types::$host for PolicyState {
            $($method)*
            fn drop(&mut self, resource: Resource<$native>) -> wasmtime::Result<()> {
                drop(self.table.delete(resource)?);
                Ok(())
            }

            $(
                fn id(&mut self, resource: Resource<$native>) -> wasmtime::Result<$id> {
                    Ok(self.table.get(&resource)?.id().into())
                }
            )?

            fn duplicate(
                &mut self,
                resource: Resource<$native>,
            ) -> wasmtime::Result<Resource<$native>> {
                let handle = self.table.get(&resource)?.clone();
                Ok(self.table.push(handle)?)
            }
        }

        impl types::$store<PolicyState> for HasSelf<PolicyState> {
            $($store_method)*
            async fn drain(
                accessor: &Accessor<PolicyState, Self>,
                resource: Resource<$native>,
                timeout_ms: Option<u64>,
            ) -> wasmtime::Result<bool> {
                let handle =
                    accessor.with(|mut store| store.get().table.get(&resource).cloned())?;
                Ok(handle.drain(timeout_ms.map(Duration::from_millis)).await
                    == ShutdownOutcome::Drained)
            }

            async fn abort(
                accessor: &Accessor<PolicyState, Self>,
                resource: Resource<$native>,
            ) -> wasmtime::Result<()> {
                let handle =
                    accessor.with(|mut store| store.get().table.get(&resource).cloned())?;
                handle.abort().await;
                Ok(())
            }
        }
    };
}

host_handle!(
    HostInbound,
    HostInboundWithStore,
    plumbd_engine::Inbound,
    types::InboundId;
    fn local_address(&mut self, inbound: Resource<Inbound>) -> Result<types::SocketAddress, types::EngineError> {
        borrow_handle(&self.table, &inbound)?.local_addr().map(Into::into).map_err(map_engine_error)
    }
);

impl types::HostIpInterface for PolicyState {
    fn name(&mut self, resource: Resource<IpInterface>) -> wasmtime::Result<String> {
        Ok(self.table.get(&resource)?.name().to_owned())
    }

    fn drop(&mut self, resource: Resource<IpInterface>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl types::HostAttachedInterface for PolicyState {
    fn duplicate(&mut self, resource: Resource<Attached>) -> wasmtime::Result<Resource<Attached>> {
        let link = self.table.get(&resource)?.clone();
        Ok(self.table.push(link)?)
    }

    fn id(&mut self, resource: Resource<Attached>) -> wasmtime::Result<types::InterfaceId> {
        Ok(self.table.get(&resource)?.id().into())
    }

    fn outbound(
        &mut self,
        resource: Resource<Attached>,
    ) -> Result<Resource<Outbound>, types::EngineError> {
        let outbound = self.get(&resource)?.outbound().map_err(map_engine_error)?;
        self.push(outbound)
    }

    fn drop(&mut self, resource: Resource<Attached>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl types::HostIpStackBuilder for PolicyState {
    fn attach_interface(
        &mut self,
        builder: Resource<IpStackBuilder>,
        link: Resource<IpInterface>,
    ) -> Result<Resource<Attached>, types::EngineError> {
        let link = self.take(link)?;
        let attached = self
            .get_mut(&builder)?
            .attach(link)
            .map_err(map_engine_error)?;
        self.push(attached)
    }

    fn attach_wireguard(
        &mut self,
        builder: Resource<IpStackBuilder>,
        link: Resource<WireGuard>,
    ) -> Result<types::AttachedWireguard, types::EngineError> {
        let device = self.take(link)?;
        // Check both result slots before irreversibly moving I/O into the builder.
        self.ensure_table_capacity(2)?;
        let link = self
            .get_mut(&builder)?
            .attach(device.link)
            .map_err(map_engine_error)?;
        let (link, control) = self.push_pair(link, device.control)?;
        Ok(types::AttachedWireguard { link, control })
    }

    fn drop(&mut self, resource: Resource<IpStackBuilder>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

host_handle!(
    HostIpStack,
    HostIpStackWithStore,
    IpStack,
    types::IpStackId;
    fn outbound(&mut self, stack: Resource<IpStack>) -> Result<Resource<Outbound>, types::EngineError> {
        let outbound = borrow_handle(&self.table, &stack)?.outbound().map_err(map_engine_error)?;
        self.push(outbound)
    };
    fn routing(&mut self, stack: Resource<IpStack>) -> Result<Resource<Routing>, types::EngineError> {
        let config = borrow_handle(&self.table, &stack)?.routing().map_err(map_engine_error)?;
        self.push(config)
    };
    fn apply(&mut self, stack: Resource<IpStack>, config: Resource<Routing>) -> Result<(), types::EngineError> {
        let routing = self.take(config)?;
        borrow_handle(&self.table, &stack)?.apply(routing).map_err(map_engine_error)
    }
);

impl types::HostIpRouting for PolicyState {
    fn set_rp_filter(
        &mut self,
        config: Resource<Routing>,
        link: types::InterfaceId,
        filter: types::RpFilter,
    ) -> Result<(), types::EngineError> {
        use plumbd_engine::RpFilter;
        let filter = match filter {
            types::RpFilter::Disabled => RpFilter::Disabled,
            types::RpFilter::Loose => RpFilter::Loose,
            types::RpFilter::Strict => RpFilter::Strict,
        };
        self.get_mut(&config)?
            .set_rp_filter(interface_id_from_wit(link)?, filter);
        Ok(())
    }

    fn add_address(
        &mut self,
        config: Resource<Routing>,
        link: types::InterfaceId,
        address: types::IpPrefix,
    ) -> Result<(), types::EngineError> {
        self.get_mut(&config)?
            .add_address(interface_id_from_wit(link)?, prefix_from_wit(address)?)
            .map_err(types::EngineError::InvalidConfig)
    }

    fn remove_address(
        &mut self,
        config: Resource<Routing>,
        link: types::InterfaceId,
        address: types::IpPrefix,
    ) -> Result<(), types::EngineError> {
        self.get_mut(&config)?
            .remove_address(interface_id_from_wit(link)?, prefix_from_wit(address)?);
        Ok(())
    }

    fn replace_table(
        &mut self,
        config: Resource<Routing>,
        id: types::TableId,
        routes: Vec<types::IpRoute>,
    ) -> Result<(), types::EngineError> {
        let mut table = RouteTable::new();
        for route in routes {
            table.add(Route::new(
                prefix_from_wit(route.destination)?,
                interface_id_from_wit(route.link)?,
            ));
        }
        self.get_mut(&config)?
            .replace_table(TableId::new(id.raw), table);
        Ok(())
    }

    fn replace_rules(
        &mut self,
        config: Resource<Routing>,
        rules: Vec<types::IpRule>,
    ) -> Result<(), types::EngineError> {
        let mut next = Vec::with_capacity(rules.len());
        for rule in rules {
            let origin = match rule.origin {
                types::IpOrigin::All => Origin::All,
                types::IpOrigin::From(link) => Origin::From(interface_id_from_wit(link)?),
                types::IpOrigin::Originated => Origin::Originated,
            };
            let action = match rule.action {
                types::IpAction::Lookup(id) => IpAction::Lookup(TableId::new(id.raw)),
                types::IpAction::Intercept(handler) => {
                    IpAction::Intercept(borrow_handle(&self.table, &handler)?.into())
                }
                types::IpAction::Drop => IpAction::Drop,
            };
            next.push(Rule {
                origin,
                destination: rule.destination.map(prefix_from_wit).transpose()?,
                action,
            });
        }
        self.get_mut(&config)?.replace_rules(next);
        Ok(())
    }

    fn drop(&mut self, resource: Resource<Routing>) -> wasmtime::Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

host_handle!(
    HostOutbound,
    HostOutboundWithStore,
    Outbound,
    types::OutboundId;
    fn with_resolver(
        &mut self,
        carrier: Resource<Outbound>,
        names: Resource<ResolverHandle>,
    ) -> Result<Resource<Outbound>, types::EngineError> {
        let spec = plumbd_engine::OutboundSpec::Resolve {
            carrier: borrow_handle(&self.table, &carrier)?,
            resolver: borrow_handle(&self.table, &names)?,
        };
        let outbound = self.engine.create_outbound(spec).map_err(map_engine_error)?;
        self.push(outbound)
    }
);
host_handle!(HostDnsClient, HostDnsClientWithStore, DnsClientHandle);
host_handle!(HostResolver, HostResolverWithStore, ResolverHandle);

host_handle!(HostSessionHandler, HostSessionHandlerWithStore, Handler);
host_handle!(
    HostDnsHandler,
    HostDnsHandlerWithStore,
    plumbd_engine::DnsHandler
);

fn stream_error(e: wasmtime::Error) -> types::EngineError {
    types::EngineError::Other(e.to_string())
}

pub(crate) fn core_error(e: CoreError) -> types::EngineError {
    map_engine_error(e.into())
}

pub(crate) async fn run_in_ctx<T, E, F>(
    ctx: &Context,
    future: F,
    map_err: fn(E) -> types::EngineError,
) -> Result<T, types::EngineError>
where
    F: Future<Output = Result<T, E>>,
{
    ctx.run(future)
        .await
        .map_err(|cause| core_error(CoreError::Cancelled(cause)))?
        .map_err(map_err)
}

fn map_dns_error(error: plumbd_engine::EngineError) -> types::EngineError {
    let mut error = map_engine_error(error);
    if let types::EngineError::Io(io) = &mut error
        && matches!(
            io.kind,
            types::IoErrorKind::Other | types::IoErrorKind::AddrNotAvailable
        )
    {
        io.kind = types::IoErrorKind::Dns;
    }
    error
}

impl PolicyState {
    fn take_udp(
        &mut self,
        socket: Resource<HostUdpSocket>,
    ) -> Result<plumbd_engine::UdpSocket, types::EngineError> {
        Arc::try_unwrap(self.take(socket)?)
            .map_err(|_| types::EngineError::Other("UDP socket is borrowed".into()))
    }

    fn get<T: Send + 'static>(&self, resource: &Resource<T>) -> Result<&T, types::EngineError> {
        self.table
            .get(resource)
            .map_err(|err| types::EngineError::Closed(err.to_string()))
    }

    fn get_mut<T: Send + 'static>(
        &mut self,
        resource: &Resource<T>,
    ) -> Result<&mut T, types::EngineError> {
        self.table
            .get_mut(resource)
            .map_err(|err| types::EngineError::Closed(err.to_string()))
    }

    fn ensure_table_capacity(&self, slots: usize) -> Result<(), types::EngineError> {
        if self.table.max_capacity().saturating_sub(self.table.len()) < slots {
            return Err(types::EngineError::Other("resource table full".into()));
        }
        Ok(())
    }

    fn listening(&self, input: &Inbound) {
        if let Some(address) = self.engine.inbound_address(input.id()) {
            tracing::info!(target: "plumbd::policy", event = "inbound_listening", ?address, "inbound listening");
        }
    }

    pub(crate) fn push<T: Send + 'static>(
        &mut self,
        value: T,
    ) -> Result<Resource<T>, types::EngineError> {
        self.table
            .push(value)
            .map_err(|err| types::EngineError::Other(err.to_string()))
    }

    fn push_pair<A: Send + 'static, B: Send + 'static>(
        &mut self,
        a: A,
        b: B,
    ) -> Result<(Resource<A>, Resource<B>), types::EngineError> {
        let first = self.push(a)?;
        match self.push(b) {
            Ok(second) => Ok((first, second)),
            Err(err) => {
                let _ = self.table.delete(first);
                Err(err)
            }
        }
    }

    pub(crate) fn operation<T: Clone + Send + 'static>(
        &self,
        resource: &Resource<T>,
    ) -> Result<(T, Context), types::EngineError> {
        Ok((
            borrow_handle(&self.table, resource)?,
            self.driver_ctx.clone(),
        ))
    }
}

impl wit_engine::Host for PolicyState {
    fn respond_batch(&mut self, replies: Vec<wit_engine::RouteReply>) -> wasmtime::Result<()> {
        use dispatch::RouteReply;
        use wit_engine::RouteDecision;
        for reply in replies {
            let request = self.table.delete(reply.request)?;
            let result = reply.decision.and_then(|decision| match decision {
                RouteDecision::Complete(outcome) => {
                    self.take_decision(outcome).map(RouteReply::Complete)
                }
                RouteDecision::Forward((target, endpoint)) => Ok(RouteReply::Forward {
                    outbound: self.take(target)?,
                    destination: endpoint_from_wit(endpoint)?,
                }),
            });
            request.respond(result.map_err(|err| match err {
                types::EngineError::NotAccepted => plumbd_engine::EngineError::NotAccepted,
                other => plumbd_engine::EngineError::Policy(format!("{other:?}")),
            }));
        }
        Ok(())
    }

    fn finish_dial(
        &mut self,
        request: Resource<DialRequest>,
        answer: Result<wit_engine::Connection, types::EngineError>,
    ) -> wasmtime::Result<()> {
        let request = self.table.delete(request)?;
        let result = answer
            .and_then(|v| self.take_peer(v))
            .map_err(|err| CoreError::Io(std::io::Error::other(err)));
        let _ = request.reply.send(result);
        Ok(())
    }

    fn finish_dns(
        &mut self,
        request: Resource<DnsRequest>,
        answer: Result<Option<Resource<Response>>, types::EngineError>,
    ) -> wasmtime::Result<()> {
        let request = self.table.delete(request)?;
        let result = match answer {
            Ok(Some(r)) => Ok(plumbd_dns::DnsHandlerResult::Reply(self.table.delete(r)?.0)),
            Ok(None) => Ok(plumbd_dns::DnsHandlerResult::Drop),
            Err(err) => Err(plumbd_dns::DnsError::Protocol(format!("{err:?}"))),
        };
        let _ = request.reply.send(result);
        Ok(())
    }

    fn new_query(
        &mut self,
        name: String,
        kind: u16,
    ) -> Result<wit_engine::DnsQuery, types::EngineError> {
        self.push_query(Query::new(name, kind)?)
            .map_err(|err| types::EngineError::Other(err.to_string()))
    }

    fn resolve(
        &mut self,
        source: Resource<ResolverHandle>,
        host: String,
    ) -> Result<Resource<Resolution>, types::EngineError> {
        let (source, ctx) = self.operation(&source)?;
        self.push(Arc::new(Mutex::new(source.resolve(&ctx, &host))))
    }

    fn create_forwarder(
        &mut self,
        target: Resource<Outbound>,
    ) -> Result<Resource<Handler>, types::EngineError> {
        let forward = Forward::new(self.take(target)?);
        let handler = self
            .engine
            .create_handler(Handlers::shared(Arc::new(forward)))
            .map_err(map_engine_error)?;
        self.push(handler)
    }

    fn create_server(
        &mut self,
        config: types::ProtocolConfig,
        handler: Resource<Handler>,
    ) -> Result<Resource<Server>, types::EngineError> {
        let handler = borrow_handle(&self.table, &handler)?;
        self.push(Server::new(protocol_from_wit(config)?, handler).map_err(map_engine_error)?)
    }

    fn create_dns_server(
        &mut self,
        protocols: types::Transports,
        target: wit_engine::DnsTarget,
    ) -> Result<Resource<Server>, types::EngineError> {
        let target = self.take_dns(target)?;
        self.push(Server::dns(protocols.into(), target).map_err(map_engine_error)?)
    }

    fn create_tun(
        &mut self,
        config: types::TunConfig,
    ) -> Result<Resource<IpInterface>, types::EngineError> {
        let link = self
            .engine
            .create_tun(tun_from_wit(config)?)
            .map_err(map_engine_error)?;
        self.push(link)
    }

    fn generate_tailscale_identity(&mut self) -> Result<Vec<u8>, types::EngineError> {
        #[cfg(feature = "tailscale")]
        {
            plumbd_engine::tailscale::generate_identity()
                .map_err(|e| types::EngineError::Other(e.to_string()))
        }
        #[cfg(not(feature = "tailscale"))]
        {
            Err(crate::tailscale::disabled())
        }
    }

    fn create_tailscale(
        &mut self,
        config: types::TailscaleConfig,
        identity: Vec<u8>,
        control: Resource<Outbound>,
        data: wit_engine::TailscaleDataPlane,
    ) -> Result<types::Tailscale, types::EngineError> {
        let ipv4 = self.take_udp(data.ipv4);
        let ipv6 = data.ipv6.map(|r| self.take_udp(r)).transpose();
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (config, identity, control, ipv4, ipv6);
            Err(crate::tailscale::disabled())
        }
        #[cfg(feature = "tailscale")]
        {
            use plumbd_engine::{Attachable, TailscaleDataPlane, tailscale::Config};
            self.ensure_table_capacity(2)?;
            let device = self
                .engine
                .create_tailscale(
                    config.name,
                    Config {
                        identity,
                        auth_key: config.auth_key,
                        control_url: config.control_url,
                        hostname: config.hostname,
                        tags: config.tags,
                        ephemeral: config.ephemeral,
                    },
                    &borrow_handle(&self.table, &control)?,
                    TailscaleDataPlane {
                        relay: borrow_handle(&self.table, &data.relay)?,
                        resolver: data
                            .resolver
                            .map(|r| borrow_handle(&self.table, &r))
                            .transpose()?,
                        ipv4: ipv4?,
                        ipv6: ipv6?,
                    },
                )
                .map_err(map_engine_error)?;
            let (link, control) = device.into_parts();
            let (link, control) = self.push_pair(link, control)?;
            Ok(types::Tailscale { link, control })
        }
    }

    fn create_wireguard(
        &mut self,
        config: types::WireguardConfig,
        socket: Resource<HostUdpSocket>,
    ) -> Result<Resource<WireGuard>, types::EngineError> {
        let socket = self.take_udp(socket)?;
        let device = WireGuard::new(&self.engine, config, socket)?;
        self.push(device)
    }

    fn new_ip_stack(&mut self) -> Result<Resource<IpStackBuilder>, types::EngineError> {
        self.push(self.engine.ip_stack())
    }

    fn new_ip_routing(&mut self) -> Result<Resource<Routing>, types::EngineError> {
        self.push(Routing::default())
    }

    fn start_ip_stack(
        &mut self,
        builder: Resource<IpStackBuilder>,
        config: Resource<Routing>,
    ) -> Result<Resource<IpStack>, types::EngineError> {
        let builder = self.take(builder)?;
        let stack = builder
            .start(self.take(config)?)
            .map_err(map_engine_error)?;
        tracing::info!(target: "plumbd::policy", event = "inbound_listening", stack = stack.id().get(), "IP stack started");
        self.push(stack)
    }

    fn serve(
        &mut self,
        input: Resource<Inbound>,
        service: Resource<Server>,
    ) -> Result<(), types::EngineError> {
        let input = borrow_handle(&self.table, &input)?;
        input
            .serve(borrow_handle(&self.table, &service)?)
            .map_err(map_engine_error)?;
        self.listening(&input);
        Ok(())
    }

    fn tcp_pair(
        &mut self,
    ) -> Result<(Resource<StoredTcp>, Resource<StoredTcp>), types::EngineError> {
        let (a, b) = tokio::io::duplex(65536);
        self.push_pair(
            Stored::new(TcpConn::established(Box::pin(a), ConnMeta::default())),
            Stored::new(TcpConn::established(Box::pin(b), ConnMeta::default())),
        )
    }

    fn udp_pair(
        &mut self,
    ) -> Result<(Resource<StoredUdp>, Resource<StoredUdp>), types::EngineError> {
        let (a, b) = plumbd_core::UdpFlow::pair(65536);
        self.push_pair(
            Stored::new(UdpConn::established(a, ConnMeta::default())),
            Stored::new(UdpConn::established(b, ConnMeta::default())),
        )
    }

    fn listen_tcp(
        &mut self,
        socket: Resource<TcpSocket>,
    ) -> Result<Resource<HostTcpListener>, types::EngineError> {
        let listener = self.take(socket)?.listen().map_err(map_engine_error)?;
        self.push(Arc::new(listener))
    }

    fn prepare_connect(
        &mut self,
        socket: Resource<TcpSocket>,
        peer: types::SocketAddress,
    ) -> Result<Resource<StoredTcp>, types::EngineError> {
        let conn = self
            .take(socket)?
            .prepare_connect(peer.into())
            .map_err(map_engine_error)?;
        self.push_conn(conn)
    }

    fn into_inbound(
        &mut self,
        sockets: wit_engine::BoundSockets,
    ) -> Result<Resource<Inbound>, types::EngineError> {
        use wit_engine::BoundSockets;
        let inbound = match sockets {
            BoundSockets::Tcp(socket) => self.take(socket)?.into_inbound(),
            BoundSockets::Udp(socket) => self.take_udp(socket)?.into_inbound(),
            BoundSockets::Both(sockets) => self.take(sockets)?.into_inbound(),
        }
        .map_err(map_engine_error)?;
        self.push(inbound)
    }

    fn system_outbound(
        &mut self,
        hints: types::SocketHints,
    ) -> Result<Resource<Outbound>, types::EngineError> {
        let outbound = self
            .engine
            .system()
            .outbound_with_hints(socket_hints_from_wit(hints))
            .map_err(map_engine_error)?;
        self.push(outbound)
    }

    fn create_outbound(
        &mut self,
        config: types::OutboundConfig,
    ) -> Result<Resource<Outbound>, types::EngineError> {
        let spec = outbound_config_from_wit(&self.table, config)?;
        let outbound = self
            .engine
            .create_outbound(spec)
            .map_err(map_engine_error)?;
        self.push(outbound)
    }

    fn create_dns_client(
        &mut self,
        config: types::DnsClientConfig,
    ) -> Result<Resource<DnsClientHandle>, types::EngineError> {
        let spec = dns_client_config_from_wit(&self.table, config)?;
        let client = self
            .engine
            .create_dns_client(spec)
            .map_err(map_engine_error)?;
        self.push(client)
    }

    fn create_resolver(
        &mut self,
        client: Resource<DnsClientHandle>,
    ) -> Result<Resource<ResolverHandle>, types::EngineError> {
        let client = borrow_handle(&self.table, &client)?;
        let resolver = self
            .engine
            .create_resolver(Arc::new(client))
            .map_err(map_engine_error)?;
        self.push(resolver)
    }

    fn log(&mut self, level: types::LogLevel, message: String) {
        match level {
            types::LogLevel::Trace => tracing::trace!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Debug => tracing::debug!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Info => tracing::info!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Warn => tracing::warn!(target: "plumbd::policy", "{message}"),
            types::LogLevel::Error => tracing::error!(target: "plumbd::policy", "{message}"),
        }
    }

    fn set_default_http_outbound(
        &mut self,
        target: Option<Resource<Outbound>>,
    ) -> Result<(), types::EngineError> {
        let resolved = target
            .as_ref()
            .map(|t| borrow_handle(&self.table, t))
            .transpose()?;
        if resolved
            .as_ref()
            .is_some_and(|target| !target.is_admitting())
        {
            return Err(types::EngineError::Closed("outbound is closed".into()));
        }
        self.http_hooks.default_outbound = resolved;
        Ok(())
    }

    fn sessions(&mut self) -> Vec<types::SessionSnapshot> {
        self.engine
            .sessions()
            .iter()
            .map(session_snapshot_to_wit)
            .collect()
    }

    fn close_session(&mut self, session_id: types::SessionId) -> bool {
        session_id_from_wit(session_id).is_ok_and(|id| self.engine.close_session(id))
    }

    fn reset_pools(&mut self) {
        self.engine.reset_pools();
    }
}

fn register_stream<H, T>(
    store: &mut Access<'_, PolicyState, HasSelf<PolicyState>>,
    requests: dispatch::Requests<T>,
    create: impl FnOnce(&plumbd_engine::Engine) -> plumbd_engine::Result<H>,
) -> Result<(Resource<H>, StreamReader<T::Item>), types::EngineError>
where
    H: Send + 'static,
    T: dispatch::Delivery,
    T::Item: wasmtime::component::Lower + wasmtime::component::Lift,
{
    let handle = create(&store.get().engine).map_err(map_engine_error)?;
    let requests = StreamReader::new(&mut *store, requests).map_err(stream_error)?;
    let handle = store.get().push(handle)?;
    Ok((handle, requests))
}

fn take_with_ctx<T: Send + 'static>(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    resource: Resource<T>,
) -> Result<(Context, T), types::EngineError> {
    accessor.with(|mut store| {
        let state = store.get();
        state
            .take(resource)
            .map(|value| (state.driver_ctx.clone(), value))
    })
}

fn take_conn_with_ctx<C: Send + 'static>(
    accessor: &Accessor<PolicyState, HasSelf<PolicyState>>,
    conn: Resource<Stored<C>>,
) -> Result<(Context, C), types::EngineError> {
    accessor.with(|mut store| {
        let state = store.get();
        state
            .take_conn(conn)
            .map(|conn| (state.driver_ctx.clone(), conn))
    })
}

fn lazy_conn<C: Send + 'static>(
    store: &mut Access<'_, PolicyState, HasSelf<PolicyState>>,
    target: types::Endpoint,
    build: impl FnOnce(ConnMeta, mpsc::Sender<network::Dial>, Endpoint) -> C,
) -> Result<(Resource<Stored<C>>, StreamReader<wit_engine::Dial>), types::EngineError> {
    let target = endpoint_from_wit(target)?;
    let (tx, rx) = mpsc::channel(1);
    let meta = ConnMeta {
        target: Some(target.clone()),
        ..ConnMeta::default()
    };
    let conn = build(meta, tx, target);
    let requests = StreamReader::new(&mut *store, dispatch::Requests(rx)).map_err(stream_error)?;
    let conn = store.get().push_conn(conn)?;
    Ok((conn, requests))
}

impl wit_engine::HostWithStore<PolicyState> for HasSelf<PolicyState> {
    async fn shutdown_requested(accessor: &Accessor<PolicyState, Self>) {
        let shutdown = accessor.with(|mut store| store.get().shutdown_requested.clone());
        shutdown.cancelled().await;
    }

    fn register_handler(
        mut store: Access<'_, PolicyState, Self>,
        protocols: types::Transports,
    ) -> Result<wit_engine::HandlerRegistration, types::EngineError> {
        let (handlers, requests) = dispatch::channel(protocols);
        let (handle, requests) = register_stream(&mut store, requests, |engine| {
            engine.create_handler(handlers)
        })?;
        Ok(wit_engine::HandlerRegistration { handle, requests })
    }

    fn register_dialer(
        mut store: Access<'_, PolicyState, Self>,
        caps: wit_engine::Capabilities,
    ) -> Result<wit_engine::DialerRegistration, types::EngineError> {
        let (tx, rx) = mpsc::channel(dispatch::REQUEST_BUFFER);
        let dialer = Arc::new(network::Dialer { tx, caps });
        let (handle, requests) = register_stream(&mut store, dispatch::Requests(rx), |engine| {
            engine.create_outbound(plumbd_engine::OutboundSpec::Custom { dialer })
        })?;
        Ok(wit_engine::DialerRegistration { handle, requests })
    }

    fn register_resolver(
        mut store: Access<'_, PolicyState, Self>,
    ) -> Result<wit_engine::ResolverRegistration, types::EngineError> {
        let (tx, rx) = mpsc::channel(dispatch::REQUEST_BUFFER);
        let (handle, requests) = register_stream(&mut store, dispatch::Requests(rx), |engine| {
            engine.create_resolver(Arc::new(network::GuestResolver(tx)))
        })?;
        Ok(wit_engine::ResolverRegistration { handle, requests })
    }

    fn register_dns_handler(
        mut store: Access<'_, PolicyState, Self>,
    ) -> Result<wit_engine::DnsRegistration, types::EngineError> {
        let (tx, rx) = mpsc::channel(dispatch::REQUEST_BUFFER);
        let (handle, requests) = register_stream(&mut store, dispatch::Requests(rx), |engine| {
            engine.create_dns_handler(Arc::new(crate::dns::GuestDns(tx)))
        })?;
        Ok(wit_engine::DnsRegistration { handle, requests })
    }

    async fn bind_tcp(
        accessor: &Accessor<PolicyState, Self>,
        source: wit_engine::BindSource,
        address: types::SocketAddress,
    ) -> Result<Resource<TcpSocket>, types::EngineError> {
        let tcp = accessor
            .with(|mut store| Source::get(store.get(), source))?
            .bind_tcp(address.into())?;
        accessor.with(|mut store| store.get().push(tcp))
    }

    async fn bind_udp(
        accessor: &Accessor<PolicyState, Self>,
        source: wit_engine::BindSource,
        address: types::SocketAddress,
    ) -> Result<Resource<HostUdpSocket>, types::EngineError> {
        let udp = accessor
            .with(|mut store| Source::get(store.get(), source))?
            .bind_udp(address.into())?;
        accessor.with(|mut store| store.get().push(Arc::new(udp)))
    }

    async fn bind_both(
        accessor: &Accessor<PolicyState, Self>,
        source: wit_engine::BindSource,
        address: types::SocketAddress,
    ) -> Result<Resource<TcpUdpSockets>, types::EngineError> {
        let sockets = accessor
            .with(|mut store| Source::get(store.get(), source))?
            .bind_both(address.into())?;
        accessor.with(|mut store| store.get().push(sockets))
    }

    async fn accept_tcp(
        accessor: &Accessor<PolicyState, Self>,
        listener: Resource<HostTcpListener>,
    ) -> Result<wit_engine::StreamInput, types::EngineError> {
        let (listener, ctx) = accessor.with(|mut store| store.get().operation(&listener))?;
        let input = run_in_ctx(&ctx, listener.accept(), map_engine_error).await?;
        accessor.with(|mut store| store.get().push_accepted(input))
    }

    async fn send_to(
        accessor: &Accessor<PolicyState, Self>,
        socket: Resource<HostUdpSocket>,
        data: Vec<u8>,
        peer: types::SocketAddress,
    ) -> Result<u32, types::EngineError> {
        let (socket, ctx) = accessor.with(|mut store| store.get().operation(&socket))?;
        let sent = run_in_ctx(&ctx, socket.send_to(&data, peer.into()), map_engine_error).await?;
        Ok(sent as u32)
    }

    async fn recv_from(
        accessor: &Accessor<PolicyState, Self>,
        socket: Resource<HostUdpSocket>,
        max_bytes: u32,
    ) -> Result<wit_engine::Datagram, types::EngineError> {
        let (socket, ctx) = accessor.with(|mut store| store.get().operation(&socket))?;
        let mut data = vec![0; (max_bytes as usize).min(u16::MAX as usize)];
        let (size, peer) = run_in_ctx(&ctx, socket.recv_from(&mut data), map_engine_error).await?;
        data.truncate(size);
        Ok(wit_engine::Datagram {
            data,
            peer: peer.into(),
        })
    }

    async fn bind_datagrams(
        accessor: &Accessor<PolicyState, Self>,
        input: Resource<StoredUdp>,
        peer: types::SocketAddress,
        local: types::SocketAddress,
    ) -> Result<Resource<Inbound>, types::EngineError> {
        let (engine, ctx, input) = accessor.with(|mut store| {
            let state = store.get();
            state
                .take_conn(input)
                .map(|conn| (state.engine.clone(), state.driver_ctx.clone(), conn))
        })?;
        let flow = input.into_datapath(&ctx).await.map_err(core_error)?;
        let socket = network::FlowSocket::new(flow, peer.into(), local.into());
        let bound = engine
            .bind_datagrams(Arc::new(socket))
            .map_err(map_engine_error)?;
        accessor.with(|mut store| store.get().push(bound))
    }

    async fn serve_stream(
        accessor: &Accessor<PolicyState, Self>,
        service: Resource<Server>,
        input: wit_engine::StreamInput,
    ) -> Result<(), types::EngineError> {
        let peer = input.peer.map(Into::into);
        let local = input.local.map(Into::into);
        let (engine, ctx, server, (conn, bind_udp)) = accessor.with(|mut store| {
            let state = store.get();
            let conn = state.take_stream(input.stream, local, peer)?;
            let (server, ctx) = state.operation(&service)?;
            Ok::<_, types::EngineError>((state.engine.clone(), ctx, server, conn))
        })?;
        let transport = plumbd_engine::StreamInput {
            stream: conn.into_datapath(&ctx).await.map_err(core_error)?,
            peer,
            local,
            bind_udp,
        };
        engine
            .serve_stream(&ctx, &server, transport)
            .await
            .map_err(map_engine_error)
    }

    async fn decide(
        accessor: &Accessor<PolicyState, Self>,
        handler: Resource<Handler>,
        request: wit_engine::Request,
    ) -> Result<wit_engine::Outcome, types::EngineError> {
        let source = request.source.map(Into::into);
        let destination = endpoint_from_wit(request.destination)?;
        let (engine, (handler, ctx)) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((state.engine.clone(), state.operation(&handler)?))
        })?;
        match request.input {
            wit_engine::RequestInput::Tcp(input) => {
                let mut conn = accessor.with(|mut store| store.get().borrow_conn(&input))?;
                let mut input = conn
                    .borrow_incoming(source, destination)
                    .map_err(core_error)?;
                let decision = engine
                    .handle_tcp(&ctx, handler, &mut input.incoming)
                    .await
                    .map_err(map_engine_error)?;
                accessor.with(|mut store| store.get().put_decision(decision, Peer::Tcp))
            }
            wit_engine::RequestInput::Udp(input) => {
                let mut conn = accessor.with(|mut store| store.get().borrow_conn(&input))?;
                let flow = conn.borrow_flow().map_err(core_error)?;
                let decision = engine
                    .handle_udp(&ctx, handler, source, destination, flow)
                    .await
                    .map_err(map_engine_error)?;
                accessor.with(|mut store| store.get().put_decision(decision, Peer::Udp))
            }
        }
    }

    async fn resolve_host(
        accessor: &Accessor<PolicyState, Self>,
        resolver: Resource<ResolverHandle>,
        host: String,
    ) -> Result<Vec<types::IpAddress>, types::EngineError> {
        let (resolver, ctx) = accessor.with(|mut store| store.get().operation(&resolver))?;
        let ips = resolver
            .resolve_ips(&ctx, &host)
            .await
            .map_err(map_dns_error)?;
        Ok(ips.into_iter().map(Into::into).collect())
    }

    async fn handle_dns(
        accessor: &Accessor<PolicyState, Self>,
        handler: Resource<plumbd_engine::DnsHandler>,
        query: Resource<Query>,
    ) -> Result<Option<Resource<Response>>, types::EngineError> {
        use plumbd_dns::{DnsHandler as _, DnsHandlerResult};
        let ((handler, ctx), query) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((
                state.operation(&handler)?,
                borrow_handle(&state.table, &query)?,
            ))
        })?;
        let target = plumbd_engine::DnsTarget::Handler(handler);
        match target
            .handle(&ctx, query.0)
            .await
            .map_err(|e| types::EngineError::Other(e.to_string()))?
        {
            DnsHandlerResult::Drop => Ok(None),
            DnsHandlerResult::Reply(msg) => {
                accessor.with(|mut store| store.get().push(Response(msg)).map(Some))
            }
        }
    }

    async fn exchange_dns(
        accessor: &Accessor<PolicyState, Self>,
        client: Resource<DnsClientHandle>,
        query: Resource<Query>,
    ) -> Result<Resource<Response>, types::EngineError> {
        let ((client, ctx), query) = accessor.with(|mut store| {
            let state = store.get();
            Ok::<_, types::EngineError>((
                state.operation(&client)?,
                borrow_handle(&state.table, &query)?,
            ))
        })?;
        let answer = client
            .exchange_dns(&ctx, query.0)
            .await
            .map_err(map_dns_error)?;
        accessor.with(|mut store| store.get().push(Response(answer)))
    }

    async fn send_http(
        accessor: &Accessor<PolicyState, Self>,
        target: Resource<Outbound>,
        req: Resource<WasiRequest>,
    ) -> Result<Resource<WasiResponse>, ErrorCode> {
        http_transport::send_http(accessor, target, req).await
    }

    async fn prepare_tcp(
        accessor: &Accessor<PolicyState, Self>,
        target: Resource<Outbound>,
        destination: types::Endpoint,
    ) -> Result<Resource<StoredTcp>, types::EngineError> {
        let (target, ctx) = accessor.with(|mut store| store.get().operation(&target))?;
        let conn = target
            .dial_tcp(&ctx, &endpoint_from_wit(destination)?)
            .await
            .map_err(map_engine_error)?;
        accessor.with(|mut store| store.get().push_conn(conn))
    }

    async fn establish_tcp(
        accessor: &Accessor<PolicyState, Self>,
        conn: Resource<StoredTcp>,
    ) -> Result<Resource<StoredTcp>, types::EngineError> {
        let (ctx, mut conn) = take_with_ctx(accessor, conn)?;
        conn.get_mut()?.establish(&ctx).await.map_err(core_error)?;
        accessor.with(|mut store| store.get().push(conn))
    }

    fn lazy_tcp(
        mut store: Access<'_, PolicyState, Self>,
        target: types::Endpoint,
    ) -> Result<wit_engine::LazyTcpConnection, types::EngineError> {
        let (conn, requests) = lazy_conn(&mut store, target, |meta, tx, target| {
            TcpConn::lazy(meta, move |ctx, lifetime| {
                Box::pin(async move {
                    let mut peer = network::dial(&tx, &ctx, types::TransportProtocol::Tcp, &target)
                        .await?
                        .tcp()?;
                    peer.establish_with(&ctx, &lifetime).await?;
                    let remote = peer.remote_addr();
                    Ok((peer.into_datapath(&ctx).await?, remote))
                })
            })
        })?;
        Ok(wit_engine::LazyTcpConnection { conn, requests })
    }

    async fn prepare_udp(
        accessor: &Accessor<PolicyState, Self>,
        target: Resource<Outbound>,
        destination: types::Endpoint,
    ) -> Result<Resource<StoredUdp>, types::EngineError> {
        let (target, ctx) = accessor.with(|mut store| store.get().operation(&target))?;
        let conn = target
            .dial_udp(&ctx, &endpoint_from_wit(destination)?)
            .await
            .map_err(map_engine_error)?;
        accessor.with(|mut store| store.get().push_conn(conn))
    }

    async fn establish_udp(
        accessor: &Accessor<PolicyState, Self>,
        conn: Resource<StoredUdp>,
    ) -> Result<Resource<StoredUdp>, types::EngineError> {
        let (ctx, mut conn) = take_with_ctx(accessor, conn)?;
        conn.get_mut()?.establish(&ctx).await.map_err(core_error)?;
        accessor.with(|mut store| store.get().push(conn))
    }

    fn lazy_udp(
        mut store: Access<'_, PolicyState, Self>,
        target: types::Endpoint,
    ) -> Result<wit_engine::LazyUdpConnection, types::EngineError> {
        let (conn, requests) = lazy_conn(&mut store, target, |meta, tx, target| {
            UdpConn::lazy(meta, move |ctx, lifetime| {
                Box::pin(async move {
                    let mut peer = network::dial(&tx, &ctx, types::TransportProtocol::Udp, &target)
                        .await?
                        .udp()?;
                    peer.establish_with(&ctx, &lifetime).await?;
                    let remote = peer.remote_addr();
                    Ok((peer.into_datapath(&ctx).await?, remote))
                })
            })
        })?;
        Ok(wit_engine::LazyUdpConnection { conn, requests })
    }

    async fn into_udp_io(
        accessor: &Accessor<PolicyState, Self>,
        conn: Resource<StoredUdp>,
    ) -> Result<Resource<HostUdpIo>, types::EngineError> {
        let (ctx, conn) = take_conn_with_ctx(accessor, conn)?;
        let io = conn.into_io(&ctx).await.map_err(core_error)?;
        accessor.with(|mut store| store.get().push(HostUdpIo::new(io)))
    }

    async fn start_tls(
        accessor: &Accessor<PolicyState, Self>,
        io: Resource<HostTcpIo>,
        config: wit_engine::TlsConfig,
    ) -> Result<wit_engine::TlsSession, types::EngineError> {
        let io = accessor.with(|mut store| store.get().take(io))?;
        let tls = io.start_tls(config).await?;
        let (_, session) = tls.get_ref();
        let alpn = session.alpn_protocol().map(Vec::from);
        let peer_certificates = session
            .peer_certificates()
            .unwrap_or_default()
            .iter()
            .map(|cert| cert.to_vec())
            .collect();
        let io = accessor.with(|mut store| store.get().push(HostTcpIo::new(tls)))?;
        Ok(wit_engine::TlsSession {
            io,
            alpn,
            peer_certificates,
        })
    }

    async fn into_tcp_io(
        accessor: &Accessor<PolicyState, Self>,
        conn: Resource<StoredTcp>,
    ) -> Result<Resource<HostTcpIo>, types::EngineError> {
        let (ctx, conn) = take_conn_with_ctx(accessor, conn)?;
        let io = conn.into_io(&ctx).await.map_err(core_error)?;
        accessor.with(|mut store| store.get().push(HostTcpIo::new(io)))
    }

    fn session_events(
        mut store: Access<'_, PolicyState, Self>,
    ) -> wasmtime::Result<StreamReader<types::SessionEvent>> {
        let state = store.get();
        let rx = spawn_session_event_bridge(
            &state.driver_ctx,
            state.engine.subscribe_events(),
            SESSION_EVENT_BUFFER,
        );
        StreamReader::new(&mut store, dispatch::Requests(rx))
    }
}

fn spawn_session_event_bridge(
    driver_ctx: &plumbd_core::Context,
    mut sub: tokio::sync::broadcast::Receiver<plumbd_engine::EngineEvent>,
    buffer: usize,
) -> mpsc::Receiver<types::SessionEvent> {
    let (tx, rx) = mpsc::channel(buffer);
    let _ = driver_ctx.spawn(async move {
        loop {
            let event = tokio::select! {
                biased;
                () = tx.closed() => break,
                received = sub.recv() => received,
            };
            match event {
                Ok(ev) => {
                    if tx.send(session_event_to_wit(&ev)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    if tx.send(types::SessionEvent::Lagged(skipped)).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{Context, Endpoint, TrafficSnapshot, TransportProtocol};
    use plumbd_engine::{EngineEvent, InboundId, SessionId, SessionSnapshot};
    use std::num::NonZeroU64;

    fn sample_event(id: u64) -> EngineEvent {
        EngineEvent::SessionOpened(SessionSnapshot {
            id: SessionId::from_raw(NonZeroU64::new(id).unwrap()),
            origin: Some(plumbd_engine::SessionOrigin::Inbound(InboundId::from_raw(
                NonZeroU64::new(1).unwrap(),
            ))),
            outbound: None,
            protocol: TransportProtocol::Tcp,
            source: Some("127.0.0.1:40000".parse().unwrap()),
            destination: Endpoint::Ip("127.0.0.1:80".parse().unwrap()),
            traffic: TrafficSnapshot {
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
            },
        })
    }

    #[tokio::test]
    async fn session_event_bridge_emits_lagged_marker_on_broadcast_overflow() {
        let (ctx, cancel) = Context::root();
        let (btx, brx) = tokio::sync::broadcast::channel(2);

        // Overflow the broadcast buffer before the bridge drains it so recv() observes Lagged(3).
        for id in 1..=5 {
            let _ = btx.send(sample_event(id));
        }

        let mut rx = spawn_session_event_bridge(&ctx, brx, 8);
        match rx.recv().await {
            Some(types::SessionEvent::Lagged(skipped)) => assert_eq!(skipped, 3),
            other => panic!("expected Lagged(3), got {other:?}"),
        }
        match rx.recv().await {
            Some(types::SessionEvent::Opened(snap)) => assert_eq!(snap.id.raw, 4),
            other => panic!("expected Opened(4), got {other:?}"),
        }
        match rx.recv().await {
            Some(types::SessionEvent::Opened(snap)) => assert_eq!(snap.id.raw, 5),
            other => panic!("expected Opened(5), got {other:?}"),
        }

        drop(btx);
        assert!(rx.recv().await.is_none());
        cancel.cancel();
        ctx.wait().await;
    }
}
