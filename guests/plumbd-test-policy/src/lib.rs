//! WASI 0.3 test policy component exercising Plumbd's policy runtime.

mod fake_ip;
mod ip_stack;
mod lifecycle;
mod network;
mod rules;
mod storage;
mod tailscale;
mod wireguard;

use plumbd_policy_sdk::{
    Connection, HttpRequest, IncomingRequest, Outcome, PolicyHandler, SessionInfo,
    default_sniff_config, engine, export_policy, forward, forwarder, handler, http_client,
    http_types, process, spawn_local, types, wit_stream,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

enum Input {
    Socket(plumbd_policy_sdk::TcpSocket, types::ProtocolConfig),
    Tun(types::IpStackBuilder, types::InterfaceId, String),
}

struct PolicyConfig {
    origin: Cell<Option<types::SessionOrigin>>,
    outbound: RefCell<types::Outbound>,
    default_destination: Option<types::Endpoint>,
    target_2: Option<types::Endpoint>,
    concurrent_http_authority: Option<String>,
    allow: Option<rules::Allow>,
    swap_on_second_route: bool,
    panic_in_route: bool,
    route_count: Cell<u64>,
}

fn env_var(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

struct TestPolicy;

impl PolicyHandler for TestPolicy {
    async fn run() -> Result<(), types::EngineError> {
        if env_var("PLUMBD_PRINT_ARGS").is_some() {
            for arg in std::env::args() {
                println!("{arg}");
            }
            return Ok(());
        }
        if env_var("PLUMBD_SPIN").as_deref() == Some("1") {
            let mut acc = 0u64;
            loop {
                acc = acc.wrapping_add(1);
                std::hint::black_box(acc);
            }
        }

        if let Some(phase) = env_var("PLUMBD_PERSISTENT_MAP") {
            return storage::exercise(&phase)
                .await
                .map_err(|error| types::EngineError::Other(error.to_string()));
        }
        if env_var("PLUMBD_EXIT").is_some() {
            return Ok(());
        }
        if env_var("PLUMBD_SOCKET_IO").is_some() {
            return network::socket_io().await;
        }
        if let Some(phase) = env_var("PLUMBD_FAKE_IP") {
            return fake_ip::run(&phase).await;
        }
        if env_var("PLUMBD_STACK_SOCKS5").is_some() {
            return ip_stack::socks5().await;
        }
        if let Some(scenario) = env_var("PLUMBD_TAILSCALE") {
            return tailscale::run(&scenario).await;
        }
        if let Some(scenario) = env_var("PLUMBD_WIREGUARD") {
            return wireguard::run(&scenario).await;
        }
        if let Some(target) = env_var("PLUMBD_DIRECT_TCP") {
            return network::direct(&target, env_var("PLUMBD_DIRECT_UDP")).await;
        }
        if env_var("PLUMBD_RESOLUTION").is_some() {
            return network::resolution().await;
        }
        if env_var("PLUMBD_WITH_RESOLVER").is_some() {
            return network::with_resolver().await;
        }
        if env_var("PLUMBD_BORROW_INPUT").is_some() {
            return network::borrow_input().await;
        }
        let listen = env_var("PLUMBD_LISTEN").unwrap_or_else(|| "127.0.0.1:0".to_owned());
        let target_raw = env_var("PLUMBD_TARGET").unwrap_or_else(|| "127.0.0.1:9".to_owned());
        let target: types::Endpoint = target_raw.parse()?;
        let target_2 = env_var("PLUMBD_TARGET_2")
            .as_deref()
            .map(str::parse)
            .transpose()?;

        let outbound = plumbd_policy_sdk::system().outbound()?;
        if let Some(url) = env_var("PLUMBD_RULE_URL") {
            let phase = env_var("PLUMBD_RULE_PHASE").unwrap_or_default();
            return rules::updates(&outbound, &url, &phase)
                .await
                .map_err(|e| types::EngineError::Other(format!("{e:?}")));
        }
        if let Some(authority) = env_var("PLUMBD_HTTP_CLIENT") {
            return network::http(outbound, &authority).await;
        }
        if let Some(target) = env_var("PLUMBD_TLS_TARGET") {
            return network::outbound_io(outbound, target.parse()?).await;
        }
        if let Some(report) = env_var("PLUMBD_DNS_REPORT") {
            return network::dns(outbound, report).await;
        }
        if let Some(gate) = env_var("PLUMBD_RACE_GATE") {
            network::udp(outbound.clone()).await?;
            return network::happy_eyeballs(outbound, gate, target.port).await;
        }
        if let Some(target) = env_var("PLUMBD_CALLBACK_TARGET") {
            return lifecycle::callbacks(outbound, &target).await;
        }

        // Optional check for read-only preopened directory enforcement.
        if let Some(ro_path) = env_var("PLUMBD_EXPECT_RO_FILE") {
            let content = std::fs::read_to_string(&ro_path).map_err(|err| {
                types::EngineError::Other(format!("failed to read '{ro_path}': {err}"))
            })?;
            if content.trim() != "readonly-ok" {
                return Err(types::EngineError::Other(format!(
                    "unexpected ro file content: {content:?}"
                )));
            }
            if std::fs::write(&ro_path, "mutated").is_ok() {
                return Err(types::EngineError::Other(
                    "write to read-only preopened directory unexpectedly succeeded".to_owned(),
                ));
            }
        }

        // Exercise DNS resolver creation + async `resolve` from Wasm.
        if let Some(upstream_dns_raw) = env_var("PLUMBD_UPSTREAM_DNS") {
            let dns_ep = upstream_dns_raw.parse::<types::Endpoint>()?;
            let client = engine::create_dns_client(&types::DnsClientConfig {
                upstream: types::DnsUpstream::Udp(dns_ep),
                carrier: &outbound,
                timeout_ms: Some(5_000),
                cache_capacity: Some(64),
            })?;
            network::inspect_dns(&client).await?;
            let resolver = client.resolver()?;
            drop(client);
            let resolved = resolver.resolve("wasm.local").await?;
            if resolved != [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)] {
                return Err(types::EngineError::Other(format!(
                    "unexpected resolve result: {resolved:?}"
                )));
            }
            // Second lookup should hit the DNS response cache.
            let cached = resolver.resolve("wasm.local").await?;
            if cached != resolved {
                return Err(types::EngineError::Other(format!(
                    "unexpected cached resolve result: {cached:?}"
                )));
            }
            // Resetting pools clears the DNS cache so the third lookup re-queries upstream.
            plumbd_policy_sdk::reset_pools();
            let refreshed = resolver.resolve("wasm.local").await?;
            if refreshed != resolved {
                return Err(types::EngineError::Other(format!(
                    "unexpected post-reset resolve result: {refreshed:?}"
                )));
            }
        }

        // Exercise HTTP interception before and after configuring default outbound.
        if let Some(http_authority) = env_var("PLUMBD_HTTP_AUTHORITY") {
            let blocked_req = HttpRequest::new(
                http_types::Method::Get,
                http_types::Scheme::Http,
                &http_authority,
                "/should-fail",
            )
            .body(None)
            .map_err(|err| types::EngineError::Other(format!("build blocked req: {err:?}")))?;
            match http_client::send(blocked_req).await {
                Err(http_types::ErrorCode::ConfigurationError) => {}
                other => {
                    return Err(types::EngineError::Other(format!(
                        "expected ConfigurationError before default outbound set, got {other:?}"
                    )));
                }
            }

            engine::set_default_http_outbound(Some(&outbound))?;

            let default_req = HttpRequest::new(
                http_types::Method::Get,
                http_types::Scheme::Http,
                &http_authority,
                "/via-default",
            )
            .body(None)
            .map_err(|err| types::EngineError::Other(format!("build default req: {err:?}")))?;
            let resp = http_client::send(default_req).await.map_err(|err| {
                types::EngineError::Other(format!("default send failed: {err:?}"))
            })?;
            let status = resp.get_status_code();
            let body = resp
                .read_body(1024)
                .await
                .map_err(|err| types::EngineError::Other(format!("read default resp: {err:?}")))?;
            if status != 200 || body != b"ok:/via-default" {
                return Err(types::EngineError::Other(format!(
                    "unexpected default http response: status={status} body={body:?}"
                )));
            }

            let explicit_req = HttpRequest::new(
                http_types::Method::Get,
                http_types::Scheme::Http,
                &http_authority,
                "/via-explicit",
            )
            .body(None)
            .map_err(|err| types::EngineError::Other(format!("build explicit req: {err:?}")))?;
            let resp = engine::send_http(&outbound, explicit_req)
                .await
                .map_err(|err| {
                    types::EngineError::Other(format!("explicit send failed: {err:?}"))
                })?;
            let status = resp.get_status_code();
            let body = resp
                .read_body(1024)
                .await
                .map_err(|err| types::EngineError::Other(format!("read explicit resp: {err:?}")))?;
            if status != 200 || body != b"ok:/via-explicit" {
                return Err(types::EngineError::Other(format!(
                    "unexpected explicit http response: status={status} body={body:?}"
                )));
            }

            // A closed outbound must still consume the request resource
            // and resolve the `request.new` completion future cleanly.
            let (trailers_tx, trailers_rx) = plumbd_policy_sdk::wit_future::new(|| Ok(None));
            spawn_local(async move {
                let _ = trailers_tx.write(Ok(None)).await;
            });
            let (invalid_req, req_done) =
                http_types::Request::new(http_types::Fields::new(), None, trailers_rx, None);
            invalid_req
                .set_method(&http_types::Method::Get)
                .map_err(|()| types::EngineError::Other("set_method failed".to_owned()))?;
            invalid_req
                .set_scheme(Some(&http_types::Scheme::Http))
                .map_err(|()| types::EngineError::Other("set_scheme failed".to_owned()))?;
            invalid_req
                .set_authority(Some(&http_authority))
                .map_err(|()| types::EngineError::Other("set_authority failed".to_owned()))?;
            invalid_req
                .set_path_with_query(Some("/invalid-target"))
                .map_err(|()| types::EngineError::Other("set_path_with_query failed".to_owned()))?;
            let closed = plumbd_policy_sdk::system().outbound()?;
            closed.clone().abort().await;
            if !matches!(
                engine::send_http(&closed, invalid_req).await,
                Err(http_types::ErrorCode::ConnectionTerminated)
            ) {
                return Err(types::EngineError::Other(
                    "expected a closed outbound".into(),
                ));
            }
            if !matches!(
                req_done.await,
                Err(http_types::ErrorCode::ConnectionTerminated)
            ) {
                return Err(types::EngineError::Other(
                    "unexpected HTTP completion result".into(),
                ));
            }
        } else if env_var("PLUMBD_CONCURRENT_HTTP_AUTHORITY").is_some()
            || env_var("PLUMBD_REPORT_AUTHORITY").is_some()
        {
            engine::set_default_http_outbound(Some(&outbound))?;
        }

        // Exercise raw outbound TCP connection bound to outbound lifecycle.
        if let Some(tcp_echo_raw) = env_var("PLUMBD_TCP_ECHO") {
            let echo_ep = tcp_echo_raw.parse::<types::Endpoint>()?;
            let conn = outbound.prepare_tcp(echo_ep).await?.into_io().await?;
            conn.write(b"ping-from-wasm".to_vec()).await?;
            conn.shutdown().await?;
            let mut received = Vec::new();
            loop {
                let chunk = conn.read(1024).await?;
                if chunk.is_empty() {
                    break;
                }
                received.extend_from_slice(&chunk);
            }
            if received != b"ping-from-wasm" {
                return Err(types::EngineError::Other(format!(
                    "unexpected tcp echo: {received:?}"
                )));
            }
        }

        // Exercise desktop async subprocess capability.
        if let Some(mode) = env_var("PLUMBD_SUBPROCESS_MODE") {
            match mode.as_str() {
                "echo" => {
                    let (mut stdin_tx, stdin_rx) = wit_stream::new::<u8>();
                    let options = process::SpawnOptions {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), "cat; echo err-line >&2".to_owned()],
                        env: Vec::new(),
                        clear_env: false,
                        cwd: None,
                    };
                    let spawned = process::spawn(options, Some(stdin_rx))
                        .await
                        .map_err(|err| {
                            types::EngineError::Other(format!("subprocess spawn failed: {err:?}"))
                        })?;

                    let write_task = spawn_local(async move {
                        let _ = stdin_tx.write_all(b"hello-from-wasm".to_vec()).await;
                        drop(stdin_tx);
                    });

                    let stdout_bytes = spawned.stdout.collect().await;
                    let stderr_bytes = spawned.stderr.collect().await;
                    let status = spawned.status.await.map_err(|err| {
                        types::EngineError::Other(format!("subprocess status error: {err:?}"))
                    })?;
                    write_task.await;

                    if !status.success || status.code != Some(0) {
                        return Err(types::EngineError::Other(format!(
                            "subprocess non-zero exit: {status:?}"
                        )));
                    }
                    if stdout_bytes != b"hello-from-wasm" {
                        return Err(types::EngineError::Other(format!(
                            "unexpected subprocess stdout: {stdout_bytes:?}"
                        )));
                    }
                    if stderr_bytes != b"err-line\n" {
                        return Err(types::EngineError::Other(format!(
                            "unexpected subprocess stderr: {stderr_bytes:?}"
                        )));
                    }
                }
                "drop_child" => {
                    let options = process::SpawnOptions {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), "echo ok-after-drop".to_owned()],
                        env: Vec::new(),
                        clear_env: false,
                        cwd: None,
                    };
                    let spawned = process::spawn(options, None).await.map_err(|err| {
                        types::EngineError::Other(format!("subprocess spawn failed: {err:?}"))
                    })?;
                    // Dropping `child` must not terminate the running process.
                    drop(spawned.child);
                    let stdout_bytes = spawned.stdout.collect().await;
                    let status = spawned.status.await.map_err(|err| {
                        types::EngineError::Other(format!("subprocess status error: {err:?}"))
                    })?;
                    if !status.success || status.code != Some(0) {
                        return Err(types::EngineError::Other(format!(
                            "subprocess terminated after dropping child handle: {status:?}"
                        )));
                    }
                    if stdout_bytes != b"ok-after-drop\n" {
                        return Err(types::EngineError::Other(format!(
                            "unexpected drop_child stdout: {stdout_bytes:?}"
                        )));
                    }
                }
                "expect_unsupported" => {
                    let options = process::SpawnOptions {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), "true".to_owned()],
                        env: Vec::new(),
                        clear_env: false,
                        cwd: None,
                    };
                    match process::spawn(options, None).await {
                        Err(process::ProcessError::Unsupported) => {}
                        Ok(_) => {
                            return Err(types::EngineError::Other(
                                "expected ProcessError::Unsupported, but spawn succeeded"
                                    .to_owned(),
                            ));
                        }
                        Err(other) => {
                            return Err(types::EngineError::Other(format!(
                                "expected ProcessError::Unsupported, got {other:?}"
                            )));
                        }
                    }
                }
                other => {
                    return Err(types::EngineError::InvalidConfig(format!(
                        "unknown PLUMBD_SUBPROCESS_MODE: {other}"
                    )));
                }
            }
        }

        let mut default_destination = None;
        let mut inbounds = Vec::new();
        let allow = match env_var("PLUMBD_RULES_AUTHORITY") {
            Some(authority) => Some(
                rules::load(&outbound, &authority)
                    .await
                    .map_err(|e| types::EngineError::Other(format!("{e:?}")))?,
            ),
            None => None,
        };
        let input = if let Some(tun_name) = env_var("PLUMBD_TUN_NAME") {
            let raw_addr = env_var("PLUMBD_TUN_ADDR").unwrap_or_else(|| "198.18.0.1/24".to_owned());
            let (addr, prefix) = match raw_addr.split_once('/') {
                Some((addr, prefix)) => (addr.to_owned(), prefix.parse::<u8>().unwrap_or(255)),
                None => (raw_addr, 24),
            };
            let result = engine::create_tun(&types::TunConfig {
                name: tun_name.clone(),
                mtu: 1500,
                addresses: vec![types::IpPrefix {
                    address: addr,
                    prefix,
                }],
                udp_idle_timeout_ms: Some(30_000),
                congestion_control: None,
            });
            if let Some(expect_err) = env_var("PLUMBD_TUN_EXPECT_ERROR") {
                match (expect_err.as_str(), result) {
                    (
                        "io",
                        Err(types::EngineError::Io(types::IoError {
                            kind: types::IoErrorKind::PermissionDenied,
                            ..
                        })),
                    )
                    | ("invalid-config", Err(types::EngineError::InvalidConfig(_))) => {
                        return Ok(());
                    }
                    (expected, other) => {
                        return Err(types::EngineError::Other(format!(
                            "expected TUN error '{expected}', got {other:?}"
                        )));
                    }
                }
            }
            let tun = result?;
            assert_eq!(tun.name(), tun_name);
            let builder = engine::new_ip_stack()?;
            let link = builder.attach(tun)?;
            if let Some(port) = env_var("PLUMBD_AFFINITY_SPLIT_PORT") {
                let port = port
                    .parse()
                    .map_err(|_| types::EngineError::Other("bad split port".into()))?;
                return network::affinity(builder, outbound, port).await;
            }
            default_destination = Some(target);
            Input::Tun(builder, link.id(), tun_name)
        } else {
            let socket = plumbd_policy_sdk::system()
                .bind_tcp(listen.parse()?)
                .await?;
            let protocol = if env_var("PLUMBD_INBOUND_KIND").as_deref() == Some("http") {
                default_destination = Some(target);
                types::ProtocolConfig::Http(types::HttpInboundConfig { credentials: None })
            } else {
                types::ProtocolConfig::Direct(types::DirectInboundConfig {
                    destination: target,
                    transports: types::Transports::Tcp,
                    udp_idle_timeout_ms: None,
                })
            };
            Input::Socket(socket, protocol)
        };

        let mut outbound = outbound;
        if let Some(ss_psk) = env_var("PLUMBD_SS2022_LOOPBACK_PSK") {
            let carrier = outbound.clone();
            let route = forwarder(carrier)?;
            let server = engine::create_server(
                &types::ProtocolConfig::Ss2022(types::Ss2022InboundConfig {
                    method: types::Ss2022Method::Aes128Gcm,
                    password: ss_psk.clone(),
                    users: Vec::new(),
                    udp_idle_timeout_ms: None,
                }),
                &route,
            )?;
            let ss_in = plumbd_policy_sdk::system()
                .listen("127.0.0.1:0".parse()?, &server)
                .await?;
            outbound = engine::create_outbound(&types::OutboundConfig::Ss2022(
                types::Ss2022OutboundConfig {
                    server: ss_in.local_addr()?.into(),
                    method: types::Ss2022Method::Aes128Gcm,
                    password: ss_psk,
                    carrier: &outbound,
                },
            ))?;
            inbounds.push(ss_in);
        }

        let concurrent_http_authority = env_var("PLUMBD_CONCURRENT_HTTP_AUTHORITY");
        let swap_on_second_route = env_var("PLUMBD_SWAP_ON_SECOND_ROUTE").as_deref() == Some("1");
        let panic_in_route = env_var("PLUMBD_PANIC_IN_ROUTE").as_deref() == Some("1");

        let cfg = Rc::new(PolicyConfig {
            origin: Cell::new(None),
            outbound: RefCell::new(outbound),
            default_destination,
            target_2,
            concurrent_http_authority,
            allow,
            swap_on_second_route,
            panic_in_route,
            route_count: Cell::new(0),
        });

        let tcp = cfg.clone();
        let udp = cfg.clone();
        let route = handler(
            async move |info, request| tcp.route(info, request).await,
            async move |info, request| udp.route(info, request).await,
        )?;
        let (reported_address, stack) = match input {
            Input::Socket(socket, protocol) => {
                let server = engine::create_server(&protocol, &route)?;
                let address = socket.local_addr();
                let inbound = socket.into_inbound()?;
                cfg.origin
                    .set(Some(types::SessionOrigin::Inbound(inbound.id())));
                inbound.serve(&server)?;
                inbounds.push(inbound);
                (address.to_string(), None)
            }
            Input::Tun(builder, link, name) => {
                let stack = builder.start(route.intercept_all()?)?;
                cfg.origin.set(Some(types::SessionOrigin::Intercept(
                    types::InterceptOrigin {
                        stack: stack.id(),
                        link,
                    },
                )));
                let config = stack.routing()?;
                config.set_rp_filter(link, types::RpFilter::Disabled)?;
                let prefix = types::IpPrefix {
                    address: "192.0.2.1".into(),
                    prefix: 24,
                };
                config.add_address(link, &prefix)?;
                let table = types::TableId::new(100);
                config.replace_table(
                    table,
                    &[types::IpRoute {
                        destination: prefix.clone(),
                        link,
                    }],
                )?;
                stack.apply(config)?;
                let invalid = stack.routing()?;
                invalid.set_rp_filter(
                    types::InterfaceId { raw: u64::MAX },
                    types::RpFilter::Strict,
                )?;
                assert!(matches!(
                    stack.apply(invalid),
                    Err(types::EngineError::InvalidConfig(_))
                ));
                let invalid = stack.routing()?;
                invalid.remove_address(link, &prefix)?;
                invalid.replace_rules(&[types::IpRule {
                    origin: types::IpOrigin::From(types::InterfaceId { raw: u64::MAX }),
                    destination: None,
                    action: types::IpAction::Lookup(table),
                }])?;
                assert!(matches!(
                    stack.apply(invalid),
                    Err(types::EngineError::InvalidConfig(_))
                ));
                assert!(matches!(
                    stack.routing()?.add_address(link, &prefix),
                    Err(types::EngineError::InvalidConfig(_))
                ));
                (name, Some(stack))
            }
        };

        // Optionally watch session events in a background guest task and report
        // each event to the test server.
        if let Some(report_authority) = env_var("PLUMBD_REPORT_AUTHORITY") {
            let events = (env_var("PLUMBD_WATCH_EVENTS").as_deref() == Some("1"))
                .then(engine::session_events);
            let report = HttpRequest::new(
                http_types::Method::Post,
                http_types::Scheme::Http,
                &report_authority,
                "/inbound",
            )
            .body(Some(reported_address.into_bytes()))
            .map_err(|err| types::EngineError::Other(format!("build inbound report: {err:?}")))?;
            let resp = http_client::send(report).await.map_err(|err| {
                types::EngineError::Other(format!("report inbound failed: {err:?}"))
            })?;
            let _ = resp.read_body(1024).await;

            if let Some(mut events) = events {
                spawn_local(async move {
                    while let Some(ev) = events.next().await {
                        let path = match ev {
                            types::SessionEvent::Opened(snap) => {
                                format!("/event/opened/{}", snap.id.raw)
                            }
                            types::SessionEvent::Closed(snap) => {
                                format!("/event/closed/{}", snap.id.raw)
                            }
                            types::SessionEvent::Lagged(skipped) => {
                                format!("/event/lagged/{skipped}")
                            }
                        };
                        if let Ok(req) = HttpRequest::new(
                            http_types::Method::Post,
                            http_types::Scheme::Http,
                            &report_authority,
                            &path,
                        )
                        .body(None)
                            && let Ok(resp) = http_client::send(req).await
                        {
                            let _ = resp.read_body(1024).await;
                        }
                    }
                });
            }
        }

        engine::shutdown_requested().await;
        if let Some(authority) = env_var("PLUMBD_SHUTDOWN_AUTHORITY") {
            let outbound = cfg.outbound.borrow().clone();
            lifecycle::get(&outbound, &authority, "/shutdown").await?;
        }
        if let Some(stack) = stack {
            stack.drain(None).await;
        }
        for inbound in inbounds.into_iter().rev() {
            inbound.drain(None).await;
        }
        Ok(())
    }
}

impl PolicyConfig {
    async fn route<C: Connection>(
        &self,
        info: SessionInfo,
        mut request: IncomingRequest<'_>,
    ) -> Result<Outcome<C>, types::EngineError> {
        use types::SessionOrigin::{Inbound, Intercept};
        match (self.origin.get(), info.origin) {
            (Some(Inbound(expected)), Some(Inbound(actual))) => {
                assert_eq!(expected.raw, actual.raw)
            }
            (Some(Intercept(expected)), Some(Intercept(actual))) => {
                assert_eq!(expected.stack.raw, actual.stack.raw);
                assert_eq!(expected.link.raw, actual.link.raw);
            }
            other => panic!("unexpected session origin: {other:?}"),
        }
        if self.panic_in_route {
            panic!("intentional guest trap in route");
        }
        let n = self.route_count.get() + 1;
        self.route_count.set(n);
        if let Some(peer) = env_var("PLUMBD_PENDING_TARGET") {
            let outbound = self.outbound.borrow().clone();
            return lifecycle::pending(&outbound, &peer, n, request).await;
        }

        // If configured, hit an HTTP barrier inside `route()` so the test can
        // verify two concurrent route() invocations run simultaneously.
        if let Some(authority) = &self.concurrent_http_authority {
            let req = HttpRequest::new(
                http_types::Method::Get,
                http_types::Scheme::Http,
                authority,
                &format!("/route-barrier/{}", info.id.raw),
            )
            .body(None)
            .map_err(|err| types::EngineError::Other(format!("build barrier req: {err:?}")))?;
            let resp = http_client::send(req).await.map_err(|err| {
                types::EngineError::Other(format!("barrier http failed: {err:?}"))
            })?;
            let _ = resp.read_body(1024).await;
        }

        if let Some(allow) = &self.allow {
            if request.input.state() == engine::ConnectionState::Lazy {
                assert!(matches!(
                    request.input.sniff(default_sniff_config()).await,
                    Err(types::EngineError::NotAccepted)
                ));
                assert_eq!(request.input.state(), engine::ConnectionState::Lazy);
            }
            let sniffed = request
                .input
                .accept_and_sniff(default_sniff_config())
                .await?;
            let Some(ip) = request.destination.ip() else {
                return Ok(Outcome::Reject);
            };
            let matched = sniffed
                .as_ref()
                .and_then(|s| s.domain.as_deref())
                .is_some_and(|host| allow.domains.matches(host))
                && allow.ips.matches(ip);
            if !matched {
                return Ok(Outcome::Reject);
            }
        }

        // Optionally perform make-before-break replacement on the second route.
        let mut destination = self.default_destination.clone();
        if self.swap_on_second_route && n >= 2 {
            if n == 2 {
                let next_out = plumbd_policy_sdk::system().outbound()?;
                engine::set_default_http_outbound(Some(&next_out))?;
                let previous = self.outbound.replace(next_out);
                if !previous.drain(Some(5_000)).await {
                    return Err(types::EngineError::Other(
                        "previous outbound did not drain cleanly".to_owned(),
                    ));
                }
            }
            destination = self.target_2.clone();
        }

        if let Some(destination) = destination {
            request.destination = destination;
        }
        let outbound = self.outbound.borrow().clone();
        Ok(forward(&outbound, request))
    }
}

export_policy!(TestPolicy);
