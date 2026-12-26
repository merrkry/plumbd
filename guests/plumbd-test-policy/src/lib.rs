//! WASI 0.3 test policy component exercising Plumbd's policy runtime.

mod capabilities;
mod fake_ip;
mod ip_stack;
mod lifecycle;
mod network;
mod rules;
mod storage;
mod tailscale;
mod wireguard;

use plumbd_policy_sdk::{
    Connection, HttpRequest, HttpTarget, IncomingRequest, Outcome, PolicyHandler, SessionInfo,
    default_sniff_config, engine, export_policy, handler, http_client, http_types, process, relay,
    relay_handler, spawn_local, system, types, wit_stream,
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
    backup: Option<types::Outbound>,
    failed_target: Cell<Option<std::net::SocketAddr>>,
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

async fn http_send(
    method: http_types::Method,
    outbound: Option<&types::Outbound>,
    authority: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(u16, Vec<u8>), types::EngineError> {
    let req = HttpRequest::new(method, http_types::Scheme::Http, authority, path)
        .body(body)
        .map_err(|err| types::EngineError::Other(format!("build http req {path}: {err:?}")))?;
    let resp = match outbound {
        Some(outbound) => engine::send_http(outbound.into(), req).await,
        None => http_client::send(req).await,
    }
    .map_err(|err| types::EngineError::Other(format!("http send {path}: {err:?}")))?;
    let status = resp.get_status_code();
    let body = resp
        .read_body(1024)
        .await
        .map_err(|err| types::EngineError::Other(format!("read http resp {path}: {err:?}")))?;
    Ok((status, body))
}

fn check_ro_file(ro_path: &str) -> Result<(), types::EngineError> {
    let content = std::fs::read_to_string(ro_path)
        .map_err(|err| types::EngineError::Other(format!("failed to read '{ro_path}': {err}")))?;
    if content.trim() != "readonly-ok" {
        return Err(types::EngineError::Other(format!(
            "unexpected ro file content: {content:?}"
        )));
    }
    if std::fs::write(ro_path, "mutated").is_ok() {
        return Err(types::EngineError::Other(
            "write to read-only preopened directory unexpectedly succeeded".to_owned(),
        ));
    }
    Ok(())
}

async fn check_upstream_dns(
    outbound: &types::Outbound,
    upstream_dns_raw: &str,
) -> Result<(), types::EngineError> {
    let dns_ep = upstream_dns_raw.parse::<types::Endpoint>()?;
    let client = engine::create_dns_client(&types::DnsClientConfig {
        upstream: types::DnsUpstream::Udp(dns_ep),
        carrier: outbound,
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
    Ok(())
}

async fn check_http_interception(
    outbound: &types::Outbound,
    http_authority: &str,
) -> Result<(), types::EngineError> {
    let blocked_req = HttpRequest::new(
        http_types::Method::Get,
        http_types::Scheme::Http,
        http_authority,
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

    engine::set_default_http_target(Some(&HttpTarget::from(outbound)))?;

    let (status, body) = http_send(
        http_types::Method::Get,
        None,
        http_authority,
        "/via-default",
        None,
    )
    .await?;
    if status != 200 || body != b"ok:/via-default" {
        return Err(types::EngineError::Other(format!(
            "unexpected default http response: status={status} body={body:?}"
        )));
    }

    let (status, body) = http_send(
        http_types::Method::Get,
        Some(outbound),
        http_authority,
        "/via-explicit",
        None,
    )
    .await?;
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
        .set_authority(Some(http_authority))
        .map_err(|()| types::EngineError::Other("set_authority failed".to_owned()))?;
    invalid_req
        .set_path_with_query(Some("/invalid-target"))
        .map_err(|()| types::EngineError::Other("set_path_with_query failed".to_owned()))?;
    let closed = system().outbound()?;
    closed.clone().abort().await;
    if !matches!(
        engine::send_http((&closed).into(), invalid_req).await,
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
    Ok(())
}

async fn check_tcp_echo(
    outbound: &types::Outbound,
    tcp_echo_raw: &str,
) -> Result<(), types::EngineError> {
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
    Ok(())
}

async fn check_subprocess(mode: &str) -> Result<(), types::EngineError> {
    let sh = |cmd: &str| process::SpawnOptions {
        program: "sh".to_owned(),
        args: vec!["-c".to_owned(), cmd.to_owned()],
        env: [("PLUMBD_TEST_STDERR".into(), "err-line".into())].into(),
        clear_env: false,
        cwd: None,
    };
    match mode {
        "echo" => {
            let (mut stdin_tx, stdin_rx) = wit_stream::new::<u8>();
            let spawned =
                process::spawn(sh("cat; echo \"$PLUMBD_TEST_STDERR\" >&2"), Some(stdin_rx))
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
            let spawned = process::spawn(sh("echo ok-after-drop"), None)
                .await
                .map_err(|err| {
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
        "expect_unsupported" => match process::spawn(sh("true"), None).await {
            Err(process::ProcessError::Unsupported) => {}
            Ok(_) => {
                return Err(types::EngineError::Other(
                    "expected ProcessError::Unsupported, but spawn succeeded".to_owned(),
                ));
            }
            Err(other) => {
                return Err(types::EngineError::Other(format!(
                    "expected ProcessError::Unsupported, got {other:?}"
                )));
            }
        },
        other => {
            return Err(types::EngineError::InvalidConfig(format!(
                "unknown PLUMBD_SUBPROCESS_MODE: {other}"
            )));
        }
    }
    Ok(())
}

fn verify_tun_routing(
    stack: &types::IpStack,
    link: types::InterfaceId,
) -> Result<(), types::EngineError> {
    let config = stack.routing()?;
    config.set_rp_filter(link, types::RpFilter::Disabled)?;
    let prefix: types::IpPrefix = "192.0.2.1/24".parse()?;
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
    Ok(())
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
        if let Some(phase) = env_var("PLUMBD_TYPED_BUCKET") {
            return storage::exercise_typed_bucket(&phase)
                .await
                .map_err(|error| types::EngineError::Other(error.to_string()));
        }
        if let Some(peer) = env_var("PLUMBD_LIFECYCLE") {
            return lifecycle::observe(&peer).await;
        }
        if env_var("PLUMBD_EXIT").is_some() {
            return Ok(());
        }
        if let Some(target) = env_var("PLUMBD_SUPPORTED_PROTOCOLS") {
            return capabilities::run(&target).await;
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

        let outbound = system().outbound()?;
        if let Some(url) = env_var("PLUMBD_RULE_URL") {
            let phase = env_var("PLUMBD_RULE_PHASE").unwrap_or_default();
            return rules::updates(&outbound, &url, &phase)
                .await
                .map_err(|e| types::EngineError::Other(format!("{e:?}")));
        }
        if let Some(authority) = env_var("PLUMBD_HTTP_CLIENT") {
            if let Some(ca) = env_var("PLUMBD_TLS_CA") {
                return network::https(
                    outbound,
                    &authority,
                    &ca,
                    env_var("PLUMBD_HTTP2").is_some(),
                )
                .await;
            }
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

        if let Some(ro_path) = env_var("PLUMBD_EXPECT_RO_FILE") {
            check_ro_file(&ro_path)?;
        }
        if let Some(upstream_dns_raw) = env_var("PLUMBD_UPSTREAM_DNS") {
            check_upstream_dns(&outbound, &upstream_dns_raw).await?;
        }
        if let Some(http_authority) = env_var("PLUMBD_HTTP_AUTHORITY") {
            check_http_interception(&outbound, &http_authority).await?;
        } else if env_var("PLUMBD_CONCURRENT_HTTP_AUTHORITY").is_some()
            || env_var("PLUMBD_REPORT_AUTHORITY").is_some()
        {
            engine::set_default_http_target(Some(&HttpTarget::from(&outbound)))?;
        }
        if let Some(tcp_echo_raw) = env_var("PLUMBD_TCP_ECHO") {
            check_tcp_echo(&outbound, &tcp_echo_raw).await?;
        }
        if let Some(mode) = env_var("PLUMBD_SUBPROCESS_MODE") {
            check_subprocess(&mode).await?;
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
            let socket = system().bind_tcp(listen.parse()?).await?;
            let protocol = if env_var("PLUMBD_INBOUND_KIND").as_deref() == Some("http") {
                default_destination = Some(target);
                types::ProtocolConfig::Http(types::HttpInboundConfig { credentials: None })
            } else {
                types::ProtocolConfig::Raw(types::RawInboundConfig {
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
            let route = relay_handler(carrier)?;
            let server = engine::create_server(
                &types::ProtocolConfig::Ss2022(types::Ss2022InboundConfig {
                    method: types::Ss2022Method::Aes128Gcm,
                    password: ss_psk.clone(),
                    users: Vec::new(),
                    udp_idle_timeout_ms: None,
                }),
                &route,
            )?;
            let ss_in = system().listen("127.0.0.1:0".parse()?, &server).await?;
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

        let backup = if let Some(server) = env_var("PLUMBD_BACKUP_HTTP") {
            Some(engine::create_outbound(&types::OutboundConfig::Http(
                types::HttpOutboundConfig {
                    server: server.parse()?,
                    credentials: None,
                    carrier: &outbound,
                },
            ))?)
        } else {
            None
        };
        let cfg = Rc::new(PolicyConfig {
            backup,
            failed_target: Cell::new(None),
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
                verify_tun_routing(&stack, link)?;
                (name, Some(stack))
            }
        };

        plumbd_policy_sdk::log!(
            types::LogLevel::Info,
            "test_policy_ready",
            "Test policy ready",
            has_stack = stack.is_some(),
            handlers = plumbd_policy_sdk::resources().handlers
        );
        if let Some(report_authority) = env_var("PLUMBD_REPORT_AUTHORITY") {
            let events = (env_var("PLUMBD_WATCH_EVENTS").as_deref() == Some("1"))
                .then(plumbd_policy_sdk::session_events);
            http_send(
                http_types::Method::Post,
                None,
                &report_authority,
                "/inbound",
                Some(reported_address.into_bytes()),
            )
            .await?;

            if let Some(mut events) = events {
                let cfg = cfg.clone();
                spawn_local(async move {
                    while let Some(ev) = events.next().await {
                        let path = match ev {
                            types::SessionEvent::Opened(snap) => {
                                format!("/event/opened/{}", snap.id.raw)
                            }
                            types::SessionEvent::Decided(snap) => {
                                format!(
                                    "/event/decided/{}/{}/{}",
                                    snap.id.raw,
                                    plumbd_policy_sdk::metrics().relay,
                                    plumbd_policy_sdk::dispatch_statistics().replies
                                )
                            }
                            types::SessionEvent::Closed(snap) if cfg.backup.is_some() => {
                                cfg.observe_close(snap)
                            }
                            types::SessionEvent::Closed(snap) => {
                                format!("/event/closed/{}", snap.id.raw)
                            }
                            types::SessionEvent::Lagged(skipped) => {
                                format!("/event/lagged/{skipped}")
                            }
                        };
                        let _ = http_send(
                            http_types::Method::Post,
                            None,
                            &report_authority,
                            &path,
                            None,
                        )
                        .await;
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
    fn observe_close(&self, snap: types::SessionSnapshot) -> String {
        use plumbd_policy_sdk::{
            IoErrorKind, SessionEnd, SessionStage, TcpOperation, TcpRelayError, TcpSide,
        };
        assert_eq!(snap.stage, SessionStage::Relaying);
        let Some(target) = snap.target.and_then(|t| t.socket_addr()) else {
            panic!("missing relay target")
        };
        assert_eq!(snap.destination.socket_addr(), Some(target));
        let reason = match snap.end {
            Some(SessionEnd::TcpRelayError(TcpRelayError {
                side,
                operation: TcpOperation::Read,
                kind: IoErrorKind::ConnectionReset,
            })) => {
                assert_eq!(
                    snap.outbound_id.map(|id| id.raw),
                    Some(self.outbound.borrow().id().raw)
                );
                match side {
                    TcpSide::Upstream => {
                        self.failed_target.set(Some(target));
                        "upstream-reset"
                    }
                    TcpSide::Client => "client-reset",
                    TcpSide::Unknown => "unknown-reset",
                }
            }
            Some(SessionEnd::Completed) => "completed",
            other => panic!("unexpected close: {other:?}"),
        };
        format!("/event/closed/{reason}/{}/{}", snap.tx_bytes, snap.rx_bytes)
    }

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
            http_send(
                http_types::Method::Get,
                None,
                authority,
                &format!("/route-barrier/{}", info.id.raw),
                None,
            )
            .await?;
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
                let next_out = system().outbound()?;
                engine::set_default_http_target(Some(&HttpTarget::from(&next_out)))?;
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
        if let (Some(backup), Some(failed)) = (&self.backup, self.failed_target.get())
            && request.destination.socket_addr() == Some(failed)
        {
            return Ok(relay(backup, request));
        }
        let outbound = self.outbound.borrow().clone();
        Ok(relay(&outbound, request))
    }
}

export_policy!(TestPolicy);
