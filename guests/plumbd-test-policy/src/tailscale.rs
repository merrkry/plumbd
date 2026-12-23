use plumbd_policy_sdk::{
    Dialer, EngineError, Outbound, PersistentMap, Tailscale, TailscaleState, engine,
    storage::BucketError, system,
};

pub async fn run(scenario: &str) -> Result<(), EngineError> {
    if scenario == "disabled" {
        assert!(matches!(engine::generate_tailscale_identity(),
            Err(EngineError::Other(message)) if message.contains("tailscale")));
        return Ok(());
    }

    let (signal, receive) = engine::tcp_pair()?;
    let signal = signal.into_io().await?;
    let control = Dialer::default()
        .ip_tcp(async |_| panic!("unexpected IP dial"))
        .domain_tcp(async move |target| {
            assert_eq!(target.host, "control.invalid");
            assert_eq!(target.port, 80);
            signal.write(vec![1]).await?;
            std::future::pending().await
        })
        .register()?;
    let relay = Dialer::default()
        .ip_tcp(async |_| panic!("unexpected relay IP dial"))
        .domain_tcp(async |_| panic!("unexpected relay hostname dial"))
        .register()?;
    if scenario == "create" || scenario == "restore" {
        return persistent(scenario, &control, &relay).await;
    }
    let socket = system().bind_udp("127.0.0.1:0".parse()?).await?;
    let addr = socket.local_addr();
    let node = || Tailscale::builder("ts", &control, &relay);
    assert!(matches!(
        node().identity(&[]).bind(socket, None).await,
        Err(EngineError::InvalidConfig(_))
    ));
    assert!(matches!(
        node().persistent_identity("office").bind_system().await,
        Err(EngineError::Other(message)) if message.contains("identity storage")
    ));
    let socket = system().bind_udp(addr).await?;
    let device = node()
        .ephemeral_identity()
        .control_url("http://control.invalid")
        .hostname("guest")
        .bind(socket, None)
        .await?;
    let builder = engine::new_ip_stack()?;
    let node = builder.attach(device)?;
    let network = node.network();
    let dns = node.dns();
    let names = node.resolver()?;
    assert!(matches!(network.state, TailscaleState::Connecting));
    let stack = builder.start(engine::new_ip_routing()?)?;
    assert_eq!(receive.into_io().await?.read(1).await?, [1]);
    let copy = node.clone();
    let (stopped, _) =
        futures_util::future::join(copy.wait_network(network.version), stack.abort()).await;
    assert!(matches!(stopped.state, TailscaleState::Stopped));
    assert!(node.wait_dns(dns.version).await.stopped);
    assert!(matches!(
        node.authorization().await.state,
        TailscaleState::Stopped
    ));
    assert!(matches!(node.ready().await.state, TailscaleState::Stopped));
    assert!(names.resolve("peer.test").await.is_err());
    // The guest is still running and can reuse the released underlay.
    system().bind_udp(addr).await?;
    Ok(())
}

async fn persistent(
    scenario: &str,
    control: &Outbound,
    relay: &Outbound,
) -> Result<(), EngineError> {
    let open = || PersistentMap::<(), Vec<u8>>::open("tailscale.identity.office");
    let storage_error = |err: BucketError| EngineError::Other(err.to_string());
    let node = || Tailscale::builder(scenario, control, relay).persistent_identity("office");
    if scenario == "create" {
        let _device = node().bind_system().await?;
        // A new identity must already be durable before starting the stack.
        let keys = open().await.map_err(storage_error)?;
        assert!(!keys[&()].is_empty());
        return Ok(());
    }

    let before = open().await.map_err(storage_error)?;
    let saved = before[&()].clone();
    // Supplying the same bytes explicitly must work while the bucket is open.
    drop(
        Tailscale::builder("manual", control, relay)
            .identity(&saved)
            .bind_system()
            .await?,
    );
    drop(before);
    let _device = node().bind_system().await?;
    let mut keys = open().await.map_err(storage_error)?;
    assert!(keys[&()] == saved);
    keys.insert((), vec![0]);
    keys.flush().await.map_err(storage_error)?;
    drop(keys);
    assert!(matches!(
        node().bind_system().await,
        Err(EngineError::InvalidConfig(_))
    ));
    assert!(open().await.map_err(storage_error)?[&()] == [0]);
    Ok(())
}
