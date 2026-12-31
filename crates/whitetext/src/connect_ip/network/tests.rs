use std::io;

use tokio::sync::Mutex;

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn prefix(s: &str) -> IpPrefix {
    let (addr, len) = s.split_once('/').unwrap();
    IpPrefix::new(ip(addr), len.parse().unwrap()).unwrap()
}

fn assigned(request_id: u64, s: &str) -> AssignedAddress {
    AssignedAddress {
        request_id,
        prefix: prefix(s),
    }
}

fn request(request_id: u64, s: &str) -> RequestedAddress {
    RequestedAddress {
        request_id,
        prefix: prefix(s),
    }
}

/// A UDP packet with don't-fragment set.
fn packet(source: &str, destination: &str, hop_limit: u8, len: usize) -> Vec<u8> {
    let mut packet = vec![0; len];
    match (ip(source), ip(destination)) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            packet[..2].copy_from_slice(&[0x45, 0]);
            packet[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            packet[6..10].copy_from_slice(&[0x40, 0, hop_limit, 17]);
            packet[12..16].copy_from_slice(&from.octets());
            packet[16..20].copy_from_slice(&to.octets());
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&u16::try_from(len - 40).unwrap().to_be_bytes());
            packet[6..8].copy_from_slice(&[17, hop_limit]);
            packet[8..24].copy_from_slice(&from.octets());
            packet[24..40].copy_from_slice(&to.octets());
        }
        _ => panic!("mixed versions"),
    }
    packet
}

struct Memory {
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
}

impl PacketDevice for Memory {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.incoming.lock().await.recv().await {
            Some(packet) if packet.is_empty() => Err(io::ErrorKind::BrokenPipe.into()),
            Some(packet) => {
                buf[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            }
            None => Ok(0),
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.outgoing.send(packet.to_vec()).await.unwrap();
        Ok(())
    }
}

struct Running {
    network: IpNetwork,
    driver: tokio::task::JoinHandle<io::Result<()>>,
    device: mpsc::Sender<Vec<u8>>,
    from_device: mpsc::Receiver<Vec<u8>>,
}

fn run(builder: IpNetworkBuilder) -> Running {
    let (device, incoming) = mpsc::channel(16);
    let (outgoing, from_device) = mpsc::channel(16);
    let (network, driver) = builder.build(Memory {
        incoming: Mutex::new(incoming),
        outgoing,
    });
    Running {
        network,
        driver: tokio::spawn(driver),
        device,
        from_device,
    }
}

fn builder() -> IpNetworkBuilder {
    IpNetwork::builder()
        .pool(AddressPool::new(prefix("192.0.2.0/29")))
        .unwrap()
        .pool(AddressPool::new(prefix("2001:db8::/64")))
        .unwrap()
}

async fn next(attachment: &Attachment) -> Vec<u8> {
    let mut buf = vec![0; MAX_PACKET];
    let len = attachment.recv(&mut buf).await.unwrap();
    buf.truncate(len);
    buf
}

fn leases(attachment: &Attachment) -> Vec<String> {
    let leases = attachment.leases.iter();
    leases.map(|lease| lease.prefix.to_string()).collect()
}

fn scope(target: ScopeTarget, ipproto: Option<u8>) -> Scope {
    Scope { target, ipproto }
}

#[tokio::test]
async fn scopes_decide_on_addresses_and_routes() {
    let routes = ["203.0.113.0/24", "10.0.0.0/8", "2001:db8:1::/48"].map(prefix);
    let Running { network, .. } = run(builder().routes(routes).exclude([prefix("10.1.0.0/16")]));
    let any = network.attach(&Scope::any(), &[]).unwrap();
    assert_eq!(leases(&any), ["192.0.2.2/32", "2001:db8::2/128"]);
    assert!(any.routes.contains(ip("10.2.0.1"), 6));
    assert!(!any.routes.contains(ip("10.1.0.1"), 6));
    assert!(!any.routes.contains(ip("198.51.100.1"), 6));
    // The router is reached by ICMP, for the probes.
    assert!(any.routes.contains(ip("2001:db8::1"), 58));
    assert!(!any.routes.contains(ip("2001:db8::1"), 6));

    let part = scope(ScopeTarget::Prefix(prefix("10.0.0.0/7")), Some(17));
    let part = network.attach(&part, &[]).unwrap();
    assert_eq!(leases(&part), ["192.0.2.3/32"]);
    assert!(part.routes.contains(ip("10.255.0.1"), 17));
    assert!(!part.routes.contains(ip("10.255.0.1"), 6));
    assert!(!part.routes.contains(ip("11.0.0.1"), 17));

    let name = || ScopeTarget::Name("target.example".to_owned());
    let resolved = ["10.1.0.1", "2001:db8:1::7", "127.0.0.1"].map(ip);
    let named = network.attach(&scope(name(), None), &resolved).unwrap();
    assert_eq!(leases(&named), ["2001:db8::3/128"]);
    assert!(named.routes.contains(ip("2001:db8:1::7"), 6));
    assert!(!named.routes.contains(ip("2001:db8:1::8"), 6));

    for (target, resolved) in [
        (name(), &resolved[..1]),
        (ScopeTarget::Prefix(prefix("10.1.0.0/16")), &[][..]),
        (ScopeTarget::Prefix(prefix("198.51.100.0/24")), &[][..]),
    ] {
        let error = network.attach(&scope(target, None), resolved).err();
        assert_eq!(error, Some(AttachError::Prohibited));
    }
}

#[tokio::test]
async fn unroutable_addresses_stay_out() {
    let routes = [IpPrefix::ALL_IPV4, IpPrefix::ALL_IPV6];
    for builder in [builder(), builder().routes(routes)] {
        let Running { network, .. } = run(builder);
        let any = network.attach(&Scope::any(), &[]).unwrap();
        for refused in [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!any.routes.contains(ip(refused), 6), "{refused}");
        }
        assert!(any.routes.contains(ip("203.0.113.1"), 6));
        let local = scope(ScopeTarget::Name("local.example".to_owned()), None);
        let error = network.attach(&local, &[ip("127.0.0.1"), ip("::1")]).err();
        assert_eq!(error, Some(AttachError::Prohibited));
    }
}

#[tokio::test]
async fn addresses_come_back() {
    let pool = AddressPool::new(prefix("192.0.2.0/30"));
    let Running { network, .. } = run(IpNetwork::builder().pool(pool).unwrap());
    let only = network.attach(&Scope::any(), &[]).unwrap();
    assert_eq!(network.tunnels(), 1);
    let full = network.attach(&Scope::any(), &[]).err();
    assert_eq!(full, Some(AttachError::NoAddress));
    drop(only);
    assert_eq!(network.tunnels(), 0);
    assert!(network.attach(&Scope::any(), &[]).is_ok());
    // No pool for the version.
    let v6 = scope(ScopeTarget::Prefix(IpPrefix::ALL_IPV6), None);
    assert_eq!(network.attach(&v6, &[]).err(), Some(AttachError::NoAddress));
}

#[tokio::test]
async fn requests_for_addresses() {
    let Running { network, .. } = run(builder().max_addresses(2));
    let one = network.attach(&Scope::any(), &[]).unwrap();
    let v4 = scope(ScopeTarget::Prefix(IpPrefix::ALL_IPV4), None);
    let two = network.attach(&v4, &[]).unwrap();
    assert_eq!(leases(&two), ["192.0.2.3/32"]);
    // Any address: the one it has answers the request.
    let answer = one.request(&[request(1, "0.0.0.0/32")]).unwrap();
    let v6 = assigned(0, "2001:db8::2/128");
    assert_eq!(answer, [assigned(1, "192.0.2.2/32"), v6]);
    assert_eq!(
        one.request(&[request(1, "0.0.0.0/32")]),
        Err(ReusedRequestId)
    );
    // Another, up to the limit; the wanted one is taken.
    let wanted = [request(2, "192.0.2.3/32"), request(3, "0.0.0.0/32")];
    let answer = one.request(&wanted).unwrap();
    assert_eq!(
        answer,
        [
            assigned(1, "192.0.2.2/32"),
            v6,
            assigned(2, "192.0.2.4/32"),
            assigned(3, "0.0.0.0/32"),
        ]
    );
    // The one from the start gives way to a wanted one that is free, and
    // only to that.
    let answer = two.request(&[request(7, "192.0.2.6/32")]).unwrap();
    assert_eq!(answer, [assigned(7, "192.0.2.6/32")]);
    let answer = one.request(&[request(4, "2001:db8:9::/64")]).unwrap();
    assert_eq!(answer[1], assigned(4, "2001:db8::2/128"));
    // A version outside of the scope.
    let answer = two.request(&[request(8, "::/128")]).unwrap();
    assert!(answer[1].is_refusal());
    // A request that fails changes nothing, wherever the ID used before is.
    let three = network.attach(&v4, &[]).unwrap();
    assert_eq!(leases(&three), ["192.0.2.5/32"]);
    let twice = [request(8, "192.0.2.3/32"), request(8, "0.0.0.0/32")];
    assert_eq!(three.request(&twice), Err(ReusedRequestId));
    drop(three);
    // What was given up is free again: .3, .5 and what `two` has.
    drop(two);
    let table = network.shared.table();
    let owned: Vec<_> = table.owners.keys().map(ToString::to_string).collect();
    let routers = ["192.0.2.1", "2001:db8::1"];
    assert_eq!(
        owned,
        [
            routers[0],
            "192.0.2.2",
            "192.0.2.4",
            routers[1],
            "2001:db8::2"
        ]
    );
    drop(table);
    let others = [(); 4].map(|()| network.attach(&v4, &[]).ok());
    assert_eq!(others.iter().flatten().count(), 3);
}

#[tokio::test]
async fn packets_reach_the_owner_of_their_address() {
    let Running {
        network,
        device,
        mut from_device,
        ..
    } = run(builder().mtu(1000));
    let one = network.attach(&Scope::any(), &[]).unwrap();
    let two = network.attach(&Scope::any(), &[]).unwrap();
    for (to, attachment) in [
        ("192.0.2.2", &one),
        ("192.0.2.3", &two),
        ("2001:db8::2", &one),
        ("2001:db8::3", &two),
    ] {
        let from = if ip(to).is_ipv4() {
            "203.0.113.1"
        } else {
            "2001:db8:1::1"
        };
        // The MTU was raised to that of IPv6.
        let sent = packet(from, to, 9, 1280);
        device.send(sent.clone()).await.unwrap();
        let received = next(attachment).await;
        assert_eq!(received.len(), sent.len());
        assert_eq!(parse_packet(&received).unwrap().hop_limit, 8);
    }
    // Packets that do not pass are reported to their senders.
    for (packet, kind) in [
        (packet("203.0.113.1", "192.0.2.2", 1, 100), 11),
        (packet("203.0.113.1", "192.0.2.2", 9, 1281), 3),
        (packet("203.0.113.1", "192.0.2.5", 9, 100), 3),
    ] {
        device.send(packet).await.unwrap();
        let error = from_device.recv().await.unwrap();
        let info = parse_packet(&error).unwrap();
        assert_eq!(
            (info.source, info.destination),
            (ip("192.0.2.1"), ip("203.0.113.1"))
        );
        assert_eq!(error[20], kind);
    }
    device
        .send(packet("2001:db8:1::1", "2001:db8::2", 9, 1281))
        .await
        .unwrap();
    assert_eq!(from_device.recv().await.unwrap()[40], 2);
    // An IPv4 packet that may be fragmented passes, garbage and packets
    // for others do not.
    device.send(vec![1, 2, 3]).await.unwrap();
    device
        .send(packet("203.0.113.1", "198.51.100.1", 9, 100))
        .await
        .unwrap();
    let mut large = packet("203.0.113.1", "192.0.2.2", 9, 1400);
    large[6] = 0;
    device.send(large).await.unwrap();
    assert_eq!(next(&one).await.len(), 1400);
    assert!(from_device.try_recv().is_err());
    one.forward(b"to the device".to_vec()).await;
    assert_eq!(from_device.recv().await.unwrap(), b"to the device");
}

#[tokio::test]
async fn hop_limits_can_be_left_to_others() {
    let Running {
        network, device, ..
    } = run(builder().decrement_hop_limit(false));
    let one = network.attach(&Scope::any(), &[]).unwrap();
    let sent = packet("203.0.113.1", "192.0.2.2", 1, 100);
    device.send(sent.clone()).await.unwrap();
    assert_eq!(next(&one).await, sent);
}

#[tokio::test]
async fn a_client_that_does_not_read_loses_packets() {
    let Running {
        network, device, ..
    } = run(builder());
    let slow = network.attach(&Scope::any(), &[]).unwrap();
    let other = network.attach(&Scope::any(), &[]).unwrap();
    for _ in 0..TUNNEL_QUEUE + 50 {
        device
            .send(packet("203.0.113.1", "192.0.2.2", 9, 100))
            .await
            .unwrap();
    }
    device
        .send(packet("203.0.113.1", "192.0.2.3", 9, 100))
        .await
        .unwrap();
    assert_eq!(next(&other).await.len(), 100);
    assert_eq!(slow.packets.lock().await.len(), TUNNEL_QUEUE);
}

#[tokio::test]
async fn networks_behind_clients() {
    let accepted = ["10.0.0.0/8", "192.0.2.0/24", "127.0.0.0/8"].map(prefix);
    let Running {
        network, device, ..
    } = run(builder().accept_routes(accepted));
    let one = network.attach(&Scope::any(), &[]).unwrap();
    let two = network.attach(&Scope::any(), &[]).unwrap();
    // Everything, of which only the accepted prefixes count, without the
    // addresses of the pools and unroutable ones.
    let everything = RouteSet::from_prefixes([IpPrefix::ALL_IPV4, IpPrefix::ALL_IPV6]);
    let ten = |s: &str| RouteSet::from_prefixes([prefix(s)]);
    assert_eq!(one.accept_routes(&ten("10.1.0.0/16")), ten("10.1.0.0/16"));
    let rest = two.accept_routes(&everything.for_protocol(6));
    assert!(rest.contains(ip("192.0.2.9"), 6));
    assert!(!rest.contains(ip("192.0.2.9"), 17));
    for refused in [
        "192.0.2.2",
        "192.0.2.7",
        "127.0.0.1",
        "11.0.0.1",
        "2001:db8::2",
    ] {
        assert!(!rest.contains_addr(ip(refused)), "{refused}");
    }
    device
        .send(packet("203.0.113.1", "10.1.0.1", 9, 100))
        .await
        .unwrap();
    assert_eq!(next(&one).await.len(), 100);
    // The range of `two` overlapped, so it got none of it.
    assert!(!rest.contains_addr(ip("10.2.0.1")));
    assert_eq!(two.accept_routes(&ten("10.2.0.0/16")), ten("10.2.0.0/16"));
    assert!(two.accept_routes(&ten("10.1.0.0/24")).is_empty());
    // A new advertisement withdraws the old one, and so does the end.
    assert!(one.accept_routes(&RouteSet::new()).is_empty());
    assert_eq!(two.accept_routes(&ten("10.1.0.0/24")), ten("10.1.0.0/24"));
    drop(two);
    assert_eq!(one.accept_routes(&ten("10.0.0.0/8")), ten("10.0.0.0/8"));
    // Too many ranges are none.
    let many = (0..=u8::MAX).flat_map(|a| (0..8).map(move |b| (a, b * 2)));
    let many = many.map(|(a, b)| IpPrefix::host(IpAddr::from([10, 0, a, b])));
    assert!(one.accept_routes(&RouteSet::from_prefixes(many)).is_empty());
    // Two addresses, and two of routers.
    assert_eq!(network.shared.table().owners.len(), 4);
}

#[tokio::test]
async fn the_end_of_the_device_ends_the_tunnels() {
    for error in [false, true] {
        let Running {
            network,
            driver,
            device,
            ..
        } = run(builder());
        let one = network.attach(&Scope::any(), &[]).unwrap();
        if error {
            device.send(Vec::new()).await.unwrap();
        }
        drop(device);
        assert_eq!(driver.await.unwrap().is_err(), error);
        assert!(next(&one).await.is_empty());
        let closed = network.attach(&Scope::any(), &[]).err();
        assert_eq!(closed, Some(AttachError::Closed));
        assert!(one.request(&[request(1, "0.0.0.0/32")]).unwrap().is_empty());
        one.forward(vec![1]).await;
    }
    // Without users, the network ends.
    let Running {
        network,
        driver,
        device,
        ..
    } = run(builder());
    let one = network.attach(&Scope::any(), &[]).unwrap();
    drop(network);
    assert!(!driver.is_finished());
    drop(one);
    driver.await.unwrap().unwrap();
    assert!(device.is_closed());
}

#[tokio::test]
async fn a_driver_that_never_runs_ends_the_network() {
    let (network, driver) = builder().build(Memory {
        incoming: Mutex::new(mpsc::channel(1).1),
        outgoing: mpsc::channel(1).0,
    });
    let one = network.attach(&Scope::any(), &[]).unwrap();
    drop(driver);
    one.closed().await;
    assert!(next(&one).await.is_empty());
    let closed = network.attach(&Scope::any(), &[]).err();
    assert_eq!(closed, Some(AttachError::Closed));
}

#[tokio::test(start_paused = true)]
async fn icmp_errors_have_a_limit_for_each_tunnel() {
    let Running { network, .. } = run(builder());
    let _one = network.attach(&Scope::any(), &[]).unwrap();
    let _two = network.attach(&Scope::any(), &[]).unwrap();
    for to in ["192.0.2.5", "192.0.2.2", "192.0.2.3"] {
        let errors = (0..100).filter(|_| {
            let mut expired = packet("203.0.113.1", to, 1, 100);
            network.shared.dispatch(&mut expired).is_some()
        });
        assert_eq!(errors.count(), 10, "{to}");
    }
}

#[tokio::test]
async fn pools_do_not_overlap() {
    let small = AddressPool::new(prefix("192.0.2.0/29"));
    let large = AddressPool::new(prefix("192.0.2.0/24"));
    for (one, other) in [(&small, &large), (&large, &small), (&small, &small)] {
        let one = IpNetwork::builder().pool(one.clone()).unwrap();
        assert!(one.pool(other.clone()).is_err());
    }
    // One may have the router of another, which nobody gets.
    let second = AddressPool::new(prefix("198.51.100.0/29"));
    let second = second.with_router(ip("192.0.2.5")).unwrap();
    let builder = IpNetwork::builder().pool(small).unwrap();
    let Running { network, .. } = run(builder.pool(second).unwrap());
    for _ in 0..3 {
        let attach = |_| network.attach(&Scope::any(), &[]).ok();
        let attached: Vec<_> = (0..20).map_while(attach).collect();
        let addresses: Vec<_> = attached.iter().flat_map(leases).collect();
        assert_eq!(addresses.len(), 4 + 6, "{addresses:?}");
        assert!(!addresses.iter().any(|a| a == "192.0.2.5/32"));
    }
}
