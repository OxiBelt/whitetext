//! DNS and PREF64 configuration of IP tunnels
//! (draft-ietf-masque-connect-ip-dns-07) between the high-level client and
//! a server that accepts the tunnels itself, or `IpProxy`.

#![cfg(all(feature = "h1", feature = "connect-ip-dns"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod ip_support;
mod tls_support;

use std::time::Duration;

use ip_support::{Memory, clients, prefix, start, template};
use tokio::sync::mpsc;
use whitetext::capsule::{Accept, Capsule, Tunnel};
use whitetext::client::Client;
use whitetext::connect_ip::{
    AddressPool, DNS_ASSIGN, DnsConfiguration, InvalidIpCapsule, IpEvent, IpNetwork,
    IpNetworkBuilder, IpTunnel, Nameserver, Nat64Prefix, PREF64, Role, RouteSet, Scope,
    ScopeTarget, UPGRADE_TOKEN,
};
use whitetext::server::IpProxy;
use whitetext::{Body, ErrorKind, Request, Response, ResponseHead, StatusCode};

const LIMIT: Duration = Duration::from_secs(20);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(LIMIT, future).await.unwrap()
}

async fn next(tunnel: &mut IpTunnel) -> IpEvent {
    within(tunnel.recv()).await.unwrap().unwrap()
}

/// Serves `connect-ip` requests without a look at them, and answers others
/// with their path and query: the port, and the tunnels.
async fn server() -> (u16, mpsc::UnboundedReceiver<Tunnel>) {
    let (out, tunnels) = mpsc::unbounded_channel();
    let service = move |request: Request<Body>| {
        let out = out.clone();
        async move {
            let path = request.head.path.clone().unwrap();
            if path.path() == "/dns-query" {
                let head = ResponseHead::new(StatusCode::OK);
                return Response::new(head, Body::full(path.as_str().to_owned()));
            }
            let accept = match Accept::read(request, UPGRADE_TOKEN) {
                Ok(accept) => accept,
                Err(refusal) => return refusal,
            };
            let (response, upgrade) = accept.accept();
            tokio::spawn(async move { out.send(upgrade.await.unwrap()) });
            response
        }
    };
    (start(service).await, tunnels)
}

/// A tunnel of `client`, and the other end.
async fn open(
    client: &Client,
    port: u16,
    tunnels: &mut mpsc::UnboundedReceiver<Tunnel>,
) -> (IpTunnel, Tunnel) {
    let (template, scope) = (template(port), Scope::any());
    let tunnel = within(client.connect_ip(&template, &scope)).await;
    let tunnel = tunnel.unwrap();
    (tunnel, within(tunnels.recv()).await.unwrap())
}

fn split() -> DnsConfiguration {
    let addresses = ["192.0.2.33", "2001:db8::1"].map(|a| a.parse().unwrap());
    DnsConfiguration {
        nameservers: vec![Nameserver::unencrypted(addresses)],
        internal_domains: vec!["internal.corp.example".parse().unwrap()],
        search_domains: vec!["corp.example".parse().unwrap()],
    }
}

#[tokio::test]
async fn configurations_replace_each_other() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let (mut client, proxy) = open(&client, port, &mut tunnels).await;
        let mut proxy = IpTunnel::new(proxy, Role::Proxy);
        let nat64 = [Nat64Prefix::WELL_KNOWN];
        // Routes come first.
        let error = proxy.assign_dns(&[split()]).await.unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::IpCapsule(InvalidIpCapsule::DNS_BEFORE_ROUTES)
        ));
        let routes = RouteSet::from_prefixes([prefix("192.0.2.0/24")]);
        proxy.advertise_routes(routes.clone()).await.unwrap();
        // Nobody expects these yet.
        proxy.assign_dns(&[split()]).await.unwrap();
        proxy.assign_nat64(&nat64).await.unwrap();
        proxy.advertise_routes(routes.clone()).await.unwrap();
        for _ in 0..2 {
            assert_eq!(next(&mut client).await, IpEvent::Routes(routes.clone()));
        }
        assert!(client.link().dns().is_empty());

        client.expect_dns(true);
        proxy.assign_dns(&[split()]).await.unwrap();
        proxy.assign_nat64(&nat64).await.unwrap();
        assert_eq!(next(&mut client).await, IpEvent::Dns(vec![split()]));
        assert_eq!(next(&mut client).await, IpEvent::Nat64(nat64.to_vec()));
        assert_eq!(client.link().dns(), [split()]);
        assert_eq!(client.link().nat64_prefixes(), nat64);
        proxy.assign_dns(&[]).await.unwrap();
        assert_eq!(next(&mut client).await, IpEvent::Dns(Vec::new()));
        assert!(client.link().dns().is_empty());

        // The client may have some for the proxy, which ignores it.
        client.advertise_routes(RouteSet::new()).await.unwrap();
        client.assign_dns(&[split()]).await.unwrap();
        client.finish().await.unwrap();
        assert_eq!(next(&mut proxy).await, IpEvent::Routes(RouteSet::new()));
        assert!(within(proxy.recv()).await.is_none());
    }
}

#[tokio::test]
async fn bad_capsules_matter_only_when_expected() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        for bad in [
            Capsule::new(DNS_ASSIGN, vec![0]),
            Capsule::new(PREF64, vec![96]),
            Capsule::new(DNS_ASSIGN, vec![0; 70_000]),
            Capsule::new(PREF64, vec![0; 70_000]),
        ] {
            for expected in [false, true] {
                let (mut client, mut proxy) = open(&client, port, &mut tunnels).await;
                client.expect_dns(expected);
                let too_long = bad.value.len() > 60_000;
                let bad = bad.clone();
                let sending = tokio::spawn(async move {
                    // The client may stop reading.
                    let _ = proxy.send(&bad).await;
                    let _ = proxy.finish().await;
                    proxy
                });
                let received = within(client.recv()).await;
                if expected {
                    let error = received.unwrap().unwrap_err();
                    let ErrorKind::IpCapsule(reason) = error.kind() else {
                        panic!("{error}");
                    };
                    assert_eq!(*reason == InvalidIpCapsule::TOO_LONG, too_long);
                    assert!(client.recv().await.is_none());
                } else {
                    assert!(received.is_none(), "{received:?}");
                }
                drop(client);
                within(sending).await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn relays_pass_configurations_on() {
    let (port, mut tunnels) = server().await;
    for client in clients() {
        let (mut client, proxy) = open(&client, port, &mut tunnels).await;
        let mut proxy = IpTunnel::new(proxy, Role::Proxy);
        client.expect_dns(true);
        let (device, _to_device, _from_device) = Memory::new();
        let (events, mut seen) = mpsc::unbounded_channel();
        let relay = tokio::spawn(client.relay(device, move |event| {
            events.send(event.clone()).unwrap();
        }));
        proxy.advertise_routes(RouteSet::new()).await.unwrap();
        proxy.assign_dns(&[split()]).await.unwrap();
        proxy.assign_nat64(&[]).await.unwrap();
        for expected in [
            IpEvent::Routes(RouteSet::new()),
            IpEvent::Dns(vec![split()]),
            IpEvent::Nat64(Vec::new()),
        ] {
            assert_eq!(within(seen.recv()).await, Some(expected));
        }
        proxy.finish().await.unwrap();
        within(relay).await.unwrap().unwrap();
    }
}

/// Queries to the proxy itself go over the connection of the tunnel, not
/// through the tunnel (§3.5).
#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn dns_over_https_shares_the_connection() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::{TcpListener, TcpStream};
    use whitetext::connect_ip::DomainName;
    use whitetext::uri_template::Variables;

    let (server, mut tunnels) = server().await;
    // Counts the connections to the server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut to = TcpStream::connect(("127.0.0.1", server)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
            });
        }
    });

    let client = clients().pop().unwrap();
    let (mut tunnel, proxy) = open(&client, port, &mut tunnels).await;
    let mut proxy = IpTunnel::new(proxy, Role::Proxy);
    // The host of `template`, as a name that the grammar allows.
    let host = DomainName::new("127.0.0.1").unwrap();
    let mut nameserver = Nameserver::encrypted(host, ["h2"]).unwrap();
    let params = nameserver.params.with_port(port);
    nameserver.params = params.with_dohpath("/dns-query{?dns}").unwrap();
    let configuration = DnsConfiguration {
        nameservers: vec![nameserver],
        internal_domains: vec![DomainName::EMPTY],
        search_domains: Vec::new(),
    };
    tunnel.expect_dns(true);
    proxy.advertise_routes(RouteSet::new()).await.unwrap();
    proxy.assign_dns(&[configuration]).await.unwrap();
    assert_eq!(next(&mut tunnel).await, IpEvent::Routes(RouteSet::new()));
    let IpEvent::Dns(received) = next(&mut tunnel).await else {
        panic!("no configuration");
    };
    let name = "www.example.com".parse().unwrap();
    let selected = DnsConfiguration::select(&received, &name).unwrap();
    let template = selected.usable_nameservers()[0].doh_template().unwrap();
    let mut variables = Variables::new();
    variables.set("dns", "AAABAAABAAAAAAAA");
    let uri = template.expand(&variables).unwrap();
    let answer = within(client.get(&uri)).await.unwrap();
    let body = within(answer.body.collect()).await.unwrap();
    assert_eq!(body, b"/dns-query?dns=AAABAAABAAAAAAAA");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// A network of IPv4 that routes 192.0.2.0/24.
fn network() -> IpNetworkBuilder {
    IpNetwork::builder()
        .pool(AddressPool::new(prefix("198.51.100.0/24")))
        .unwrap()
        .routes([prefix("192.0.2.0/24")])
}

/// Serves the network of `builder`, and returns it with the port.
async fn proxy(builder: IpNetworkBuilder) -> (IpNetwork, u16) {
    let (device, into, _) = Memory::new();
    let (network, driver) = builder.build(device);
    tokio::spawn(async move {
        // Closes the device when dropped.
        let _into = into;
        driver.await
    });
    let not_found = |_: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
    };
    let port = start(IpProxy::new(template(1), network.clone(), not_found)).await;
    (network, port)
}

/// Opens a tunnel that expects DNS configurations, and reads the addresses
/// and routes, which come first.
async fn begin(client: &Client, port: u16, scope: &Scope) -> IpTunnel {
    let tunnel = within(client.connect_ip(&template(port), scope)).await;
    let mut tunnel = tunnel.unwrap();
    tunnel.expect_dns(true);
    assert!(matches!(next(&mut tunnel).await, IpEvent::Addresses(_)));
    assert!(matches!(next(&mut tunnel).await, IpEvent::Routes(_)));
    tunnel
}

/// Ends a tunnel over which nothing more came.
async fn end(mut tunnel: IpTunnel) {
    tunnel.finish().await.unwrap();
    assert!(within(tunnel.recv()).await.is_none());
}

/// `IpProxy` tells its clients, and those whose tunnels are open when the
/// configuration changes.
#[tokio::test]
async fn proxies_announce_their_configuration() {
    let nat64 = Nat64Prefix::WELL_KNOWN;
    let invalid = DnsConfiguration::default();
    let builder = network();
    assert!(builder.clone().dns([invalid.clone()]).is_err());
    let builder = builder.dns([split()]).unwrap().nat64([nat64]).unwrap();
    let (network, port) = proxy(builder).await;
    for client in clients() {
        let mut tunnel = begin(&client, port, &Scope::any()).await;
        assert_eq!(next(&mut tunnel).await, IpEvent::Dns(vec![split()]));
        assert_eq!(next(&mut tunnel).await, IpEvent::Nat64(vec![nat64]));

        assert!(network.set_dns([invalid.clone()]).is_err());
        network.set_nat64([nat64]).unwrap();
        network.set_dns([split(), split()]).unwrap();
        // Only what changed.
        assert_eq!(
            next(&mut tunnel).await,
            IpEvent::Dns(vec![split(), split()])
        );
        network.set_dns([]).unwrap();
        assert_eq!(next(&mut tunnel).await, IpEvent::Dns(Vec::new()));
        network.set_nat64([]).unwrap();
        assert_eq!(next(&mut tunnel).await, IpEvent::Nat64(Vec::new()));

        // Another client is told of nothing to withdraw.
        let mut other = begin(&client, port, &Scope::any()).await;
        network.set_dns([split()]).unwrap();
        for tunnel in [&mut tunnel, &mut other] {
            assert_eq!(next(tunnel).await, IpEvent::Dns(vec![split()]));
        }
        network.set_nat64([nat64]).unwrap();
        for tunnel in [&mut tunnel, &mut other] {
            assert_eq!(next(tunnel).await, IpEvent::Nat64(vec![nat64]));
        }

        // The proxy does not mind what a client sends.
        tunnel.advertise_routes(RouteSet::new()).await.unwrap();
        tunnel.assign_dns(&[split()]).await.unwrap();
        for tunnel in [tunnel, other] {
            end(tunnel).await;
        }
    }
}

/// The draft is not for tunnels of a flow of packets (§1).
#[tokio::test]
async fn flows_get_no_configuration() {
    let builder = network();
    let (_network, port) = proxy(builder.dns([split()]).unwrap()).await;
    let client = clients().remove(0);
    let to = |target: &str| ScopeTarget::Prefix(prefix(target));
    for (target, ipproto, expected) in [
        (ScopeTarget::Any, None, true),
        (to("192.0.2.0/25"), None, true),
        (ScopeTarget::Any, Some(17), false),
        (to("192.0.2.0/25"), Some(17), false),
        (to("192.0.2.33/32"), None, false),
    ] {
        let scope = Scope { target, ipproto };
        let mut tunnel = begin(&client, port, &scope).await;
        if expected {
            assert_eq!(next(&mut tunnel).await, IpEvent::Dns(vec![split()]));
        }
        end(tunnel).await;
    }
}
