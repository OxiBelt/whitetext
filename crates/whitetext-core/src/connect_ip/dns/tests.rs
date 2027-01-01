use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::*;
use crate::capsule::Capsule;
use crate::connect_ip::{IpCapsule, Link, Nat64Prefix, PREF64, Role, RouteSet};
use crate::uri_template::Variables;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn name(s: &str) -> DomainName {
    s.parse().unwrap()
}

/// The full-tunnel example (§3.6.1).
fn full_tunnel() -> DnsConfiguration {
    let mut proxy = Nameserver::encrypted(name("masque.example.org"), ["h2", "h3"]).unwrap();
    proxy.params = proxy.params.with_dohpath("/dns-query{?dns}").unwrap();
    DnsConfiguration {
        nameservers: vec![proxy],
        internal_domains: vec![DomainName::EMPTY],
        search_domains: Vec::new(),
    }
}

/// The split-tunnel example (§3.6.2).
fn split_tunnel() -> DnsConfiguration {
    DnsConfiguration {
        nameservers: vec![Nameserver::unencrypted([
            ip("192.0.2.33"),
            ip("2001:db8::1"),
        ])],
        internal_domains: vec![name("internal.corp.example")],
        search_domains: vec![name("internal.corp.example"), name("corp.example")],
    }
}

/// The value of the capsule of the full-tunnel example, put together by
/// hand.
fn full_tunnel_value() -> Vec<u8> {
    [
        &[1][..],    // Nameserver Count
        &[0, 1],     // Service Priority
        &[0, 0, 18], // no addresses, Authentication Domain Name
        b"masque.example.org",
        &[34], // Service Parameters Length
        &[0, 1, 0, 6, 2],
        b"h2",
        &[2],
        b"h3",
        &[0, 2, 0, 0], // no-default-alpn
        &[0, 7, 0, 16],
        b"/dns-query{?dns}",
        &[1, 0], // Internal Domains: the root
        &[0],    // Search Domains
    ]
    .concat()
}

/// The same of the split-tunnel example.
fn split_tunnel_value() -> Vec<u8> {
    [
        &[1, 0, 1, 1, 192, 0, 2, 33, 1][..],
        &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[0, 0], // no name, no parameters
        &[1, 21],
        b"internal.corp.example",
        &[2, 21],
        b"internal.corp.example",
        &[12],
        b"corp.example",
    ]
    .concat()
}

fn decode_value(value: Vec<u8>) -> Result<Vec<DnsConfiguration>, InvalidIpCapsule> {
    match IpCapsule::decode(&Capsule::new(DNS_ASSIGN, value))? {
        Some(IpCapsule::DnsAssign(configurations)) => Ok(configurations),
        other => panic!("{other:?}"),
    }
}

/// The value with one nameserver of `head` (priority and addresses), `name`
/// and `params`, without domains.
fn nameserver_value(head: &[u8], name: &str, params: &[u8]) -> Vec<u8> {
    let len = |bytes: &[u8]| u8::try_from(bytes.len()).unwrap();
    [
        &[1],
        head,
        &[len(name.as_bytes())],
        name.as_bytes(),
        &[len(params)],
        params,
        &[0, 0],
    ]
    .concat()
}

/// Priority 1 and the address 192.0.2.33.
const ADDRESS: &[u8] = &[0, 1, 1, 192, 0, 2, 33, 0];

#[test]
fn examples_of_the_draft() {
    for (configuration, value) in [
        (full_tunnel(), full_tunnel_value()),
        (split_tunnel(), split_tunnel_value()),
    ] {
        let capsule = IpCapsule::DnsAssign(vec![configuration.clone()]);
        let encoded = capsule.to_capsule().unwrap();
        assert_eq!(encoded.capsule_type, 0x1ACE_79EC);
        assert_eq!(encoded.value, value);
        assert_eq!(decode_value(value).unwrap(), [configuration]);
    }
    let both = [full_tunnel_value(), split_tunnel_value()].concat();
    let decoded = decode_value(both.clone()).unwrap();
    assert_eq!(decoded, [full_tunnel(), split_tunnel()]);
    // Every other prefix of the value is truncated.
    let whole = [0, full_tunnel_value().len(), both.len()];
    for len in 0..=both.len() {
        let decoded = decode_value(both[..len].to_vec());
        assert_eq!(decoded.is_ok(), whole.contains(&len), "{len}");
    }
}

#[test]
fn integers_may_be_longer_than_needed() {
    let mut value = split_tunnel_value();
    // Nameserver Count 1 in eight bytes.
    value.splice(..1, [0xc0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(decode_value(value).unwrap(), [split_tunnel()]);
    // Counts and lengths that no capsule holds.
    let huge = [0xff; 8];
    assert!(decode_value(huge.to_vec()).is_err());
    assert!(decode_value([&[1, 0, 1][..], &huge].concat()).is_err());
    assert!(decode_value([&[1][..], ADDRESS, &huge].concat()).is_err());
}

#[test]
fn malformed_nameservers() {
    let reason = |head: &[u8], name: &str, params: &[u8]| {
        let decoded = decode_value(nameserver_value(head, name, params));
        decoded.map_err(|error| error.reason())
    };
    let unencrypted = Nameserver::unencrypted([ip("192.0.2.33")]);
    let decoded = reason(ADDRESS, "", &[]).unwrap();
    assert_eq!(decoded[0].nameservers, [unencrypted]);

    let alpn = [0, 1, 0, 4, 3, b'd', b'o', b't'];
    let only = [0, 2, 0, 0];
    let encrypted = [&alpn[..], &only].concat();
    let none = [0, 1, 0, 0];
    assert!(reason(&none, "a.example", &encrypted).is_ok());
    for (head, name, params, expected) in [
        (
            &[0, 0, 0, 0][..],
            "a.example",
            &encrypted[..],
            "nameserver of priority 0",
        ),
        (&none, "", &[], "unencrypted nameserver without address"),
        (
            &none,
            "a.example",
            &alpn,
            "unencrypted nameserver without address",
        ),
        (ADDRESS, "", &alpn, "encrypted nameserver without name"),
        (ADDRESS, "", &only, "encrypted nameserver without name"),
        (ADDRESS, "a/b.example", &alpn, "invalid nameserver name"),
        (ADDRESS, "a.example.", &alpn, "invalid domain name"),
        (ADDRESS, "a b", &alpn, "invalid domain name"),
        (
            ADDRESS,
            "",
            &[0, 4, 0, 4, 1, 2, 3, 4],
            "address hint of a nameserver",
        ),
        (ADDRESS, "", &[0, 6, 0, 0], "address hint of a nameserver"),
        (ADDRESS, "", &[0, 9, 0], "truncated service parameter"),
        (ADDRESS, "", &[0, 9, 0, 1], "truncated service parameter"),
        (
            ADDRESS,
            "",
            &[0, 9, 0, 0, 0, 9, 0, 0],
            "unordered service parameters",
        ),
        (
            ADDRESS,
            "",
            &[0, 9, 0, 0, 0, 8, 0, 0],
            "unordered service parameters",
        ),
        (ADDRESS, "", &[0, 3, 0, 1, 53], "invalid port"),
        (ADDRESS, "a.example", &[0, 1, 0, 0], "invalid alpn"),
        (ADDRESS, "a.example", &[0, 1, 0, 1, 0], "invalid alpn"),
        (ADDRESS, "a.example", &[0, 1, 0, 2, 2, b'h'], "invalid alpn"),
        (
            ADDRESS,
            "a.example",
            &[0, 1, 0, 3, 1, b'h', 0],
            "invalid alpn",
        ),
        (
            ADDRESS,
            "a.example",
            &[0, 2, 0, 1, 0],
            "invalid no-default-alpn",
        ),
        (ADDRESS, "", &[0, 7, 0, 1, 0xff], "invalid dohpath"),
        (ADDRESS, "", &[0, 0, 0, 0], "invalid mandatory"),
        (ADDRESS, "", &[0, 0, 0, 1, 0], "invalid mandatory"),
        (ADDRESS, "", &[0, 0, 0, 2, 0, 0], "invalid mandatory"),
        (ADDRESS, "", &[0, 0, 0, 4, 0, 3, 0, 3], "invalid mandatory"),
        (ADDRESS, "", &[0, 0, 0, 4, 1, 0, 0, 3], "invalid mandatory"),
    ] {
        assert_eq!(
            reason(head, name, params),
            Err(expected),
            "{name} {params:?}"
        );
    }
    // No nameservers.
    assert!(decode_value(vec![0, 0, 0]).is_err());
}

#[test]
fn nameservers_that_cannot_be_used() {
    let usable = |params: &[u8]| {
        let value = nameserver_value(ADDRESS, "a.example", params);
        let mut decoded = decode_value(value).unwrap();
        let nameserver = decoded[0].nameservers.remove(0);
        let capsule = IpCapsule::DnsAssign(vec![DnsConfiguration {
            nameservers: vec![nameserver.clone()],
            ..DnsConfiguration::default()
        }]);
        (nameserver.is_usable(), capsule.to_capsule().is_ok())
    };
    let path = |path: &str| {
        let len = u8::try_from(path.len()).unwrap();
        [&[0, 7, 0, len], path.as_bytes()].concat()
    };
    assert_eq!(usable(&[0, 9, 0, 1, 7]), (true, true));
    assert_eq!(usable(&[0, 0, 0, 2, 0, 3, 0, 3, 0, 2, 0, 53]), (true, true));
    // A mandatory key that is unknown here is fine for others.
    assert_eq!(usable(&[0, 0, 0, 2, 0, 9, 0, 9, 0, 0]), (false, true));
    // Parameters that break each other's requirements are not to be sent.
    assert_eq!(usable(&[0, 0, 0, 2, 0, 3]), (false, false));
    assert_eq!(usable(&[0, 2, 0, 0]), (false, false));
    assert_eq!(usable(&[0, 3, 0, 2, 0, 0]), (false, false));
    assert_eq!(usable(&[0, 1, 0, 3, 2, b'h', b'2']), (false, false));
    assert_eq!(usable(&path("/{?dns}")), (true, true));
    assert_eq!(usable(&path("/a?b{&dns}")), (true, true));
    for wrong in [
        "",
        "/dns-query",
        "dns-query{?dns}",
        "{?dns}",
        "{/dns}",
        ".evil.example/{?dns}",
        "@evil.example/{?dns}",
        "https://evil.example/{?dns}",
        "/dns-query{#dns}",
        "/dns-query{?dns",
        "/dns-query{?dns:3}",
        "/{dns:9999}",
        "/{dns}{?dns:3}",
    ] {
        assert_eq!(usable(&path(wrong)), (false, false), "{wrong}");
        assert!(SvcParams::new().with_dohpath(wrong).is_err());
    }
}

#[test]
fn service_parameters() {
    let params = SvcParams::new()
        .with_port(8853)
        .with_alpn(["dot", "doq"])
        .and_then(|p| p.with_mandatory([SvcParams::PORT, SvcParams::ALPN]))
        .and_then(|p| p.with(0xff00, vec![1, 2, 3]))
        .unwrap();
    assert!(params.alpn().eq([&b"dot"[..], b"doq"]));
    assert!(params.mandatory().eq([1, 3]));
    assert_eq!(params.port(), Some(8853));
    assert_eq!(params.get(0xff00), Some(&[1, 2, 3][..]));
    assert!(params.iter().map(|(key, _)| key).eq([0, 1, 3, 0xff00]));
    assert!(!params.no_default_alpn() && !params.is_empty());
    assert_eq!(params.dohpath(), None);

    let new = SvcParams::new;
    assert!(new().with_alpn([""; 1]).is_err());
    assert!(new().with_alpn([[0; 256]]).is_err());
    assert!(new().with_alpn::<&str>([]).is_err());
    assert!(new().with_mandatory([]).is_err());
    assert!(new().with_mandatory([0]).is_err());
    assert!(new().with_mandatory([3, 3]).is_err());
    assert!(new().with(SvcParams::IPV4HINT, vec![192, 0, 2, 1]).is_err());
    // A value that its length field cannot hold.
    let mut nameserver = Nameserver::unencrypted([ip("192.0.2.33")]);
    nameserver.params = new().with(0xff00, vec![0; 0x1_0000]).unwrap();
    assert!(nameserver.encode(&mut Vec::new()).is_err());
}

#[test]
fn doh_templates() {
    let expand = |nameserver: &Nameserver| {
        let mut vars = Variables::new();
        vars.set("dns", "AAAB");
        nameserver.doh_template()?.expand(&vars).ok()
    };
    let mut nameserver = full_tunnel().nameservers.remove(0);
    let expected = String::from("https://masque.example.org/dns-query?dns=AAAB");
    assert_eq!(expand(&nameserver), Some(expected.clone()));
    assert!(!nameserver.is_unencrypted());
    let params = nameserver.params.clone();
    nameserver.params = params.clone().with_port(443);
    assert_eq!(expand(&nameserver), Some(expected));
    nameserver.params = params.clone().with_port(8443);
    assert_eq!(
        expand(&nameserver).as_deref(),
        Some("https://masque.example.org:8443/dns-query?dns=AAAB")
    );
    // Other transports, and one that is not usable.
    nameserver.params = params.clone().with_alpn(["dot"]).unwrap();
    assert_eq!(expand(&nameserver), None);
    nameserver.params = params.with_mandatory([9]).unwrap();
    assert_eq!(expand(&nameserver), None);
    assert_eq!(expand(&split_tunnel().nameservers[0]), None);
}

#[test]
fn domain_names() {
    let label = "a".repeat(63);
    let longest = [label.as_str(); 4].join(".")[..253]
        .trim_end_matches('.')
        .to_owned();
    for valid in ["", "a", "xn--bcher-kva.example", "_dns.x-1", &longest] {
        assert_eq!(DomainName::new(valid).unwrap().as_str(), valid);
    }
    assert_eq!(
        name("0/25.2.0.192.IN-ADDR.arpa").as_str(),
        "0/25.2.0.192.in-addr.arpa"
    );
    let long_label = "a".repeat(64);
    let long = ["a"; 128].join(".");
    for invalid in [
        ".",
        "a.",
        ".a",
        "a..b",
        "a b",
        "a\nb",
        "b\u{fc}cher.example",
        "a\\.b",
        "*.a",
        "$(a)",
        &long_label,
        &long,
    ] {
        assert_eq!(
            DomainName::new(invalid),
            Err(InvalidDomainName),
            "{invalid:?}"
        );
    }
    let corp = name("corp.example");
    for inside in [
        "corp.example",
        "Corp.Example",
        "a.corp.example",
        "a.b.corp.example",
    ] {
        assert!(corp.contains(&name(inside)), "{inside}");
    }
    for outside in ["", "example", "xcorp.example", "corp.example.org"] {
        assert!(!corp.contains(&name(outside)), "{outside}");
    }
    assert!(DomainName::EMPTY.contains(&corp) && DomainName::EMPTY.contains(&name("")));
}

#[test]
fn the_closest_configuration_is_selected() {
    let of = |domains: &[&str]| DnsConfiguration {
        internal_domains: domains.iter().map(|d| name(d)).collect(),
        ..split_tunnel()
    };
    let configurations = [
        of(&[]),
        of(&["example", "a.corp.example"]),
        of(&["corp.example"]),
        of(&["b.example", "corp.example"]),
    ];
    let selected = |configurations: &[_], s: &str| {
        let selected = DnsConfiguration::select(configurations, &name(s))?;
        configurations
            .iter()
            .position(|c| core::ptr::eq(c, selected))
    };
    for (s, expected) in [
        ("example", Some(1)),
        ("www.corp.example", Some(2)),
        ("www.a.corp.example", Some(1)),
        ("b.example", Some(3)),
        ("example.org", None),
        ("", None),
    ] {
        assert_eq!(selected(&configurations, s), expected, "{s}");
    }
    let with_root = [of(&[""]), of(&["corp.example"])];
    assert_eq!(selected(&with_root, "example.org"), Some(0));
    assert_eq!(selected(&with_root, "corp.example"), Some(1));
}

#[test]
fn nameservers_come_by_priority() {
    let at = |priority, address| Nameserver {
        priority,
        ..Nameserver::unencrypted([ip(address)])
    };
    let mut unusable = at(1, "192.0.2.9");
    unusable.params = SvcParams::new().with_port(0);
    let configuration = DnsConfiguration {
        nameservers: vec![
            at(7, "192.0.2.3"),
            unusable,
            at(2, "192.0.2.1"),
            at(7, "192.0.2.2"),
        ],
        ..DnsConfiguration::default()
    };
    let usable = configuration.usable_nameservers();
    let addresses = usable.iter().flat_map(|n| n.addresses());
    let expected = ["192.0.2.1", "192.0.2.3", "192.0.2.2"];
    assert!(addresses.eq(expected.map(ip)));
}

#[test]
fn links_keep_what_they_expect() {
    let mut proxy = Link::new(Role::Proxy);
    let mut client = Link::new(Role::Client);
    let nat64 = [Nat64Prefix::WELL_KNOWN];
    // Routes come first (§5).
    assert_eq!(
        proxy.assign_dns(&[split_tunnel()]),
        Err(InvalidIpCapsule::DNS_BEFORE_ROUTES)
    );
    proxy.advertise(RouteSet::new()).unwrap();
    let assign = proxy.assign_dns(&[split_tunnel(), full_tunnel()]).unwrap();
    let pref64 = proxy.assign_nat64(&nat64).unwrap();
    assert_eq!(pref64.capsule_type, 0x274C_0FBC);

    // Ignored, whatever they hold, until the client expects them.
    let malformed = [
        Capsule::new(DNS_ASSIGN, vec![0]),
        Capsule::new(PREF64, vec![96]),
    ];
    assert!(!client.expects_dns());
    for capsule in malformed.iter().chain([&assign, &pref64]) {
        assert_eq!(client.receive(capsule), Ok(None));
    }
    assert!(client.dns().is_empty() && client.nat64_prefixes().is_empty());

    client.expect_dns(true);
    let received = client.receive(&assign).unwrap();
    assert!(matches!(received, Some(IpCapsule::DnsAssign(_))));
    let received = client.receive(&pref64).unwrap();
    assert_eq!(received, Some(IpCapsule::Pref64(nat64.to_vec())));
    client.expect_dns(true);
    // Malformed ones abort, and change nothing.
    for capsule in &malformed {
        assert!(client.receive(capsule).is_err());
    }
    assert_eq!(client.dns(), [split_tunnel(), full_tunnel()]);
    assert_eq!(client.nat64_prefixes(), nat64);

    // The last one counts, and an empty one withdraws all.
    let assign = proxy.assign_dns(&[full_tunnel()]).unwrap();
    client.receive(&assign).unwrap();
    assert_eq!(client.dns(), [full_tunnel()]);
    let withdraw = proxy.assign_dns(&[]).unwrap();
    assert_eq!(withdraw.value, []);
    client.receive(&withdraw).unwrap();
    assert!(client.dns().is_empty());
    assert_eq!(client.nat64_prefixes(), nat64);
    client.receive(&proxy.assign_nat64(&[]).unwrap()).unwrap();
    assert!(client.nat64_prefixes().is_empty());

    client.receive(&assign).unwrap();
    client.expect_dns(false);
    assert!(client.dns().is_empty());
    assert_eq!(client.receive(&assign), Ok(None));
}
