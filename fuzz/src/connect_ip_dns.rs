//! `connect_ip_dns`: DNS and PREF64 configuration of IP tunnels
//! (draft-ietf-masque-connect-ip-dns-07).
//!
//! The input is a selector byte, then the value of a `DNS_ASSIGN` or
//! `PREF64` capsule, or a program that makes DNS configurations. A value
//! that decodes keeps the rules of the draft, which are read off the
//! decoded configurations here again, and encodes to a value that decodes
//! equal, but for nameservers whose parameters break each other's
//! requirements. Made configurations either decode equal or are refused.
//! The template of a DNS over HTTPS service never leaves the host that the
//! nameserver authenticates as, `DnsConfiguration::select` finds what a
//! search by labels does, and NAT64 prefixes embed IPv4 addresses that they
//! find again. A `Link` that does not expect the capsules ignores them.

use core::net::{IpAddr, Ipv6Addr};

use whitetext_core::Uri;
use whitetext_core::capsule::Capsule;
use whitetext_core::connect_ip::{
    DNS_ASSIGN, DnsConfiguration, DomainName, IpCapsule, Link, Nameserver, Nat64Prefix, PREF64,
    Role, RouteSet, SvcParams,
};
use whitetext_core::uri_template::Variables;

use crate::input::Input;

/// The `connect_ip_dns` fuzz target.
pub fn connect_ip_dns(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 | 1 => dns_value(input.rest()),
        2 => nat64_value(input),
        _ => made(&mut input),
    }
}

/// Hands `value` to a client that expects it and to one that does not.
fn receive(capsule_type: u64, value: &[u8]) -> Option<Link> {
    let capsule = Capsule::new(capsule_type, value.to_vec());
    let mut link = Link::new(Role::Client);
    assert_eq!(link.receive(&capsule), Ok(None));
    link.expect_dns(true);
    let decoded = IpCapsule::decode(&capsule);
    assert_eq!(link.receive(&capsule), decoded);
    match decoded.ok()?.unwrap() {
        IpCapsule::DnsAssign(dns) => assert_eq!(link.dns(), dns),
        IpCapsule::Pref64(prefixes) => assert_eq!(link.nat64_prefixes(), prefixes),
        other => panic!("{other:?}"),
    }
    Some(link)
}

fn encode(configurations: &[DnsConfiguration]) -> Option<Vec<u8>> {
    let mut proxy = Link::new(Role::Proxy);
    assert!(proxy.assign_dns(configurations).is_err());
    proxy.advertise(RouteSet::new()).unwrap();
    let capsule = proxy.assign_dns(configurations).ok()?;
    assert_eq!(capsule.capsule_type, DNS_ASSIGN);
    Some(capsule.value)
}

fn dns_value(value: &[u8]) {
    let Some(link) = receive(DNS_ASSIGN, value) else {
        return;
    };
    let mut configurations = link.dns().to_vec();
    let nameservers = configurations.iter().flat_map(|c| &c.nameservers);
    let params = nameservers.map(|n| {
        let params = n.params.iter();
        params
            .map(|(key, value)| (key, value.to_vec()))
            .collect::<Vec<_>>()
    });
    assert!(params.eq(raw_params(value)));
    for configuration in &configurations {
        assert!(!configuration.nameservers.is_empty());
        configuration.nameservers.iter().for_each(nameserver);
        let domains = configuration.internal_domains.iter();
        domains
            .chain(&configuration.search_domains)
            .for_each(domain);
        let usable = configuration.usable_nameservers();
        assert!(usable.is_sorted_by_key(|n| n.priority));
        let all = configuration.nameservers.iter();
        assert_eq!(usable.len(), all.filter(|n| n.is_usable()).count());
    }
    select(&configurations);
    if let Some(encoded) = encode(&configurations) {
        let again = receive(DNS_ASSIGN, &encoded).unwrap();
        assert_eq!(again.dns(), configurations);
    }
    // What can be used can also be sent.
    for configuration in &mut configurations {
        configuration.nameservers.retain(Nameserver::is_usable);
    }
    configurations.retain(|c| !c.nameservers.is_empty());
    let encoded = encode(&configurations).unwrap();
    assert_eq!(receive(DNS_ASSIGN, &encoded).unwrap().dns(), configurations);
}

/// Takes `len` bytes off a valid value.
fn take<'a>(value: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, rest) = value.split_at(len);
    *value = rest;
    taken
}

/// Takes a variable-length integer (RFC 9000 §16).
fn number(value: &mut &[u8]) -> usize {
    let len = 1 << (value[0] >> 6);
    let bytes = take(value, len).iter();
    let read = bytes.fold(0_u64, |read, byte| read << 8 | u64::from(*byte));
    usize::try_from(read & (u64::MAX >> (66 - 8 * len))).unwrap()
}

/// The service parameters of each nameserver in a valid value (§3.2), in
/// the order that they are in, which has to be that of their keys, each
/// once (RFC 9460 §2.2).
fn raw_params(mut value: &[u8]) -> Vec<Vec<(u16, Vec<u8>)>> {
    let value = &mut value;
    let mut all = Vec::new();
    while !value.is_empty() {
        for _ in 0..number(value) {
            take(value, 2);
            for size in [4, 16] {
                let addresses = number(value);
                take(value, addresses * size);
            }
            let name = number(value);
            take(value, name);
            let len = number(value);
            let mut raw = take(value, len);
            let mut params = Vec::new();
            while !raw.is_empty() {
                let mut short = || u16::from_be_bytes(take(&mut raw, 2).try_into().unwrap());
                let (key, len) = (short(), short());
                params.push((key, take(&mut raw, len.into()).to_vec()));
            }
            assert!(params.is_sorted_by(|a, b| a.0 < b.0));
            all.push(params);
        }
        for _ in 0..2 {
            for _ in 0..number(value) {
                let domain = number(value);
                take(value, domain);
            }
        }
    }
    all
}

/// The rules of §3.2.
fn nameserver(nameserver: &Nameserver) {
    let params = &nameserver.params;
    let name = &nameserver.authentication_domain;
    domain(name);
    assert_ne!(nameserver.priority, 0);
    assert_eq!(params.get(SvcParams::IPV4HINT), None);
    assert_eq!(params.get(SvcParams::IPV6HINT), None);
    let has_address = nameserver.addresses().next().is_some();
    assert!(has_address || params.no_default_alpn());
    let has_alpn = params.alpn().next().is_some();
    assert_eq!(has_alpn, params.get(SvcParams::ALPN).is_some());
    assert!(!name.is_empty() || !has_alpn && !params.no_default_alpn());
    if nameserver.is_usable() {
        assert!(has_alpn || !params.no_default_alpn());
        assert!(params.mandatory().all(|key| params.get(key).is_some()));
    }

    let Some(template) = nameserver.doh_template() else {
        return;
    };
    assert!(nameserver.is_usable());
    let mut variables = Variables::new();
    variables.set("dns", "AAABAAABAAAAAAAA");
    let uri = template.expand(&variables).unwrap();
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    assert_eq!(uri.scheme().unwrap().as_str(), "https");
    let authority = uri.authority().unwrap();
    assert_eq!(authority.host(), name.as_str());
    let port = params.port().unwrap_or(443);
    assert_eq!(authority.port().unwrap_or(443), port);
    assert!(uri.path_and_query().as_str().contains("AAABAAABAAAAAAAA"));
}

fn domain(name: &DomainName) {
    let text = name.as_str();
    assert_eq!(DomainName::new(text).as_ref(), Ok(name));
    assert!(text.len() <= 253 && !text.ends_with('.'));
    assert!(!text.bytes().any(|b| b.is_ascii_uppercase()));
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-_/.".contains(&b);
    assert!(text.bytes().all(safe));
}

/// How many labels `domain` has if `name` is in it, read off the labels.
fn labels_in_common(domain: &DomainName, name: &DomainName) -> Option<usize> {
    let labels = |name: &DomainName| {
        let labels = name.as_str().rsplit('.').filter(|label| !label.is_empty());
        labels.map(str::to_owned).collect::<Vec<_>>()
    };
    let domain = labels(domain);
    labels(name).starts_with(&domain).then_some(domain.len())
}

/// Selects a configuration for some names of the configurations and one of
/// their subdomains.
fn select(configurations: &[DnsConfiguration]) {
    let domains = configurations.iter().flat_map(|c| {
        let search = c.search_domains.iter();
        search.chain(&c.internal_domains)
    });
    for domain in domains.take(8) {
        let below = DomainName::new(&format!("www.{domain}"));
        for name in [Ok(domain.clone()), below].into_iter().flatten() {
            let mut best: Option<(usize, &DnsConfiguration)> = None;
            for configuration in configurations {
                let domains = configuration.internal_domains.iter();
                let common = domains.filter_map(|d| labels_in_common(d, &name)).max();
                if let Some(common) = common
                    && best.is_none_or(|(most, _)| common > most)
                {
                    best = Some((common, configuration));
                }
            }
            let selected = DnsConfiguration::select(configurations, &name);
            let expected = best.map(|(_, configuration)| configuration);
            assert_eq!(
                selected.map(core::ptr::from_ref),
                expected.map(core::ptr::from_ref)
            );
        }
    }
}

fn nat64_value(mut input: Input<'_>) {
    let v4 = input.array::<4>().into();
    let any = Ipv6Addr::from(input.array::<16>());
    let value = input.rest();
    let Some(link) = receive(PREF64, value) else {
        let valid = |p: &[u8]| p.len() == 13 && [32, 40, 48, 56, 64, 96].contains(&p[0]);
        assert!(!value.chunks(13).all(valid));
        return;
    };
    let prefixes = link.nat64_prefixes();
    assert_eq!(prefixes.len() * 13, value.len());
    for (prefix, bytes) in prefixes.iter().zip(value.chunks(13)) {
        assert_eq!(prefix.prefix_len(), bytes[0]);
        let kept = usize::from(bytes[0] / 8);
        assert_eq!(prefix.addr().octets()[..kept], bytes[1..=kept]);
        // Bits that a prefix must not have, but that a peer may send.
        let sloppy = prefix.prefix_len() == 96 && prefix.addr().octets()[8] != 0;
        let made = Nat64Prefix::new(prefix.addr(), prefix.prefix_len()).ok();
        assert_eq!(made, (!sloppy).then_some(*prefix));
        let embedded = prefix.synthesize(v4);
        assert!(prefix.prefix().contains(IpAddr::V6(embedded)));
        assert_eq!(prefix.extract(embedded), Some(v4));
        if prefix.prefix_len() < 96 {
            assert_eq!(embedded.octets()[8], 0);
        }
        let contains = prefix.prefix().contains(IpAddr::V6(any));
        assert_eq!(prefix.extract(any).is_some(), contains);
    }
    let encoded = Link::new(Role::Proxy).assign_nat64(prefixes).unwrap();
    let again = receive(PREF64, &encoded.value).unwrap();
    assert_eq!(again.nat64_prefixes(), prefixes);
}

/// Makes configurations of parts that are often valid.
fn made(input: &mut Input<'_>) {
    let count = input.choose(3);
    let configurations: Vec<_> = (0..count)
        .map(|_| DnsConfiguration {
            nameservers: (0..input.choose(3))
                .map(|_| made_nameserver(input))
                .collect(),
            internal_domains: made_domains(input),
            search_domains: made_domains(input),
        })
        .collect();
    let Some(encoded) = encode(&configurations) else {
        return;
    };
    let link = receive(DNS_ASSIGN, &encoded).unwrap();
    assert_eq!(link.dns(), configurations);
    dns_value(&encoded);
}

fn made_domains(input: &mut Input<'_>) -> Vec<DomainName> {
    (0..input.choose(4)).map(|_| made_domain(input)).collect()
}

fn made_domain(input: &mut Input<'_>) -> DomainName {
    const LABELS: [&str; 4] = ["a", "b", "corp", "Example"];
    let labels: Vec<_> = (0..input.choose(4)).map(|_| *input.pick(&LABELS)).collect();
    DomainName::new(&labels.join(".")).unwrap()
}

fn made_nameserver(input: &mut Input<'_>) -> Nameserver {
    let mut addresses = Vec::new();
    for _ in 0..input.choose(3) {
        addresses.push(if input.bool() {
            IpAddr::from(input.array::<4>())
        } else {
            IpAddr::from(input.array::<16>())
        });
    }
    let mut params = SvcParams::new();
    for _ in 0..input.choose(6) {
        let new = params.clone();
        let set = match input.choose(6) {
            0 => new.with_alpn(
                (0..input.choose(3)).map(|_| *input.pick(&["h2", "h3", "dot", "doq", "http/1.1"])),
            ),
            1 => Ok(new.with_no_default_alpn()),
            2 => Ok(new.with_port(input.u16())),
            3 => new.with_dohpath(&String::from_utf8_lossy(input.short_field())),
            4 => new.with_mandatory([input.byte().into(), input.byte().into()]),
            _ => new.with(input.byte().into(), input.short_field().to_vec()),
        };
        params = set.unwrap_or(params);
    }
    Nameserver {
        priority: input.byte().into(),
        authentication_domain: made_domain(input),
        params,
        ..Nameserver::unencrypted(addresses)
    }
}
