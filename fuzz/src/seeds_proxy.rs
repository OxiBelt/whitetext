//! Seeds of the proxy and tunnel targets (`proxy_fields`,
//! `capsule_stream`, `connect_tcp_stream`, `masque_templates`,
//! `udp_ecn_dscp`, `connect_ip_packets`, `connect_ip_link`,
//! `connect_ip_routes`, `datagram_compression_packets`,
//! `datagram_compression_tunnel`, `webtransport_capsules`,
//! `webtransport_session`, `bhttp_message`).

use whitetext_core::webtransport::{Capsule, Direction, StreamId, encode_datagram, encode_stream};

use crate::input::put_short_field;

fn lines(selector: u8, lines: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![selector, u8::try_from(lines.len()).unwrap()];
    for line in lines {
        put_short_field(&mut out, line);
    }
    out
}

fn with(selector: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(rest);
    out
}

pub(crate) fn proxy_fields() -> Vec<Vec<u8>> {
    vec![
        lines(0, &[b"for=192.0.2.60;proto=http;by=203.0.113.43"]),
        lines(
            0,
            &[
                br#"for="[2001:db8:cafe::17]:4711""#,
                b"for=_hidden, for=unknown",
            ],
        ),
        lines(0, &[br#"host="example.com:8080";ext="a\"b""#]),
        lines(
            1,
            &[b"ExampleCDN; error=connection_timeout; next-hop=backend.example.org"],
        ),
        lines(
            1,
            &[
                br#"r34.example.net; error=http_request_error; details="x""#,
                b"proxy; received-status=503",
            ],
        ),
        lines(1, &[b"proxy; next-hop-aliases=\"a.example,b.example\""]),
        lines(
            2,
            &[b"foo123.foocdn.example, barcdn.example; trace=\"abcdef\""],
        ),
        lines(
            2,
            &[
                b"AnotherCDN; abc=123; def=\"456\"",
                b"foo123.foocdn.example",
            ],
        ),
        with(3, b"/.well-known/masque/udp/192.0.2.6/443/"),
        with(3, b"/.well-known/security.txt"),
        with(3, b"/.well-known//x"),
    ]
}

pub(crate) fn capsule_stream() -> Vec<Vec<u8>> {
    let seed = |max: u16, split: u16, stream: &[u8]| {
        let mut out = max.to_be_bytes().to_vec();
        out.extend_from_slice(&split.to_be_bytes());
        out.extend_from_slice(stream);
        out
    };
    vec![
        // DATAGRAM with Context ID 0 and a UDP payload, then an unknown type.
        seed(64, 3, b"\x00\x06\x00hello\x3f\x00"),
        // An oversized capsule is skipped across the split.
        seed(2, 4, b"\x01\x08abcdefgh\x00\x01\x00"),
        // Two-byte type and length, a truncated last capsule.
        seed(1024, 1, b"\x40\x00\x40\x03abc\x00\x05ab"),
        // An IP packet in a DATAGRAM (RFC 9484 §6).
        seed(1024, 0, b"\x00\x15\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\x11\x00\x00\xc0\x00\x02\x01\xc0\x00\x02\x02"),
    ]
}

pub(crate) fn connect_tcp_stream() -> Vec<Vec<u8>> {
    let seed = |max: u16, a: u16, b: u16, stream: &[u8]| {
        let mut out = max.to_be_bytes().to_vec();
        out.extend_from_slice(&a.to_be_bytes());
        out.extend_from_slice(&b.to_be_bytes());
        out.extend_from_slice(stream);
        out
    };
    vec![
        // DATA "abc" (Figure 1), an empty DATA, FINAL_DATA "end".
        seed(16, 2, 6, b"\x08\x03abc\x08\x00\x09\x03end"),
        // An unknown capsule, one skipped across the splits, an empty
        // FINAL_DATA, and another capsule after it.
        seed(4, 3, 9, b"\x2a\x02hi\x2b\x08abcdefgh\x09\x00\x2c\x00"),
        // A DATA capsule with a two-byte length, cut short.
        seed(0, 1, 40, b"\x08\x40\x40abcdef"),
        // DATA after FINAL_DATA.
        seed(0, 0, 0, b"\x09\x01z\x08\x01y"),
        // No FINAL_DATA: an abrupt end.
        seed(0, 5, 5, b"\x08\x05hello"),
    ]
}

pub(crate) fn masque_templates() -> Vec<Vec<u8>> {
    let seed = |selector: u8, template: &[u8], path: &[u8]| {
        let mut out = vec![selector];
        put_short_field(&mut out, template);
        out.extend_from_slice(path);
        out
    };
    vec![
        seed(
            0,
            b"https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
            b"/.well-known/masque/udp/192.0.2.6/443/",
        ),
        seed(
            0,
            b"https://proxy.example.org:4443/masque?h={target_host}&p={target_port}",
            b"/masque?h=2001%3Adb8%3A%3A42&p=53",
        ),
        seed(
            0,
            b"https://proxy.example.org:4443/masque{?target_host,target_port}",
            b"/.well-known/masque/udp/example.com/8080/",
        ),
        seed(
            1,
            b"https://example.org/.well-known/masque/ip/{target}/{ipproto}/",
            b"/.well-known/masque/ip/192.0.2.0%2F24/17/",
        ),
        seed(
            1,
            b"https://proxy.example/ip{?target,ipproto}",
            b"/.well-known/masque/ip/*/*/",
        ),
        seed(
            1,
            b"https://proxy.example/ip",
            b"/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/6/",
        ),
        // Figure 2 and Figure 5 of draft-ietf-httpbis-connect-tcp-18.
        seed(
            2,
            b"https://example.com/proxy{?target_host,target_port}",
            b"/proxy?target_host=192.0.2.1&target_port=443",
        ),
        seed(
            2,
            b"https://example.com/proxy{?target_host,target_port}",
            b"/.well-known/masque/tcp/2001%3Adb8%3A%3A1/443/",
        ),
    ]
}

pub(crate) fn connect_ip_packets() -> Vec<Vec<u8>> {
    // An IPv4 header with a valid checksum, TTL 64, UDP.
    let mut v4 = vec![
        0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];
    let sum: u32 = v4
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from(folded & 0xffff).unwrap();
    v4[10..12].copy_from_slice(&checksum.to_be_bytes());
    v4.extend_from_slice(&[0; 8]);
    // IPv6 with a Hop-by-Hop header before TCP.
    let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 0, 64];
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v6.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    vec![
        // ADDRESS_ASSIGN: Request ID 0, 192.0.2.1/32.
        with(0, &[0x00, 4, 192, 0, 2, 1, 32]),
        // ADDRESS_REQUEST: Request ID 1, 2001:db8::/64.
        with(
            1,
            &[
                0x01, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64,
            ],
        ),
        // ROUTE_ADVERTISEMENT: two ordered IPv4 ranges.
        with(
            2,
            &[
                4, 10, 0, 0, 0, 10, 0, 0, 255, 0, 4, 10, 0, 1, 0, 10, 0, 1, 255, 6,
            ],
        ),
        with(3, &v4),
        with(3, &v6),
        with(
            3,
            &[
                0x45, 0, 0, 20, 0, 0, 0, 0, 1, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ],
        ),
    ]
}

pub(crate) fn udp_ecn_dscp() -> Vec<Vec<u8>> {
    let field = |start: &[u8], lines: &[&[u8]]| {
        let mut out = start.to_vec();
        out.push(u8::try_from(lines.len()).unwrap());
        for line in lines {
            put_short_field(&mut out, line);
        }
        out
    };
    let assign = [46 << 2, 8, 10, 12, 14, 0, 0, 0x40, 16, 18, 20];
    let capsule = |capsule_type: u8, value: &[u8]| {
        let mut out = vec![capsule_type];
        put_short_field(&mut out, value);
        out
    };
    // A proxy without DSCPs of its own, then a client's assignments, what
    // it closes, and payloads of the proxy.
    let peer = [
        field(&[2, 1, 0], &[b"(0 0 2 4 6)"]),
        vec![2],
        capsule(0, &assign[..5]),
        vec![0, 0xb9, 3],
        capsule(2, &[10]),
        vec![0, 0xb9, 1, 0xb8, 0, 3],
    ];
    vec![
        field(&[0], &[b"(46 8 10 12 14), (0 0 2 4 6)"]),
        field(&[0], &[b"(46 8 10;a 12 14);b=2", b"", b"(0 0 2 4 6)"]),
        [vec![1], capsule(0, &assign)].concat(),
        [vec![1], capsule(1, &assign[..5])].concat(),
        [vec![1], capsule(2, &[0x40, 10])].concat(),
        peer.concat(),
        // Two ends that send, deliver late and close.
        vec![
            3, 1, 0xb8, 0, 0, 0xb9, 1, 0x23, 3, 0xb9, 6, 0xb8, 5, 5, 4, 7, 0x20, 4, 2, 0x23, 0,
            0xbb, 5,
        ],
    ]
}

pub(crate) fn connect_ip_link() -> Vec<Vec<u8>> {
    // The proxy assigns 10.0.0.2/32 and advertises 10.0.0.8 to 10.0.0.12,
    // then the client sends UDP to 10.0.0.9, ICMP from another address and
    // a raw packet that is none.
    let assign = [0, 1, 0, 0x02, 0];
    let advertise = [2, 1, 0x08, 0x0c, 0];
    let udp = [8, 0x02, 9, 0x09, 9, 17, 0x40, 2, 1, 2, 0, 0x01, 5];
    let forged = [9, 0x03, 9, 0x09, 9, 1, 0x40, 1, 8, 0, 0x01, 3];
    // The proxy at 2001:db8::1 probes the MTU.
    let probed = [7, 0, 3, 0x45, 0, 0, 0x81, 0, 0, 7, 0, 1, 0x82];
    // The client asks for an address and advertises a route of its own,
    // of which the proxy accepts a part.
    let request = [6, 1, 0x02, 0];
    let site = [3, 1, 0x82, 0x8a, 0, 5, 0, 0x82, 2];
    vec![
        [&assign[..], &advertise, &udp, &forged].concat(),
        [&request[..], &assign, &probed].concat(),
        [&advertise[..], &site, &udp].concat(),
    ]
}

pub(crate) fn connect_ip_routes() -> Vec<Vec<u8>> {
    vec![
        // Two prefixes, without a part, within another, ICMP to a host.
        vec![
            0, 1, 2, 0x00, 4, 0x80, 0x85, 0, 0x05, 0, 1, 0x00, 3, 4, 0x15,
        ],
        // Ranges for all protocols, TCP and UDP, then one protocol of them.
        vec![
            0, 0, 3, 0x00, 0x03, 0, 0x05, 0x06, 2, 0x05, 0x09, 3, 5, 2, 3,
        ],
        // An intersection with prefixes, then IPv6 only.
        vec![0, 1, 1, 0x00, 5, 2, 1, 2, 0x02, 1, 0x88, 1, 6, 0],
        // A pool of eight addresses: leases, one of them asked for, returns.
        vec![1, 0x00, 3, 0, 0, 3, 2, 0x05, 0, 3, 0, 1, 3, 3, 3, 3],
        // A pool of prefixes with a router of its own.
        vec![1, 0x80, 5, 1, 2, 1, 0x8f, 3, 3, 0, 0, 3, 1, 0x82, 0],
    ]
}

pub(crate) fn datagram_compression_packets() -> Vec<Vec<u8>> {
    // Each layout: all fields that apply to one flow, a template of two
    // segments, a checksum offload and a packet with four bytes of data.
    let packet = |layout, fields: u16, offload, flow: u8| {
        let fields = fields.to_be_bytes();
        let template = [2, 12, 7, 10, 10, 10, 10, 10, 10, 10, 10, 0, 1, 0xc0, 0];
        let flow = [offload, 5, 220, 1, flow << 5 | 4, 1, 2, 3, 4, 0];
        [&[2, layout, fields[0], fields[1]][..], &template, &flow].concat()
    };
    let capsule = |kind: u8, value: &[u8]| [&[1, kind], value].concat();
    vec![
        with(
            0,
            b"max-templates=8, max-templates-segments=4, derived=(0 1 4 7), checksum, mtu=1500",
        ),
        with(0, b"derived=(0 99);x=1, checksum=?0, other=\"a\""),
        // Context 2 with the next context 0 and the segments (0, "ab") and
        // (8, "c"), then its acknowledgement and closure.
        capsule(0, &[2, 0, 0, 2, b'a', b'b', 8, 1, b'c']),
        capsule(1, &[2]),
        capsule(2, &[2]),
        // Derived fields, and a checksum at 26 of the bytes from 20 on.
        capsule(3, &[4, 2, 0, 2, 4, 7]),
        capsule(6, &[6, 4, 20, 26]),
        // UDP and TCP over IPv4, then IPv6, then opaque.
        packet(1, 0b00_1001_0101, 0, 3),
        packet(1, 0b00_0011_0001, 1, 1),
        packet(2, 0b01_0000_1010, 3, 2),
        packet(1, 0b00_0100_0010, 2, 0),
        packet(0, 0, 4, 0),
    ]
}

pub(crate) fn datagram_compression_tunnel() -> Vec<Vec<u8>> {
    // Templates, all derived fields and checksums at both ends, no limit.
    let all = |layout| [layout, 0x23, 0x01, 0xff, 0x23, 0x01, 0xff];
    let end = |proxy: u8, op: u8| op | proxy << 7;
    // The end sends a packet of the flow, and both read until all is there.
    let packet = |proxy, flow: u8| {
        let read = [end(1 - proxy, 40), end(1 - proxy, 40), end(1 - proxy, 40)];
        let acknowledged = [end(proxy, 40), end(proxy, 40)];
        [
            &[end(proxy, 0), flow << 5 | 2, 7, 8, 0][..],
            &read,
            &acknowledged,
        ]
        .concat()
    };
    let flow = |proxy, flow| packet(proxy, flow).repeat(6);
    // A template by hand, a packet through it, and the other end closes it
    // with another one on the way.
    let by_hand = [
        &[end(0, 90), 0, 0, 1, 12, 7, 10, 10, 10, 10, 10, 10, 10, 10][..],
        &[end(0, 100), 1, 3 << 5 | 2, 7, 8, 0, end(1, 40), end(1, 40)],
        &[end(0, 100), 1, 3 << 5 | 2, 7, 8, 0, end(1, 108), 2],
    ]
    .concat();
    vec![
        [&all(1)[..], &flow(0, 3), &flow(1, 1), &flow(0, 2)].concat(),
        [&all(2)[..], &flow(1, 0), &flow(0, 7)].concat(),
        // Opaque payloads, whose common bytes are learned.
        [&all(0)[..], &packet(0, 2).repeat(12)].concat(),
        [&all(1)[..], &by_hand, &flow(0, 3)].concat(),
        // One template and a small limit: an idle one makes room.
        [
            &[1, 0x41, 0, 0, 60, 0x41, 0, 0, 60][..],
            &flow(0, 3),
            &[80, 0xff, 0xff],
            &flow(0, 7),
        ]
        .concat(),
        // Capsules and datagrams of no sender.
        [
            &all(1)[..],
            &[112, 1, 0, 3, 3, 0, 2, 4, 3, 3, 3, 1, 1, 120, 2, 2, 1],
        ]
        .concat(),
    ]
}

pub(crate) fn bhttp_message() -> Vec<Vec<u8>> {
    let hex = |s: &str| -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    vec![
        // RFC 9292 Figure 8 (known-length request).
        with(
            0,
            &hex(
                "00034745 54056874 74707300 0a2f6865 6c6c6f2e 74787440 6c0a7573
            65722d61 67656e74 34637572 6c2f372e 31362e33 206c6962 6375726c 2f372e31 362e3320
            4f70656e 53534c2f 302e392e 376c207a 6c69622f 312e322e 3304686f 73740f77 77772e65
            78616d70 6c652e63 6f6d0f61 63636570 742d6c61 6e677561 67650665 6e2c206d 690000",
            ),
        ),
        // RFC 9292 Figure 13 (known-length response, trailing parts cut).
        with(
            1,
            &hex(
                "0140c800 1d546869 7320636f 6e74656e 7420636f 6e746169 6e732043
            524c462e 0d0a0d07 74726169 6c657204 74657874",
            ),
        ),
        // Indeterminate-length request with content, trailers, padding.
        with(
            2,
            &hex("02 04504f5354 0468747470 0b6578616d706c652e636f6d 012f
            0e636f6e74656e742d6c656e677468 0133 00
            03616263 00
            0178 0179 00 0000"),
        ),
        // A HEAD response that keeps Content-Length, after a 103.
        with(
            1,
            &hex("03 4067 046c696e6b 083c2f612e6373733e 00
            40c8 0e636f6e74656e742d6c656e677468 023130 00 00 00"),
        ),
        // CONNECT with only an authority.
        with(
            0,
            &hex("00 07434f4e4e454354 00 0f6578616d706c652e636f6d3a343433 00 00 00 00"),
        ),
    ]
}

pub(crate) fn webtransport_capsules() -> Vec<Vec<u8>> {
    let id = |id| StreamId::from_u64(id).unwrap();
    let mut stream = Vec::new();
    encode_stream(id(0), b"hello", false, &mut stream);
    encode_datagram(b"datagram", &mut stream);
    encode_stream(id(0), b"", true, &mut stream);
    encode_stream(id(7), b"one way", true, &mut stream);
    let mut control = Vec::new();
    for capsule in [
        Capsule::MaxData(70_000),
        Capsule::MaxStreamData {
            id: id(4),
            max: 20_000,
        },
        Capsule::MaxStreams {
            direction: Direction::Bidirectional,
            max: 9,
        },
        Capsule::DataBlocked(1),
        Capsule::StreamDataBlocked { id: id(3), max: 2 },
        Capsule::StreamsBlocked {
            direction: Direction::Unidirectional,
            max: 3,
        },
        Capsule::ResetStream {
            id: id(2),
            code: 5,
            reliable_size: 0,
        },
        Capsule::StopSending { id: id(1), code: 6 },
        Capsule::DrainSession,
        Capsule::CloseSession {
            code: 7,
            reason: "over".into(),
        },
    ] {
        capsule.encode(&mut control);
    }
    // Selector, the longest datagram, where to split.
    let decoded = |max: u8, split: u16, stream: &[u8]| {
        let split = split.to_be_bytes();
        [&[0, max, split[0], split[1]], stream].concat()
    };
    let field = |which: u8, values: &[&[u8]]| {
        let mut out = vec![1, which, u8::try_from(values.len() - 1).unwrap()];
        for value in values {
            put_short_field(&mut out, value);
        }
        out
    };
    vec![
        decoded(100, 7, &stream),
        // The datagram is too large.
        decoded(3, 20, &stream),
        decoded(0, 11, &control),
        // An unknown capsule, and a stream that ends in the middle.
        decoded(10, 2, &[b"\x3f\x02ab", &stream[..6]].concat()),
        field(0, &[b"u=2, bl=65536, br=65536"]),
        field(0, &[b"u=2;x", b"bl=1"]),
        field(1, &[br#""chat", "echo";v=1"#, br#""third""#]),
        field(2, &[br#""chat""#]),
    ]
}

pub(crate) fn webtransport_session() -> Vec<Vec<u8>> {
    // Windows (the choice of six numbers), then datagram limits; twice, and
    // that both ends know them from settings.
    let config = [3, 2, 2, 2, 5, 5, 200, 0xff, 0xff];
    let pair = |ops: &[&[u8]]| [&[0], &config[..], &config, &[1, 1], &ops.concat()].concat();
    // Operations are twice their number, plus one for the server.
    let send = |side: u8| [16 + side, 0xff, 0xff];
    let hostile = |ops: &[&[u8]]| [&[1, 1], &config[..], &[1, 1], &ops.concat()].concat();
    vec![
        // A bidirectional stream there and back.
        pair(&[
            &[0, 0],
            &[4, 0, 0, 90, 1],
            &[8, 0, 0],
            &send(0),
            &[3],
            &[11, 0, 0, 200],
            &[5, 0, 1, 0, 9],
            &[9, 0, 0],
            &send(1),
            &[10, 0, 1, 0],
        ]),
        // Unidirectional streams, reset and stopped.
        pair(&[
            &[0, 1],
            &[0, 1],
            &[4, 0, 0, 50, 1],
            &[4, 1, 0, 50, 1],
            &send(0),
            &[3],
            &[8, 0, 1, 5],
            &[13, 1, 6],
            &send(1),
            &[4, 1, 0, 1, 1],
            &send(0),
        ]),
        // Datagrams, and more data than a stream's window.
        pair(&[
            &[14, 2, b'a', b'b'],
            &[15, 1, b'c'],
            &[1, 0],
            &[5, 0, 0x40, 0, 7],
            &send(0),
            &send(1),
            &[19],
            &[18],
        ]),
        // Without settings, limits come in capsules.
        [
            &[0],
            &config[..],
            &config,
            &[0, 0],
            &[1, 0],
            &send(1),
            &[1, 0],
        ]
        .concat(),
        // A server gets two streams, a limit, a reset, a stop, and reads.
        hostile(&[
            &[1, 0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c', 0, 0],
            &[1, 2, 1, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c', 1, 9],
            &[5],
            &[8, 0, 0, 0, 9],
            &[1, 0, 0, 0, 1, 0, 0, 7, 0],
            &[1, 2, 1, 4, 0, 3, 0, 4, 0],
            &[1, 0, 0, 5, 0, 0, 0, 5, 0],
            &[7, 0, 0, 0, 99],
            &[10, 0xff, 0xff],
        ]),
        // Two applications that act on events: what each wants is zeros.
        [
            &[2],
            &config[..],
            &config,
            &[0, 0, 0, 9, 0xff, 0xff],
            &[7; 102],
        ]
        .concat(),
        [
            &[2],
            &config[..],
            &config,
            &[1, 2, 0xff, 0xff, 0, 50],
            &[200; 102],
        ]
        .concat(),
        // Half a capsule as bytes, then the end.
        hostile(&[&[0, 0, 3, 0x40, 0, 9]]),
    ]
}
