//! Seeds of the targets for HSTS, Client Hints and exposed credentials
//! (`hsts_fields`, `hsts_hosts`, `hint_store`, `credential_protection`).

use crate::input::put_short_field;

pub(crate) fn hsts_fields() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = [
        &[&b"max-age=31536000"[..]][..],
        &[b"max-age=15768000 ; includeSubDomains"],
        &[b"max-age=\"31536000\"; preload; x=\"a;\\\"b\""],
        &[b"; includesubdomains;;MAX-AGE = 0;", b"max-age=1"],
        &[b"max-age=99999999999999999999"],
        &[b"max-age=1; max-age=1", b"max-age=2"],
    ]
    .iter()
    .map(|lines| {
        let mut seed = vec![0, u8::try_from(lines.len()).unwrap()];
        for line in *lines {
            put_short_field(&mut seed, line);
        }
        seed
    })
    .collect();
    for text in [
        &b"# hosts\n\nexample.com 1800000000 includeSubDomains\nwww.example.org 1700000001\n"[..],
        b"EX%41MPLE.com. 1800000000\nexample.com 1800000001\nold.example 1",
        b"example.com 1800000000\nexample.com",
        b"192.0.2.1 1800000000",
    ] {
        // At 1,700,000,000 seconds, with room for four hosts.
        seeds.push([&[1, 0x65, 0x53, 0xf1, 0x00, 4], text].concat());
    }
    for uri in [
        &b"http://www.example.com/a?b"[..],
        b"http://example.com:8080",
        b"http://[2001:db8::1]:80/",
        b"/a",
    ] {
        seeds.push([&[2, 0x01, 0xbb], uri].concat());
        seeds.push([&[2, 0x20, 0xfb], uri].concat());
    }
    seeds
}

pub(crate) fn hsts_hosts() -> Vec<Vec<u8>> {
    vec![
        // A policy with subdomains; it ends after five seconds.
        vec![0x80, 0, 5, 0x0f, 3, 6, 0, 5, 7, 0, 6, 0, 1, 7, 0],
        // `max-age=0`, an address, and a host that was declared.
        vec![0, 4, 9, 0, 3, 0, 0, 11, 9, 0x83, 7, 0, 7, 0, 4, 7],
        // More hosts than fit, two of them of one site, saved and loaded.
        vec![
            0, 0, 9, 0, 3, 8, 0, 5, 7, 0, 6, 9, 0, 7, 9, 0, 8, 9, 0, 9, 9, 0, 10, 1, 5, 0, 6, 0, 2,
            5, 0,
        ],
    ]
}

pub(crate) fn hint_store() -> Vec<Vec<u8>> {
    vec![
        // Two hints with values; an origin asks for both and one unknown
        // one, gets them in another spelling, and takes the opt-in back.
        vec![
            4, 0, 0, 1, 4, 0, 2, 2, 0, 0, 3, 0, 2, 4, 2, 1, 0x02, 9, 0, 2, 0, 2, 0,
        ],
        // More origins than fit; the first one is used in between.
        vec![
            4, 0, 3, 5, 0, 0, 1, 3, 0, 3, 1, 3, 0, 4, 1, 3, 0, 5, 1, 3, 2, 0, 0, 6, 1, 3, 2, 3, 2,
            0,
        ],
        // Hints up to the limit on two lines, removed, cleared, and unset.
        vec![
            0xc0, 7, 5, 0, 2, 3, 4, 5, 4, 7, 5, 1, 0x32, 8, 6, 7, 0x86, 0, 5, 0, 5,
        ],
        // Fields as they come.
        [
            &[7, 0, 14][..],
            b"DPR, a/b, *h;q",
            &[7, 0, 3],
            b"(a)",
            &[7, 9, 1],
            b"a",
        ]
        .concat(),
    ]
}

/// A request: configuration flags, the fields by their index in the
/// harness, and the query.
fn request(flags: u8, fields: &[(u8, &[u8])], query: &[u8]) -> Vec<u8> {
    let mut seed = vec![0, flags, u8::try_from(fields.len()).unwrap()];
    for (name, value) in fields {
        seed.push(*name);
        put_short_field(&mut seed, value);
    }
    seed.extend_from_slice(query);
    seed
}

pub(crate) fn credential_protection() -> Vec<Vec<u8>> {
    vec![
        request(0, &[(0, b"Bearer mF_9.B5f-4.1JqM")], b""),
        request(
            0,
            &[(0, b"Digest username=\"u\""), (1, b"Basic eDp5")],
            b"q",
        ),
        request(1, &[(3, b"0a1b2c"), (4, b"*/*")], b"access_token=t&a=b"),
        request(2, &[(2, b"sid=31d4; lang=en"), (2, b"bare;;")], b"x"),
        request(
            4,
            &[(0, b""), (0, b"a,b c")],
            b"a+key=1&a%20key=%4&access%5ftoken",
        ),
        // Bursts of three each 300 nanoseconds, with one long pause.
        [
            &[1, 3, 1, 44, 0, 0, 0, 9][..],
            &[0, 0, 0, 0, 99, 1, 99, 1, 255, 255, 0, 0, 0, 0],
        ]
        .concat(),
        vec![1, 0, 0, 1, 0, 0, 0, 0, 1, 1],
        vec![1, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
}
