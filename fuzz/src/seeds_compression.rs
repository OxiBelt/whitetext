//! Seeds of the `compression` targets.

use whitetext_compression::{ContentCoding, EncodeOptions, Encoder};

use crate::compression_decode::{CODINGS, dictionary};
use crate::input::{put_field, put_short_field};

/// The first ten sentences of the dictionary and a `!`, compressed with it by
/// the reference implementation of Shared Brotli.
const DCB: &[u8] = &[
    0x1b, 0xc2, 0x01, 0xf8, 0x25, 0x42, 0x4a, 0x11, 0xc2, 0x22, 0x97, 0x7c, 0x0d,
];

fn encode(coding: ContentCoding, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = Encoder::new(coding, &EncodeOptions::new()).unwrap();
    encoder.encode(data, &mut out);
    encoder.finish(&mut out);
    out
}

pub(crate) fn compression_decode() -> Vec<Vec<u8>> {
    let text = [dictionary().data(), &[7; 300], b"0123456789abcdef"].concat();
    let mut seeds = Vec::new();
    for (index, names) in CODINGS.iter().enumerate() {
        let mut content = text.clone();
        for name in *names {
            // For a coding with a dictionary, data that does not use it.
            let coding = match *name {
                "dcb" => ContentCoding::Brotli,
                "dcz" => ContentCoding::Zstd,
                name => ContentCoding::from_name(name).unwrap(),
            };
            content = encode(coding, &content);
        }
        for limit in [0xffff_u16, 100] {
            let mut seed = vec![u8::try_from(index).unwrap(), 0];
            seed.extend_from_slice(&limit.to_be_bytes());
            put_short_field(&mut seed, &[1, 2, 30, 9]);
            put_short_field(&mut seed, &[3, 0, 200]);
            seed.extend_from_slice(&content);
            seeds.push(seed);
        }
    }
    // DEFLATE data without the zlib format around it.
    let zlib = encode(ContentCoding::Deflate, &text);
    let mut seed = vec![1, 1, 0xff, 0xff, 0, 0];
    seed.extend_from_slice(&zlib[2..zlib.len() - 4]);
    seeds.push(seed);
    // A dcz header of another dictionary.
    let mut seed = vec![4, 2, 0xff, 0xff, 0, 0];
    seed.extend_from_slice(&[0x5e, 0x2a, 0x4d, 0x18, 0x20, 0, 0, 0]);
    seed.extend_from_slice(&[1; 40]);
    seeds.push(seed);
    // Data that uses the dictionary.
    let mut seed = vec![10, 0, 0xff, 0xff, 0, 0];
    seed.extend_from_slice(DCB);
    seeds.push(seed);
    seeds
}

pub(crate) fn compression_encode() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for coding in 0..4 {
        for level in [1, 5, 9, 0x80] {
            let mut seed = vec![coding, level];
            put_short_field(&mut seed, &[1, 50, 0]);
            for operation in [0, 3, 1 | 8, 2 | 16, 3, 3, 0] {
                seed.push(operation);
                if operation & 3 != 3 {
                    put_short_field(&mut seed, b"content that is encoded, encoded again");
                }
            }
            seeds.push(seed);
        }
    }
    seeds
}

pub(crate) fn compression_dictionary_encode() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for coding in 0..2 {
        for level in [1, 5, 9, 11, 0x80] {
            let mut seed = vec![coding, level];
            put_short_field(&mut seed, b"a line of the dictionary\n");
            seed.push(200);
            put_short_field(&mut seed, b"changes to the dictionary");
            put_short_field(&mut seed, &[40, 1, 0]);
            // Parts of the dictionary, a new line and a flush.
            seed.extend_from_slice(&[0x40, 0, 100, 8, 0]);
            seed.push(0);
            put_short_field(&mut seed, b"a new line\n");
            seed.push(3);
            seed.extend_from_slice(&[0x40, 8, 100, 9, 0]);
            seed.push(2 | 16);
            put_short_field(&mut seed, b"more ");
            seeds.push(seed);
        }
    }
    seeds
}

pub(crate) fn compression_negotiation() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (method, status, accept) in [
        (0, 0, &b"gzip, br;q=0.5, *;q=0"[..]),
        (0, 0, b"identity, gzip;q=0.1"),
        (1, 0, b"zstd"),
        (2, 4, b"x-gzip, deflate"),
        (0, 1, b"*"),
        (0, 3, b"br"),
        (0, 0, b"br;q=0.5, dcz;q=0.6, dcb;q=0.6"),
        (0, 0, b"br, dcb;q=0.6"),
    ] {
        // Bit 4 offers a dictionary.
        let mut seed = vec![method, status, 200, u8::from(accept.contains(&b'd')) << 4];
        put_short_field(&mut seed, accept);
        seed.push(1);
        put_short_field(&mut seed, b"identity;q=0");
        put_short_field(&mut seed, b"W/\"a\", \"b\"");
        for (field, value) in [
            (0, &b"text/html; charset=utf-8"[..]),
            (1, b"5000"),
            (5, b"\"a\""),
            (6, b"origin"),
            (7, b"bytes"),
            (4, b"max-age=1"),
        ] {
            seed.push(field);
            put_short_field(&mut seed, value);
        }
        seeds.push(seed);
    }
    seeds
}

pub(crate) fn compression_dictionary() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for line in [
        &b"match=\"/app/*/main.js\", id=\"1\""[..],
        b"match=\"/*\", match-dest=(\"script\" \"style\"), type=raw",
        b"match=\"/\", type=other;q=1, more=?1",
    ] {
        let mut seed = vec![0];
        put_field(&mut seed, line);
        seed.extend_from_slice(b"extra=1");
        seeds.push(seed);
    }
    let mut seed = vec![1];
    seed.extend_from_slice(&[9; 32]);
    put_short_field(&mut seed, b"gzip, dcz;q=0.5, dcb;q=0.4");
    let hash = b":CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=:";
    put_short_field(&mut seed, hash);
    put_short_field(&mut seed, b"\"id\"");
    seed.extend_from_slice(b"identifier");
    seeds.push(seed);
    for pattern in [
        &b"/a/:name{/b}?*\\?q=*"[..],
        b"https://example.com/a/{x,y}+",
        b"*.js",
        b"/(a|b)",
        b"?q#h",
        b"http{s}?://*:*/a",
        b"//a:b@c/",
    ] {
        let mut seed = vec![2];
        put_field(&mut seed, pattern);
        seed.push(0);
        put_short_field(&mut seed, b"a/dictionary?v=1");
        seed.extend_from_slice(b"a/b/c.js?q=1");
        seeds.push(seed);
    }
    let mut seed = vec![3];
    put_short_field(&mut seed, &[0, 3, 1, 3, 2, 0]);
    put_short_field(&mut seed, &[0, 1, 1, 2, 0]);
    seeds.push(seed);
    let mut seed = vec![4];
    for url in 0..5 {
        seed.extend_from_slice(&[url, 0, url, url, url, 100]);
        put_short_field(&mut seed, &[url; 180]);
        for (path, destination) in [(0, 0), (1, 1), (2, 2)] {
            seed.extend_from_slice(&[6, 0, path, destination]);
        }
    }
    seed.extend_from_slice(&[4, 0, 60, 6, 0, 0, 0, 0x85, 0]);
    seeds.push(seed);
    seeds
}
