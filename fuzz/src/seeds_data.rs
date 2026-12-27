//! Seeds of the CBOR targets (`cbor`, `cbor_encoder`).

pub(crate) fn cbor() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = [
        &b"\x1B\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF"[..],
        b"\xC2\x49\x01\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xC3\x4A\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\xC3\x45\x01\x07\x00\x00\x00",
        b"\xF9\x7E\x00",
        b"\xFA\x7F\xC0\x00\x01",
        b"\xFB\x3F\xF1\x99\x99\x99\x99\x99\x9A",
        b"\xF8\xFF",
        b"\xC0\x74\x32013-03-21T20:04:00Z",
        b"\xC1\xFB\x41\xD4\x52\xD9\xEC\x20\x00\x00",
        b"\xC4\x82\x21\x19\x6A\xB3",
        b"\xD8\x18\x45\x64IETF",
        b"\xD8\x20\x76http://www.example.com",
        b"\xD8\x21\x63_-8",
        b"\xD8\x22\x64/+8=",
        b"\xD9\xD9\xF7\xD7\x82\x41\xAB\xD5\x41\xFF",
        b"\x5F\x42\x01\x02\x43\x03\x04\x05\xFF",
        b"\x7F\x65strea\x64ming\xFF",
        b"\x9F\x01\x82\x02\x03\x9F\x04\x05\xFF\xFF",
        b"\xBF\x61a\x01\x61b\x9F\x02\x03\xFF\xFF",
        b"\xA5\x61a\x61A\x61b\x61B\x61c\x61C\x61d\x61D\x61e\x61E",
        // Keys of every type, in neither deterministic order.
        b"\xA8\xF4\x00\x81\x20\x00\x20\x00\x18\x64\x00\x62aa\x00\x61z\x00\x0A\x00\x81\x18\x64\x00",
        // Duplicate keys: in another order, as a bignum, and a zero.
        b"\xA2\xA2\x01\x02\x03\x04\x00\xA2\x03\x04\x01\x02\x00",
        b"\xA2\x05\x00\xC2\x42\x00\x05\x00",
        b"\xA2\xF9\x00\x00\x00\xF9\x80\x00\x00",
        // Tags with the wrong content, and data after an item.
        b"\xC1\x61a",
        b"\xC2\x01",
        b"\xC5\x82\xF9\x00\x00\x01",
        b"\x82\x62\xC3\xBC\x61\xFF\x00",
        b"\x62zz",
        // Not well-formed.
        b"\x5F\x61\x00\xFF",
        b"\xBF\x00\xFF",
        b"\xF8\x18",
        b"\x9B\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect();
    for (open, close) in [(0x81, None), (0xC6, None), (0x9F, Some(0xFF))] {
        for depth in [128, 129] {
            let mut nested = vec![open; depth];
            nested.push(0);
            nested.extend(std::iter::repeat_n(close, depth).flatten());
            seeds.push(nested);
        }
    }
    // Longer with a definite length.
    let mut long = vec![0x9F];
    long.extend(std::iter::repeat_n(b"\xC2\x45\x01\x00\x00\x00\x00", 256).flatten());
    long.push(0xFF);
    seeds.push(long);
    let mut long = vec![0x9F];
    long.resize(257, 0);
    long.push(0xFF);
    seeds.push(long);
    seeds
}

pub(crate) fn cbor_encoder() -> Vec<Vec<u8>> {
    vec![
        // {_ [], {1: true}: (_ "a")}, with a tag.
        vec![
            11, 7, 15, 8, 0, 9, 1, 0, 129, 3, 1, 8, 1, 13, 2, 1, b'a', 17, 17,
        ],
        // (_ h'01', h'')
        vec![12, 1, 1, 1, 1, 0, 17],
        // [_ simple(255), 1.0, undefined, null, [null, "a"]]
        vec![14, 6, 255, 7, 7, 5, 4, 16, 17],
        // Too long a map, and a map that ends after a key.
        vec![10, 0],
        vec![15, 4, 17],
    ]
}
