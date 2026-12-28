//! Seeds of the CBOR targets (`cbor`, `cbor_encoder`), of those for JSON
//! and its formats (`json_formats`) and of those for changes to JSON
//! documents (`json_pointer`, `json_patch`, `json_merge_patch`).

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

pub(crate) fn json_formats() -> Vec<Vec<u8>> {
    [
        &br#"{"type":"https://example.com/probs/out-of-credit","status":403,"title":"x","balance":30,"accounts":["/a","/b"]}"#[..],
        br#"[1, -0.5e3, true, null, "\u00e9\ud83d\ude00", {"a": {}}]"#,
        br#"{"linkset":[{"anchor":"https://example.net/bar","next":[{"href":"https://example.com/foo","type":"text/html","hreflang":["en","de"],"title*":[{"value":"n\u00e4chstes","language":"de"}],"foo":["a","b"]}]}]}"#,
        br#"{"linkset":[{"anchor":"https://www.example.com/.well-known/api-catalog","item":[{"href":"https://developer.example.com/apis/foo_api"}],"api-catalog":"https://www.example.net/.well-known/api-catalog"}]}"#,
        b"<https://example.org/a>\n; rel=\"author\"\n; anchor=\"https://example.org/r\",\n<https://example.org/b>; rel=memento",
        br#"{"linkset":[{"next":[{"href":"/a","type":"a","type*":[{"value":"b"},{"value":"c"}],"media*":[{"value":"m"},{"value":"n","language":"en"}]}]}]}"#,
        br#"{"linkset":[{"next":[{"href":"/a","title":"a","TITLE":"b","Media*":[{"value":"m"},{"value":"n"}]}]}]}"#,
        br#"{"a":"\ud800","b":"\udc00\ud83d\ude00","\ud801":1,"\udc01":2,"a":"\uffff"}"#,
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

/// The document of RFC 6901 §5, with an array in an array.
const POINTED: &str = r#"{"foo":["bar",["baz"]],"":0,"a/b":1,"c%d":2,"e^f":3,"g|h":4,"i\\j":5,"k\"l":6," ":7,"m~n":8}"#;

fn lines(pairs: &[(&str, &str)]) -> Vec<Vec<u8>> {
    let line = |(a, b): &(&str, &str)| format!("{a}\n{b}").into_bytes();
    pairs.iter().map(line).collect()
}

pub(crate) fn json_pointer() -> Vec<Vec<u8>> {
    let pointers = [
        "", "/foo", "/foo/0", "/foo/1/0", "/foo/-", "/foo/01", "/", "/a~1b", "/c%d", "/c%25d",
        "/e^f", "/g%7Ch", "/i\\j", "/k\"l", "/%20", "/m~0n", "/~01", "/~~01", "/~2", "foo",
        "/\u{e9}", "/%C3%A9", "/%ff", "//",
    ];
    lines(&pointers.map(|pointer| (pointer, POINTED)))
}

pub(crate) fn json_patch() -> Vec<Vec<u8>> {
    let mut seeds = lines(&[
        (
            r#"{"a":{"b":{"c":"foo"}}}"#,
            r#"[{"op":"test","path":"/a/b/c","value":"foo"},{"op":"remove","path":"/a/b/c"},{"op":"add","path":"/a/b/c","value":["foo","bar"]},{"op":"replace","path":"/a/b/c","value":42},{"op":"move","from":"/a/b/c","path":"/a/b/d"},{"op":"copy","from":"/a/b/d","path":"/a/b/e"}]"#,
        ),
        (
            r#"{"foo":["all","grass","cows","eat"]}"#,
            r#"[{"op":"move","from":"/foo/1","path":"/foo/3"},{"op":"add","path":"/foo/-","value":["abc"]},{"op":"replace","path":"/foo/0","value":null}]"#,
        ),
        (
            r#"{"/":9,"~1":10.0}"#,
            r#"[{"op":"test","path":"/~01","value":1e1},{"op":"test","path":"","value":{"~1":100e-1,"/":0.9e1}},{"op":"remove","path":"/x"}]"#,
        ),
        (
            r#"[-0.0,1200e-2,0.012,1e9999999999999999999999999999999999999999]"#,
            r#"[{"op":"test","path":"","value":[0,12,12E-3,1.0e9999999999999999999999999999999999999999]}]"#,
        ),
        (
            "[10e9223372036854775807]",
            r#"[{"op":"test","path":"/0","value":1e9223372036854775808}]"#,
        ),
        (
            r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9}"#,
            r#"[{"op":"remove","path":"/a"},{"op":"move","from":"/c","path":"/j"},{"op":"add","path":"/i","value":0},{"op":"remove","path":"/j"},{"op":"test","path":"/h","value":8}]"#,
        ),
        (
            "[1]",
            r#"[{"op":"replace","path":"","value":{}},{"op":"move","from":"","path":""},{"op":"remove","path":""}]"#,
        ),
        (
            r#"{"a":{}}"#,
            r#"[{"op":"move","from":"/a","path":"/a/b"},{"op":"add","path":"/baz","value":"qux","xyz":123}]"#,
        ),
    ]);
    // Copies that double the document in length, or in depth.
    let wide = vec![r#"{"op":"copy","from":"","path":"/-"}"#; 24].join(",");
    seeds.push(format!("[[1]]\n[{wide}]").into_bytes());
    let deep = |i| {
        let path = "/a".repeat(1usize << i);
        format!(r#"{{"op":"copy","from":"","path":"{path}"}}"#)
    };
    let deep: Vec<_> = (0..8).map(deep).collect();
    seeds.push(format!("{{}}\n[{}]", deep.join(",")).into_bytes());
    seeds
}

pub(crate) fn json_merge_patch() -> Vec<Vec<u8>> {
    lines(&[
        (
            r#"{"title":"Goodbye!","author":{"givenName":"John","familyName":"Doe"},"tags":["example","sample"],"content":"This will be unchanged"}"#,
            r#"{"title":"Hello!","phoneNumber":"+01-123-456-7890","author":{"familyName":null},"tags":["example"]}"#,
        ),
        (r#"{"e":null}"#, r#"{"a":1}"#),
        ("[1,2]", r#"{"a":"b","c":null}"#),
        ("{}", r#"{"a":{"bb":{"ccc":null}}}"#),
        (r#"{"a":"foo"}"#, "null"),
        (r#"{"a":[{"b":"c"}]}"#, r#"{"a":[{"b":null}]}"#),
        (
            r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9}"#,
            r#"{"a":null,"h":null,"j":1,"i":{"x":null},"c":null}"#,
        ),
    ])
}
