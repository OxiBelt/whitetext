//! Seeds of the Internet-Draft targets (`draft_fields`, `idempotency`,
//! `upload_state`), from the examples of the drafts.

use crate::input::put_short_field;

fn lines(selector: u8, lines: &[&[u8]], rest: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![selector, u8::try_from(lines.len()).unwrap()];
    for line in lines.iter().chain(rest) {
        put_short_field(&mut out, line);
    }
    out
}

pub(crate) fn draft_fields() -> Vec<Vec<u8>> {
    let uris: &[&[u8]] = &[
        b"https://example.com/?a=1&b=2",
        b"https://example.com/?b=2&a=1",
    ];
    vec![
        lines(0, &[b"prefetch"], &[]),
        lines(0, &[b"prefetch;prerender"], &[]),
        lines(0, &[b"prefetch; anonymous-client-ip", b"x"], &[]),
        lines(1, &[b"key-order"], uris),
        lines(1, &[b"params"], uris),
        lines(1, &[b"params=(\"utm_source\" \"a%20b\")"], uris),
        lines(1, &[b"params, except=(\"q\")"], uris),
        lines(
            1,
            &[b"key-order, params=(\"x+y\")"],
            &[b"/?x+y=1", b"/?x%20y=2"],
        ),
        lines(2, &[b"max-size=1234567890"], &[]),
        lines(
            2,
            &[
                b"max-size=100, min-size=10",
                b"max-append-size=50, min-append-size=5, max-age=3600",
            ],
            &[],
        ),
        lines(2, &[b"min-size=200, max-size=100"], &[]),
        vec![3, 0, 0, 0, 100, 2, 0, 0, 0, 0, 1],
        vec![3, 255, 255, 255, 255, 39, 1, 1, 1, 1, 0, 1, 2, 63, 49],
        lines(4, &[b"gzip, identity", b"aes128gcm"], &[]),
        lines(4, &[b"GZIP", b"br, x-coding"], &[]),
    ]
}

pub(crate) fn idempotency() -> Vec<Vec<u8>> {
    let uuid = br#""8e03978e-40d5-43e8-bc93-6894a57f9324""#;
    // Steps of a ledger program: a request, a response to the first request
    // in progress, or its end without one, and time.
    let begin = |client: u8, key: u8, other: u8| vec![0, client + 3 * key + 12 * other];
    let complete = |size: u8| vec![2, 0, size];
    let abandon = || vec![3, 0];
    let pass = |seconds: u8| vec![4, 2 * seconds];
    vec![
        lines(0, &[uuid], &[b"KG5LxwFBepaKHyUD"]),
        lines(0, &[br#""a\"b\\";x=1"#], &[br#"a"b\"#]),
        lines(
            0,
            &[b"8e03978e-40d5-43e8-bc93-6894a57f9324", b"\"a\""],
            &[b"\xc3\xa9"],
        ),
        // Limits; a request, a concurrent one, its response, a retry,
        // another request with its key, and the key's end.
        [
            vec![1, 10, 7, 5, 60, 40, 5, 3],
            begin(0, 1, 0),
            begin(0, 1, 0),
            complete(20),
            begin(0, 1, 0),
            begin(0, 1, 1),
            begin(1, 1, 1),
            pass(9),
            pass(2),
            begin(0, 1, 1),
        ]
        .concat(),
        // Too many keys of one client and of all, one that is abandoned, a
        // response without room and a clock that goes back.
        [
            vec![1, 31, 3, 2, 30, 20, 5, 3],
            begin(0, 0, 0),
            begin(0, 1, 0),
            begin(0, 2, 0),
            begin(1, 0, 0),
            begin(2, 0, 0),
            abandon(),
            begin(2, 0, 0),
            complete(25),
            complete(15),
            pass(4),
            vec![4, 5],
            begin(1, 1, 0),
            begin(0, 1, 0),
        ]
        .concat(),
        // Too many requests in progress, of one client and of all.
        [
            vec![1, 31, 7, 5, 60, 40, 2, 1],
            begin(0, 0, 0),
            begin(0, 1, 0),
            begin(1, 0, 0),
            begin(2, 0, 0),
            complete(10),
            begin(2, 0, 0),
        ]
        .concat(),
        // Four retries of half a second and more, at most half a minute.
        [
            &[2, 4, 0, 0, 1, 244, 0, 0, 117, 48][..],
            // A failure, a 409, a 503 with a delay and a 503 with a date.
            &[0, 1, 0, 9, 0, 3, 0, 103, 0, 7, 5, 0, 103, 29],
            b"Thu, 31 Dec 2026 06:00:09 GMT",
            // One too many.
            &[0],
        ]
        .concat(),
    ]
}

pub(crate) fn upload_state() -> Vec<Vec<u8>> {
    // Server: no limits; creation `Upload-Complete: ?0` with 10 bytes of
    // content; chunks; end; append at the offset; chunk; end; retrieval.
    let server = vec![
        0, // server
        0, 0, 0, 0, 0, // limits: none
        1, 1, 2, // one field: Upload-Complete ?0
        0, // no interop version
        42, 1, // content length 10
        1, 10, // chunk of 10
        3, 1, // complete end
        0, 2, 0, 0, 42, 1, 1, 1, 0, 3, // PATCH: Upload-Offset 10, ?1
        1, 4, 3, // Content-Type partial-upload
        1, 0, // interop version
        35, 1, // content length 3
        1, 3, 3, 1, 5,
    ];
    // Server with limits, overrun and cancellation.
    let limited = vec![
        0, 132, 1, 0, 100, 1, 0, 0, 1, 1, 0, 1, 1, 4, 1, 1, 64, 1, 200, 5, 6, 5,
    ];
    // Client: creation, 104 with Location and limits, final 503,
    // retrieval 204 with an offset, append.
    let client = vec![
        1, // client
        132, 1, // length 100
        132, 1, // size 100
        1, // completes
        0, 2, 3, 6, 4, 3, 2, 0, 1, // 104, Location /upload/1, interop
        1, 9, 0, 1, // 503
        2, 2, 2, 0, 42, 1, 1, 2, 0, // 204 Upload-Offset 10, Upload-Complete ?0
        3, 50, 1, 0, // append 18 bytes
        5,
    ];
    vec![server, limited, client, vec![1], vec![0]]
}
