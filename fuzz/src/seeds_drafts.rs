//! Seeds of the Internet-Draft targets (`draft_fields`, `upload_state`,
//! `byterange_patch`, `byterange_upload`), from the examples of the drafts.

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

pub(crate) fn byterange_patch() -> Vec<Vec<u8>> {
    let seed = |format: u8, limits: u8, content: &[u8]| {
        // Pieces, the longest document and the most fill.
        let mut out = vec![format, limits, 3, 40, 1, 7, 255, 0, 4];
        put_short_field(&mut out, b"0123456789\r\n");
        out.extend_from_slice(content);
        out
    };
    // The binary format, with small lengths before each string.
    let binary = |indicator: u8, field: &[&[u8]], rest: &[u8]| {
        let mut fields = Vec::new();
        for text in field {
            fields.push(u8::try_from(text.len()).unwrap());
            fields.extend_from_slice(text);
        }
        let mut out = vec![indicator];
        if indicator == 8 {
            out.push(u8::try_from(fields.len()).unwrap());
        }
        out.extend(fields);
        out.extend_from_slice(rest);
        out
    };
    let known = binary(8, &[b"content-range", b"bytes 2-5/12"], b"\x04wxyz");
    let open = binary(10, &[b"content-offset", b"12"], b"\x00\x03abc\x01d\x00");
    let two = [&known[..], &open[..]].concat();
    vec![
        seed(0, 0, b"Content-Range: bytes 2-5/12\r\n\r\nwxyz"),
        seed(
            0,
            0,
            b"Content-Range: bytes 2-5/12\r\nContent-Length: 4\r\n\r\nwx",
        ),
        seed(
            0,
            0,
            b"Content-Offset: 12;complete-length=20;unit=bytes\r\n\r\nabc",
        ),
        seed(0, 0, b"Content-Offset: 14\r\nContent-Length: 1\r\n\r\nx"),
        seed(0, 0, b"Content-Range: bytes */4\r\n\r\n"),
        seed(0, 0, b"Content-Range: lines 1-2/3\r\n\r\nx"),
        seed(0, 0xff, b"Content-Range: bytes 0-0/*\r\nX: y\r\n\r\nx"),
        seed(
            1,
            0,
            b"--b\r\nContent-Range: bytes 2-3/12\r\nContent-Type: text/plain\r\n\r\nwx\r\n\
              --b\r\nContent-Offset: 12\r\n\r\nabc\r\n--b--\r\n",
        ),
        seed(1, 0, b"--b\r\nContent-Range: bytes */15\r\n\r\n\r\n--b--"),
        seed(2, 0, &known),
        seed(2, 0, &open),
        seed(2, 0, &two),
        seed(2, 0, &two[..two.len() - 4]),
    ]
}

pub(crate) fn byterange_upload() -> Vec<Vec<u8>> {
    let of = |bits: u8, segment: u8, formats: &[u8], server: &[u8]| {
        let mut out = Vec::new();
        put_short_field(&mut out, b"The document that is uploaded.");
        out.push(segment);
        out.push(u8::try_from(formats.len()).unwrap());
        out.extend_from_slice(formats);
        out.push(bits);
        out.extend_from_slice(server);
        out
    };
    // With entity tags, and a URI of its own.
    let seed = |segment, formats, server| of(3, segment, formats, server);
    vec![
        seed(10, &[], &[]),
        // Cut, a lost answer, and lost data.
        seed(10, &[0], &[1, 60, 0, 2, 0, 4, 3, 0, 5]),
        // 503, 413 and 415 with another format.
        seed(20, &[0, 1], &[3, 14, 0, 0, 3, 9, 0, 3, 10, 1, 2]),
        // 405, and a `PUT`.
        seed(30, &[2], &[3, 4, 0]),
        vec![0, 5, 0, 1, 2, 0],
        // Interim responses, then somebody else writes.
        of(1, 10, &[], &[7, 6, 12]),
        // Somebody else's document, which the first request may have made.
        of(1 | 8, 10, &[], &[12, 2]),
        // An earlier upload, and a `HEAD` without the length.
        of(1 | 4 | 16, 10, &[], &[17, 0, 2, 0]),
        of(4 | 16, 10, &[], &[17, 8]),
        // A server that allocates the whole length.
        of(1 | 2 | 32, 30, &[], &[1, 70, 0, 2]),
    ]
}
