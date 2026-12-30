//! Seeds of the MIME targets (`mime_entity`, `mime_encoding`,
//! `multipart_body`, `form_data`).

use crate::input::put_field;

/// `head`, then `rest`.
fn with(head: &[u8], rest: &[u8]) -> Vec<u8> {
    [head, rest].concat()
}

pub(crate) fn mime_entity() -> Vec<Vec<u8>> {
    let mut external = vec![4];
    put_field(
        &mut external,
        b"message/external-body; access-type=ANON-FTP; name=\"a.ps\"; site=ftp.example; \
          size=12; permission=read-write",
    );
    external.extend_from_slice(
        b"Content-type: image/jpeg\r\nContent-ID: <id42@example>\r\n\r\nphantom",
    );
    vec![
        with(
            &[0],
            b"Content-Type: text/plain; charset=us-ascii (Plain text)\r\n\
              Content-Transfer-Encoding: Quoted-Printable\r\n\
              Content-ID: <a@b>\r\nContent-Description: folded\r\n line\r\n",
        ),
        with(
            &[0],
            b"content-type: multipart/mixed; boundary=x\r\ncontent-transfer-encoding: base64\r\n",
        ),
        with(&[0], b"Content-Transfer-Encoding: x-uuencode\r\n"),
        with(
            &[0],
            b"Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n",
        ),
        with(&[1], b"application/problem+json;charset=\"utf-8\""),
        with(
            &[1],
            b" text (a (b) \\) ) / vnd.x+xml ; a = {b} ; ; c=\"d\\\"\"",
        ),
        with(&[1], b"application/prs.a+b+cbor-seq"),
        with(&[2], b"(c) <left@right.example> (d)"),
        with(&[2], b"1.0 (produced by x)"),
        with(&[2], b"X-Token (none)"),
        with(
            &[3, 2, 1, 9, 30, 0, 0],
            b"Subject: whole\r\nMessage-ID: <1@x>\r\nX-Inner: dropped\r\n\
              Content-Type: text/plain\r\n\r\nthe body of the message",
        ),
        external,
    ]
}

pub(crate) fn mime_encoding() -> Vec<Vec<u8>> {
    let text = "Now's the time =\u{20ac} for all \r\nfolk to come\t\r\n.".repeat(4);
    vec![
        with(&[0, 1, 2, 3, 200], text.as_bytes()),
        with(&[1, 5, 0, 1, 1], text.as_bytes()),
        with(&[2, 57, 1, 56, 3], text.as_bytes()),
        with(
            &[3, 4, 1, 1, 9],
            b"soft=20line \t=\r\nbreak=3d= \t\r\nend  \r\n=e2=82=AC ",
        ),
        with(&[3, 0, 0, 0, 0], b"bad =zz escape\r\n"),
        with(&[4, 3, 1, 4, 1], b"aGVs\r\nbG8g d29!ybGQ=\r\n"),
        with(&[4, 1, 1, 1, 1], b"YQ==YQ=="),
    ]
}

pub(crate) fn multipart_body() -> Vec<Vec<u8>> {
    let long = crate::multipart_body::BOUNDARIES[4];
    vec![
        with(
            &[0, 0, 3, 1, 9, 2],
            b"preamble\r\n--b \t\r\nContent-Type: text/plain\r\n\r\none\r\n--\r\n--b\r\n\r\n\
              \r\n\r\ntwo\r\n--b--  \r\nepilogue",
        ),
        // A part without a body, and an empty body.
        with(
            &[0, 0, 1, 1, 1, 1],
            b"--b\r\n\r\n--b\r\nA: 1\r\n\r\n\r\n--b--",
        ),
        with(&[1, 0, 5, 1, 1, 1], b"----\r\n\r\nx\r\n------\r\n"),
        with(
            &[2, 0, 0, 0, 0, 0],
            b"--a:b\r\nx: y\r\n--a:b\r\n\r\n\r\n--a:b--",
        ),
        with(
            &[3, 0, 20, 20, 20, 20],
            b"--gc0 p4 = (q)\r\n\r\n--gc0 p4 = (r)\r\n--gc0 p4 = (q)--\r\n",
        ),
        with(
            &[4, 0, 72, 2, 1, 70],
            format!("--{long}\r\n\r\ndata\r\n--{long}--").as_bytes(),
        ),
        with(
            &[0, 0xff, 7, 7, 7, 7],
            b"--b\r\nA: 1\r\nB: 2\r\n\r\ndata\r\n--b\r\n\r\n\r\n--b--",
        ),
        with(&[0, 0, 0, 0, 0, 0], b"--bc\r\n\r\n\r\n--b--"),
        // Line breaks that only some recipients take for one.
        with(&[0, 0, 1, 1, 1, 1], b"x\n--b\r\n--b\r\n\r\n\r\n--b--"),
        with(&[0, 0, 1, 1, 1, 1], b"--b\r\n\r\nx\r--b\r\n--b--\r\nend"),
        with(&[0, 0, 0, 0, 0, 0], b"--b--"),
    ]
}

pub(crate) fn form_data() -> Vec<Vec<u8>> {
    let form = b"--b\r\nContent-Disposition: form-data; name=\"_charset_\"\r\n\r\niso-8859-1\r\n\
        --b\r\nContent-Disposition: form-data; name=\"na%22me\"\r\n\
        Content-Type: text/plain;charset=UTF-8\r\n\r\nvalue\r\n\
        --b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"C:\\dir\\a\\\"b.txt\"\r\n\
        Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n\
        --b--\r\n";
    let mixed = b"--b\r\nContent-Disposition: form-data; name=files\r\n\
        Content-Type: multipart/mixed; boundary=c\r\n\r\n\
        --c\r\nContent-Disposition: file; filename=\"1.txt\"\r\n\r\none\r\n\
        --c\r\nContent-Disposition: attachment; filename*=UTF-8''%e2%82%ac\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\r\ntw=\r\n=6F\r\n--c--\r\n--b--";
    vec![
        with(&[0, 0, 40, 9, 1, 100], form),
        with(&[0, 1, 1, 1, 1, 1], form),
        with(&[0, 0, 150, 9, 1, 100], mixed),
        with(&[0, 1, 150, 9, 1, 100], mixed),
        with(&[0xfe, 0, 0, 0, 0, 0], mixed),
        with(
            &[0, 0, 0, 0, 0, 0],
            b"--b\r\nContent-Disposition: attachment; name=a\r\n\r\n\r\n--b--",
        ),
    ]
}
