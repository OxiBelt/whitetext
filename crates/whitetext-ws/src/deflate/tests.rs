use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::*;
use crate::extension::parse;

fn one(value: &str) -> Extension {
    let mut list = parse(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    list.remove(0)
}

fn accept(config: &Config, offers: &str) -> Option<String> {
    let offers = parse(offers.as_bytes()).unwrap();
    config.accept(&offers).map(|p| p.to_extension().to_string())
}

fn check(config: &Config, response: &str) -> Result<Params, InvalidParams> {
    config.check(&one(response))
}

fn params(snct: bool, cnct: bool, smwb: Option<u8>, cmwb: Option<u8>) -> Params {
    Params {
        server_no_context_takeover: snct,
        client_no_context_takeover: cnct,
        server_max_window_bits: smwb,
        client_max_window_bits: cmwb,
    }
}

#[test]
fn offers() {
    let mut config = Config::default();
    assert_eq!(config.offer().to_string(), "permessage-deflate");
    config.no_context_takeover = true;
    assert_eq!(
        config.offer().to_string(),
        "permessage-deflate; client_no_context_takeover"
    );
    config.peer_no_context_takeover = true;
    assert_eq!(
        config.offer().to_string(),
        "permessage-deflate; client_no_context_takeover; server_no_context_takeover"
    );
}

#[test]
fn servers_accept_the_first_valid_offer() {
    let config = Config::default();
    let pmd = Some("permessage-deflate".to_string());
    assert_eq!(accept(&config, "permessage-deflate"), pmd);
    assert_eq!(
        accept(&config, "x-webkit-deflate-frame, permessage-deflate"),
        pmd
    );
    assert_eq!(accept(&config, "PerMessage-Deflate"), pmd);
    assert_eq!(accept(&config, ""), None);
    assert_eq!(accept(&config, "x-webkit-deflate-frame"), None);
    // The example of §5.2: the first offer is declined for its unknown
    // parameter, the second is accepted.
    assert_eq!(
        accept(
            &config,
            "permessage-deflate; foo=x, permessage-deflate; server_no_context_takeover"
        ),
        Some("permessage-deflate; server_no_context_takeover".to_string())
    );
    // Invalid, repeated or misplaced values decline an offer.
    for offer in [
        "permessage-deflate; server_no_context_takeover=1",
        "permessage-deflate; client_no_context_takeover; client_no_context_takeover",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; server_max_window_bits=010",
        "permessage-deflate; server_max_window_bits=10; server_max_window_bits=10",
        "permessage-deflate; client_max_window_bits=1",
        "permessage-deflate; client_max_window_bits; client_max_window_bits=9",
    ] {
        assert_eq!(accept(&config, offer), None, "{offer}");
    }
    // A quoted value is the same as a token (RFC 6455 §9.1).
    assert_eq!(
        accept(
            &config,
            r#"permessage-deflate; server_max_window_bits="10""#
        ),
        Some("permessage-deflate; server_max_window_bits=10".to_string())
    );
}

#[test]
fn servers_answer_each_parameter() {
    let config = Config::default();
    let answer = |offer| accept(&config, offer).unwrap();
    // Requests for no context takeover are granted.
    assert_eq!(
        answer("permessage-deflate; client_no_context_takeover; server_no_context_takeover"),
        "permessage-deflate; server_no_context_takeover; client_no_context_takeover"
    );
    // A limit on the server's window is accepted as it is.
    assert_eq!(
        answer("permessage-deflate; server_max_window_bits=8"),
        "permessage-deflate; server_max_window_bits=8"
    );
    // None is put on the client's.
    assert_eq!(
        answer("permessage-deflate; client_max_window_bits"),
        "permessage-deflate"
    );
    assert_eq!(
        answer("permessage-deflate; client_max_window_bits=9"),
        "permessage-deflate"
    );
    // The server's own wishes.
    let config = Config {
        no_context_takeover: true,
        peer_no_context_takeover: true,
        ..Config::default()
    };
    assert_eq!(
        accept(&config, "permessage-deflate").unwrap(),
        "permessage-deflate; server_no_context_takeover; client_no_context_takeover"
    );
}

#[test]
fn clients_check_responses() {
    let config = Config::default();
    assert_eq!(check(&config, "permessage-deflate"), Ok(Params::default()));
    assert_eq!(
        check(
            &config,
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover; \
             server_max_window_bits=12"
        ),
        Ok(params(true, true, Some(12), None))
    );
    // Case and quotes in a response, and a request for no context
    // takeover the server ignores.
    let asking = Config {
        peer_no_context_takeover: true,
        ..Config::default()
    };
    assert_eq!(
        check(
            &asking,
            r#"permessage-deflate; Client_No_Context_Takeover; server_max_window_bits="15""#
        ),
        Ok(params(false, true, Some(15), None))
    );
    for response in [
        "permessage-deflate; foo",
        "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
        "permessage-deflate; client_no_context_takeover=x",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=0",
        // Not offered.
        "permessage-deflate; client_max_window_bits=10",
        "permessage-deflate; client_max_window_bits",
    ] {
        assert_eq!(check(&config, response), Err(InvalidParams), "{response}");
    }
}

#[test]
fn responses_round_trip() {
    let all: Vec<Params> = [false, true]
        .into_iter()
        .flat_map(|a| [false, true].map(|b| (a, b)))
        .flat_map(|(a, b)| [None, Some(8), Some(15)].map(|w| params(a, b, w, None)))
        .collect();
    for p in all {
        let e = one(&p.to_extension().to_string());
        assert_eq!(Config::default().check(&e), Ok(p));
        let mut head = ResponseHead::new(whitetext_core::StatusCode::SWITCHING_PROTOCOLS);
        p.apply(&mut head);
        p.apply(&mut head);
        let name = SEC_WEBSOCKET_EXTENSIONS;
        let fields: Vec<_> = head.headers.get_all(&name).collect();
        assert_eq!(fields.len(), 1);
        assert_eq!(parse(fields[0].as_bytes()).unwrap(), [e]);
    }
    // Windows out of range are left out.
    assert_eq!(
        params(false, false, Some(16), Some(7))
            .to_extension()
            .to_string(),
        "permessage-deflate"
    );
}
