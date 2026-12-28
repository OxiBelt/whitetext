use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

/// The extensions of `value` as text, one string per extension.
fn texts(value: &str) -> Vec<String> {
    parse(value.as_bytes())
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn lists_of_extensions() {
    // The examples of RFC 6455 §9.1 and RFC 7692 §5 and §7.1.
    assert_eq!(texts("foo"), ["foo"]);
    assert_eq!(texts("foo, bar; baz=2"), ["foo", "bar; baz=2"]);
    assert_eq!(
        texts("mux; max-channels=4; flow-control, deflate-stream"),
        ["mux; max-channels=4; flow-control", "deflate-stream"]
    );
    assert_eq!(
        texts("permessage-deflate; client_max_window_bits; server_max_window_bits=10"),
        ["permessage-deflate; client_max_window_bits; server_max_window_bits=10"]
    );
    // Quoted values, whitespace, empty elements and case.
    assert_eq!(texts(r#"x; a="1""#), ["x; a=1"]);
    assert_eq!(texts(r#"x;a = "b\c" ;d"#), ["x; a=bc; d"]);
    assert_eq!(texts(" , x ,, Y\t;\tz , "), ["x", "Y; z"]);
    assert_eq!(texts(""), Vec::<String>::new());
    let list = parse(b"Permessage-Deflate; Server_No_Context_Takeover").unwrap();
    assert!(list[0].is("permessage-deflate"));
    assert_eq!(list[0].name(), "Permessage-Deflate");
    assert_eq!(list[0].params()[0].name(), "Server_No_Context_Takeover");
    assert_eq!(list[0].params()[0].value(), None);
    // Repeated parameters are kept, for the extension to judge.
    assert_eq!(texts("x; a; a=1"), ["x; a; a=1"]);
}

#[test]
fn invalid_lists() {
    for value in [
        "x;",
        "x; ;a",
        "x; a=",
        "x; a=\"\"",
        "x; a=\"b c\"",
        "x; a=\"b",
        "x; a=b=c",
        "x y",
        "x; a b",
        ";x",
        "\"x\"",
        "x; a=\"é\"",
        "x,; a",
    ] {
        assert_eq!(parse(value.as_bytes()), Err(InvalidField), "{value}");
    }
    assert_eq!(parse(b"x; a=\xff"), Err(InvalidField));
}

#[test]
fn several_fields_make_one_list() {
    let values = [
        HeaderValue::from_static("a; x=1"),
        HeaderValue::from_static(""),
        HeaderValue::from_static("b, c"),
    ];
    let list = parse_all(&values).unwrap();
    let names: Vec<&str> = list.iter().map(Extension::name).collect();
    assert_eq!(names, ["a", "b", "c"]);
    let bad = [
        HeaderValue::from_static("a"),
        HeaderValue::from_static("b;"),
    ];
    assert_eq!(parse_all(&bad), Err(InvalidField));
}

#[test]
fn building_and_writing() {
    let e = Extension::new("x")
        .unwrap()
        .with_param(Param::new("a", None).unwrap())
        .with_param(Param::new("b", Some("1")).unwrap());
    let f = Extension::new("y").unwrap();
    assert_eq!(to_value(&[e.clone(), f]).unwrap(), "x; a; b=1, y");
    assert_eq!(to_value(&[]), None);
    assert_eq!(
        parse(to_value(core::slice::from_ref(&e)).unwrap().as_bytes()),
        Ok(vec![e])
    );
    assert_eq!(Extension::new("a b"), Err(InvalidField));
    assert_eq!(Extension::new(""), Err(InvalidField));
    assert_eq!(Param::new("a", Some("")), Err(InvalidField));
    assert_eq!(Param::new("a=", None), Err(InvalidField));
}
