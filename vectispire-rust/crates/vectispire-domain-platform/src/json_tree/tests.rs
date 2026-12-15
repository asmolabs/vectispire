//! Each case measured on Jackson 2.22.4 (jackson-core and jackson-databind 2.22.4 from Maven Central):
//! `JsonMapper.builder().build().readTree(document).path("a").asText("D")`, or the refusal.

use super::{JsonNode, Malformed};

fn a(document: &str) -> Result<String, Malformed> {
    JsonNode::read(document).map(|node| {
        node.path("a")
            .text_or_none()
            .unwrap_or_else(|| "D".to_owned())
    })
}

#[test]
fn reads_what_jackson_reads_and_prints_it_as_jackson_does() {
    let cases: &[(&str, &str)] = &[
        ("{\"a\":1}xyz", "1"),
        ("{\"a\":1}}", "1"),
        ("{\"a\":1}  {", "1"),
        ("{\"a\":1}\u{0}", "1"),
        ("{\"a\":2}\n]", "2"),
        (" ", "D"),
        ("", "D"),
        ("{\"a\":null}", "D"),
        ("{\"a\":[1]}", ""),
        ("{\"a\":{}}", ""),
        ("{\"a\":1e400}", "Infinity"),
        ("{\"a\":-1e400}", "-Infinity"),
        ("{\"a\":99999999999999999999}", "99999999999999999999"),
        ("{\"a\":-99999999999999999999}", "-99999999999999999999"),
        ("{\"a\":1,\"a\":2}", "2"),
        ("{\"a\":1.50}", "1.5"),
        ("{\"a\":-0}", "0"),
        ("{\"a\":-0.0}", "-0.0"),
        ("{\"a\":1E2}", "100.0"),
        ("{\"a\":0.001}", "0.001"),
        ("{\"a\":1e7}", "1.0E7"),
        ("{\"a\":123456789012}", "123456789012"),
        ("{\"a\":\"\\u00e9\"}", "é"),
        ("\t\r\n{\"a\":\"ok\"}", "ok"),
        ("{\"a\" : 1 }", "1"),
        ("{\"a\":true}", "true"),
        ("[1]", "D"),
        ("\"x\"", "D"),
        // Jackson keeps the lone surrogate, which a Rust string cannot hold.
        ("{\"a\":\"\\uDC00x\"}", "\u{FFFD}x"),
        ("{\"a\":\"\\ud83d\\ude00\"}", "😀"),
    ];
    for (document, expected) in cases {
        assert_eq!(a(document).as_deref(), Ok(*expected), "{document:?}");
    }
}

#[test]
fn refuses_what_jackson_refuses() {
    for document in [
        "\u{FEFF}{\"a\":1}",
        "{\"a\":01}",
        "{\"a\":1.}",
        "{\"a\":.5}",
        "{\"a\":+1}",
        "{\"a\":NaN}",
        "{\"a\":\"x\ty\"}",
        "{\"a\":\"\\x\"}",
        "{\"a\":truex}",
        "{\"a\":true,}",
        "{'a':1}",
        "{\"a\":1 /*c*/}",
        "nul",
        "{\"a\":[1,]}",
        "{not json",
    ] {
        assert_eq!(a(document), Err(Malformed), "{document:?}");
    }
}

#[test]
fn the_ceilings_are_jacksons() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
    assert!(JsonNode::read(&nested(1000)).is_ok());
    assert!(JsonNode::read(&objects(1000)).is_ok());
    assert_eq!(JsonNode::read(&nested(1001)), Err(Malformed));
    assert_eq!(JsonNode::read(&objects(1001)), Err(Malformed));

    let integer = |digits: usize| format!("{{\"a\":{}}}", "1".repeat(digits));
    assert!(a(&integer(1000)).is_ok());
    assert_eq!(a(&integer(1001)), Err(Malformed));
    assert!(a(&format!("{{\"a\":-{}}}", "1".repeat(1000))).is_ok());
    assert!(a(&format!("{{\"a\":0.{}}}", "1".repeat(1000))).is_ok());
    assert_eq!(
        a(&format!("{{\"a\":0.{}}}", "1".repeat(1001))),
        Err(Malformed)
    );
    assert_eq!(
        a(&format!("{{\"a\":1{}e5}}", "1".repeat(998))).as_deref(),
        Ok("Infinity")
    );
    assert_eq!(
        a(&format!("{{\"a\":1{}e5}}", "1".repeat(999))),
        Err(Malformed)
    );

    let name = |length: usize| format!("{{\"{}\":1}}", "k".repeat(length));
    assert!(JsonNode::read(&name(50_000)).is_ok());
    assert_eq!(JsonNode::read(&name(50_001)), Err(Malformed));
}

#[test]
fn as_text_without_a_default() {
    let node = JsonNode::read("{\"n\":null,\"o\":{}}").expect("read");
    assert_eq!(node.path("n").text(), "null");
    assert_eq!(node.path("o").text(), "");
    assert_eq!(node.path("absent").text(), "");
    assert!(node.has("n") && !node.has_non_null("n") && node.has_non_null("o"));
}
