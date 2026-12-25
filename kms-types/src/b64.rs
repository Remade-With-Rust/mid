//! `base64url` (no padding) serde adapter.
//!
//! Per [envelope_spec.md](../../../docs/kms/envelope_spec.md), binary fields
//! (nonces, pubkeys, signatures) ride the wire as `base64-url no-pad` strings.
//! On the type side they are plain `Vec<u8>` so [`NonceEnvelope::canonical_bytes`]
//! and friends can operate on raw bytes without re-decoding.
//!
//! Deserializing decodes the text the deserializer lends the visitor, instead
//! of first copying the whole base64 text into a `String` (40 KB for a root
//! signature). Serializing writes short fields through a stack buffer.

use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, DecodeError, Engine};
use serde::de::{self, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serializer};

/// Encoded text up to this long is built on the stack: a 32-byte nonce is 43
/// characters, a 64-byte signature 86, a 65-byte key 87.
const STACK_TEXT: usize = 128;

pub fn serialize<S: Serializer>(bytes: &Vec<u8>, ser: S) -> Result<S::Ok, S::Error> {
    serialize_slice(bytes, ser)
}

/// [`serialize`] over a slice: the same string, from a stack buffer when it
/// fits, else from a heap `String`.
pub(crate) fn serialize_slice<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
    let mut buf = [0u8; STACK_TEXT];
    if let Ok(n) = URL_SAFE_NO_PAD.encode_slice(bytes, &mut buf) {
        // base64 output is ASCII, so this always succeeds.
        if let Ok(text) = std::str::from_utf8(&buf[..n]) {
            return ser.serialize_str(text);
        }
    }
    ser.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    deserializer
        .deserialize_string(TextVisitor)?
        .map_err(de::Error::custom)
}

/// The decode outcome of one base64url string field, for `Option` fields:
/// `Option<Decoded>` deserializes exactly as `Option<String>` did, and the
/// caller raises the decode error afterwards, as it did after `String`.
pub(crate) struct Decoded(pub(crate) Result<Vec<u8>, DecodeError>);

impl<'de> Deserialize<'de> for Decoded {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_string(TextVisitor).map(Decoded)
    }
}

/// Accepts exactly what serde's `String` visitor accepts (any string, or
/// bytes that are UTF-8), with the same `expecting` text, and decodes it.
///
/// The decode result is handed back as a value, not raised as a
/// deserializer error, and turned into an error by the caller after the
/// deserializer returns. That is where `String`-then-decode raised it, and
/// it matters: serde_json stamps a position on an error raised inside its
/// string parse at the end of the string, but on an error raised afterwards
/// at the end of the enclosing object, so raising it inside the visitor
/// would change the error message.
struct TextVisitor;

impl<'de> Visitor<'de> for TextVisitor {
    type Value = Result<Vec<u8>, DecodeError>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(URL_SAFE_NO_PAD.decode(v))
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        match std::str::from_utf8(v) {
            Ok(s) => self.visit_str(s),
            Err(_) => Err(de::Error::invalid_value(Unexpected::Bytes(v), &self)),
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde::{Deserialize, Serialize};

    /// The adapter as it was: copy into a `String`, then decode.
    mod old {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use serde::{Deserialize, Deserializer, Serializer};

        #[allow(clippy::ptr_arg)]
        pub fn serialize<S: Serializer>(bytes: &Vec<u8>, ser: S) -> Result<S::Ok, S::Error> {
            ser.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
            let s = <String as Deserialize>::deserialize(de)?;
            URL_SAFE_NO_PAD
                .decode(s.as_bytes())
                .map_err(serde::de::Error::custom)
        }
    }

    // Both sides carry one serde name, so struct-level messages
    // ("expected struct T with 3 elements") read the same.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "T")]
    struct New {
        a: u8,
        #[serde(with = "crate::b64")]
        x: Vec<u8>,
        #[serde(with = "crate::b64")]
        y: Vec<u8>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "T")]
    struct Old {
        a: u8,
        #[serde(with = "old")]
        x: Vec<u8>,
        #[serde(with = "old")]
        y: Vec<u8>,
    }

    /// Through `flatten`, fields are read back from buffered content, not
    /// straight from the JSON parser: the other path serde takes.
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename = "Outer")]
    struct NewOuter {
        #[serde(flatten)]
        inner: New,
        z: u8,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename = "Outer")]
    struct OldOuter {
        #[serde(flatten)]
        inner: Old,
        z: u8,
    }

    fn same(new: Result<New, serde_json::Error>, old: Result<Old, serde_json::Error>, json: &str) {
        match (new, old) {
            (Ok(n), Ok(o)) => assert_eq!((n.a, n.x, n.y), (o.a, o.x, o.y), "{json}"),
            // serde names the Rust struct in a sequence-length error ("expected
            // struct New with 3 elements"), whatever `rename` says, so the two
            // twins' names are made one before comparing.
            (Err(n), Err(o)) => assert_eq!(
                n.to_string().replace("struct New", "struct T"),
                o.to_string().replace("struct Old", "struct T"),
                "{json}"
            ),
            (n, o) => panic!("{json}: new {n:?}, old {o:?}"),
        }
    }

    fn values() -> Vec<String> {
        let mut v: Vec<String> = [
            "\"\"",
            "\"AA\"",
            "\"AAA\"",
            "\"A\"",
            "\"AAAAA\"",
            "\"AA==\"",
            "\"AQID\"",
            "\"-_-_\"",
            "\"+/+/\"",
            "\"ab cd\"",
            "\"\\u0041\\u0041\"",
            "\"\\n\"",
            "\"\u{e9}\u{e9}\"",
            "\"AB\"",
            "5",
            "-1",
            "1.5",
            "null",
            "true",
            "[]",
            "[1,2]",
            "{}",
            "\"unterminated",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let long: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
        v.push(format!("\"{}\"", URL_SAFE_NO_PAD.encode(&long)));
        v
    }

    /// Same accepted inputs, same bytes, same error text (position included)
    /// as the String-then-decode adapter, for every value in every position
    /// of an object, with and without whitespace, directly and through
    /// `flatten` and `serde_json::Value`.
    #[test]
    fn deserialize_matches_the_string_then_decode_adapter() {
        for val in values() {
            let layouts = [
                format!("{{\"a\":1,\"x\":{val},\"y\":\"AQ\"}}"),
                format!("{{\"a\":1,\"y\":\"AQ\",\"x\":{val}}}"),
                format!("{{ \"a\" : 1 , \"x\" : {val} \n , \"y\" : \"AQ\" }}"),
                format!("{{\"x\":{val}  }}"),
                format!("{{\"a\":1,\"y\":\"AQ\",\"x\":{val}   \n}}"),
                format!("[1,{val},\"AQ\"]"),
                format!("[1, {val} ]"),
            ];
            for json in &layouts {
                same(serde_json::from_str(json), serde_json::from_str(json), json);
                same(
                    serde_json::from_slice(json.as_bytes()),
                    serde_json::from_slice(json.as_bytes()),
                    json,
                );
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(json) {
                    same(
                        serde_json::from_value(value.clone()),
                        serde_json::from_value(value),
                        json,
                    );
                }
                if json.starts_with('{') {
                    let outer = format!("{{\"z\":1,{}", &json[1..]);
                    let n: Result<NewOuter, _> = serde_json::from_str(&outer);
                    let o: Result<OldOuter, _> = serde_json::from_str(&outer);
                    match (n, o) {
                        (Ok(n), Ok(o)) => assert_eq!(
                            (n.z, n.inner.a, n.inner.x, n.inner.y),
                            (o.z, o.inner.a, o.inner.x, o.inner.y),
                            "{outer}"
                        ),
                        (Err(n), Err(o)) => assert_eq!(
                            n.to_string().replace("struct NewOuter", "struct Outer").replace("struct New", "struct T"),
                            o.to_string().replace("struct OldOuter", "struct Outer").replace("struct Old", "struct T"),
                            "{outer}"
                        ),
                        (n, o) => panic!("{outer}: new {n:?}, old {o:?}"),
                    }
                }
            }
        }
    }

    /// Serializing gives the same JSON for every length, on both sides of
    /// the stack buffer's size.
    #[test]
    fn serialize_matches_the_heap_string_adapter() {
        for len in 0..400usize {
            let x: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let y: Vec<u8> = x.iter().rev().copied().collect();
            let new = New { a: 7, x: x.clone(), y: y.clone() };
            let old = Old { a: 7, x, y };
            assert_eq!(
                serde_json::to_string(&new).unwrap(),
                serde_json::to_string(&old).unwrap(),
                "len {len}"
            );
            assert_eq!(
                serde_json::to_value(&new).unwrap(),
                serde_json::to_value(&old).unwrap(),
                "len {len}"
            );
        }
    }
}
