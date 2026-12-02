// SPDX-License-Identifier: BSD-2-Clause-Patent
//! A small JSON value for reports.
//!
//! `pretty` writes exactly what Python's `json.dumps(value, indent=2,
//! sort_keys=True)` writes for the same value, so a report can be compared
//! with the reference byte for byte.

use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn object() -> Json {
        Json::Object(BTreeMap::new())
    }

    /// Set `key` in an object; panics on other values, which would be a programming error.
    pub fn set(&mut self, key: &str, value: impl Into<Json>) -> &mut Json {
        match self {
            Json::Object(map) => {
                map.insert(key.to_owned(), value.into());
            }
            _ => panic!("set on a non-object JSON value"),
        }
        self
    }

    pub fn with(mut self, key: &str, value: impl Into<Json>) -> Json {
        self.set(key, value);
        self
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// `json.dumps(value, indent=2, sort_keys=True)`.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0, true);
        out
    }

    /// `json.dumps(value, sort_keys=True)` on one line.
    pub fn compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0, false);
        out
    }

    /// `json.dumps(value, sort_keys=True, separators=(",", ":"))`, the form digests are taken over.
    pub fn canonical(&self) -> String {
        self.compact_with(",", ":")
    }

    fn compact_with(&self, item: &str, key: &str) -> String {
        match self {
            Json::List(items) if !items.is_empty() => {
                format!("[{}]", items.iter().map(|value| value.compact_with(item, key)).collect::<Vec<_>>().join(item))
            }
            Json::Object(map) if !map.is_empty() => {
                let mut out = String::from("{");
                for (position, (name, value)) in map.iter().enumerate() {
                    if position > 0 {
                        out.push_str(item);
                    }
                    escape(&mut out, name);
                    out.push_str(key);
                    out.push_str(&value.compact_with(item, key));
                }
                out.push('}');
                out
            }
            other => other.compact(),
        }
    }

    fn write(&self, out: &mut String, depth: usize, indent: bool) {
        let newline = |out: &mut String, depth: usize| {
            out.push('\n');
            out.extend(std::iter::repeat_n(' ', 2 * depth));
        };
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Json::Int(value) => {
                let _ = write!(out, "{value}");
            }
            Json::Str(text) => escape(out, text),
            Json::List(items) if items.is_empty() => out.push_str("[]"),
            Json::Object(map) if map.is_empty() => out.push_str("{}"),
            Json::List(items) => {
                out.push('[');
                for (position, item) in items.iter().enumerate() {
                    if position > 0 {
                        out.push_str(if indent { "," } else { ", " });
                    }
                    if indent {
                        newline(out, depth + 1);
                    }
                    item.write(out, depth + 1, indent);
                }
                if indent {
                    newline(out, depth);
                }
                out.push(']');
            }
            Json::Object(map) => {
                out.push('{');
                for (position, (key, value)) in map.iter().enumerate() {
                    if position > 0 {
                        out.push_str(if indent { "," } else { ", " });
                    }
                    if indent {
                        newline(out, depth + 1);
                    }
                    escape(out, key);
                    out.push_str(": ");
                    value.write(out, depth + 1, indent);
                }
                if indent {
                    newline(out, depth);
                }
                out.push('}');
            }
        }
    }
}

impl Json {
    /// Parse JSON text with integer numbers (reports hold no other numbers).
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser { bytes: text.as_bytes(), at: 0 };
        let value = parser.value()?;
        parser.space();
        if parser.at != parser.bytes.len() {
            return Err(format!("trailing characters at byte {}", parser.at));
        }
        Ok(value)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while self.bytes.get(self.at).is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.at += 1;
        }
    }

    fn expect(&mut self, literal: &str) -> Result<(), String> {
        if self.bytes[self.at..].starts_with(literal.as_bytes()) {
            self.at += literal.len();
            Ok(())
        } else {
            Err(format!("expected {literal} at byte {}", self.at))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.bytes.get(self.at) {
            Some(b'n') => self.expect("null").map(|_| Json::Null),
            Some(b't') => self.expect("true").map(|_| Json::Bool(true)),
            Some(b'f') => self.expect("false").map(|_| Json::Bool(false)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(self.value()?);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => { self.at += 1; return Ok(Json::List(items)); }
                        _ => return Err(format!("expected , or ] at byte {}", self.at)),
                    }
                }
            }
            Some(b'{') => {
                self.at += 1;
                let mut map = BTreeMap::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Json::Object(map));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.space();
                    self.expect(":")?;
                    let value = self.value()?;
                    map.insert(key, value);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => { self.at += 1; return Ok(Json::Object(map)); }
                        _ => return Err(format!("expected , or }} at byte {}", self.at)),
                    }
                }
            }
            Some(byte) if *byte == b'-' || byte.is_ascii_digit() => {
                let start = self.at;
                self.at += 1;
                while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                std::str::from_utf8(&self.bytes[start..self.at]).unwrap().parse::<i128>()
                    .map(Json::Int).map_err(|_| format!("unsupported number at byte {start}"))
            }
            _ => Err(format!("unexpected input at byte {}", self.at)),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect("\"")?;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.at) else { return Err("unterminated string".into()) };
            self.at += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = *self.bytes.get(self.at).ok_or("unterminated escape")?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = |parser: &mut Self| -> Result<u32, String> {
                                let digits = parser.bytes.get(parser.at..parser.at + 4).ok_or("short \\u escape")?;
                                parser.at += 4;
                                u32::from_str_radix(std::str::from_utf8(digits).map_err(|_| "bad \\u escape")?, 16)
                                    .map_err(|_| "bad \\u escape".to_owned())
                            };
                            let first = unit(self)?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                self.expect("\\u")?;
                                let second = unit(self)?;
                                0x10000 + ((first - 0xD800) << 10) + (second.wrapping_sub(0xDC00) & 0x3FF)
                            } else {
                                first
                            };
                            out.push(char::from_u32(code).ok_or("invalid \\u escape")?);
                        }
                        _ => return Err(format!("bad escape at byte {}", self.at)),
                    }
                }
                _ => {
                    // Copy one whole UTF-8 sequence.
                    let start = self.at - 1;
                    let length = match byte { 0..=0x7F => 1, 0xC0..=0xDF => 2, 0xE0..=0xEF => 3, _ => 4 };
                    let piece = self.bytes.get(start..start + length).ok_or("truncated UTF-8")?;
                    out.push_str(std::str::from_utf8(piece).map_err(|_| "invalid UTF-8")?);
                    self.at = start + length;
                }
            }
        }
    }
}

/// Python's default `ensure_ascii` escaping.
fn escape(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7E => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl From<bool> for Json {
    fn from(value: bool) -> Json {
        Json::Bool(value)
    }
}
impl From<&str> for Json {
    fn from(value: &str) -> Json {
        Json::Str(value.to_owned())
    }
}
impl From<String> for Json {
    fn from(value: String) -> Json {
        Json::Str(value)
    }
}
macro_rules! integers {
    ($($kind:ty),*) => {$(
        impl From<$kind> for Json {
            fn from(value: $kind) -> Json {
                Json::Int(value as i128)
            }
        }
    )*};
}
integers!(u8, u16, u32, u64, usize, i32, i64, i128);
impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Json {
        value.map_or(Json::Null, Into::into)
    }
}
impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(value: Vec<T>) -> Json {
        Json::List(value.into_iter().map(Into::into).collect())
    }
}
impl<K: Into<String>, V: Into<Json>> From<BTreeMap<K, V>> for Json {
    fn from(value: BTreeMap<K, V>) -> Json {
        Json::Object(value.into_iter().map(|(key, value)| (key.into(), value.into())).collect())
    }
}

/// `hex(value)` in Python.
pub fn hex(value: impl Into<i128>) -> String {
    let value = value.into();
    if value < 0 { format!("-{:#x}", -value) } else { format!("{value:#x}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python_formatting() {
        // json.dumps({"b": [1, {"c": None}], "a": "é\n", "e": {}, "d": []}, indent=2, sort_keys=True)
        let value = Json::object()
            .with("b", Json::List(vec![1.into(), Json::object().with("c", Json::Null)]))
            .with("a", "\u{e9}\n")
            .with("e", Json::object())
            .with("d", Json::List(vec![]));
        assert_eq!(value.pretty(),
                   "{\n  \"a\": \"\\u00e9\\n\",\n  \"b\": [\n    1,\n    {\n      \"c\": null\n    }\n  ],\n  \"d\": [],\n  \"e\": {}\n}");
        assert_eq!(value.compact(), "{\"a\": \"\\u00e9\\n\", \"b\": [1, {\"c\": null}], \"d\": [], \"e\": {}}");
        assert_eq!(hex(-16), "-0x10");
        assert_eq!(Json::parse(&value.pretty()).unwrap(), value);
        assert_eq!(Json::parse("[\"\\ud83d\\ude00\", -3]").unwrap(), Json::List(vec!["\u{1F600}".into(), Json::Int(-3)]));
    }
}
