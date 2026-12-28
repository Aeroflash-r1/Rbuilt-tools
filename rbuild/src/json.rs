use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
}

/// Maximum nesting depth accepted by the JSON parser. Deeper inputs are rejected
/// instead of recursing until the stack overflows (mirrors serde_json's default).
const MAX_JSON_DEPTH: usize = 128;

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("JSON trailing bytes at offset {}", p.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8, String> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "Unexpected end of JSON input".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn expect(&mut self, expected: u8) -> Result<(), String> {
        let b = self.next()?;
        if b != expected {
            return Err(format!(
                "JSON expected '{}' at offset {}, got '{}'",
                expected as char,
                self.pos - 1,
                b as char
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "Unexpected end of JSON value".to_string())?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!(
                "Unexpected JSON char '{}' at {}",
                b as char, self.pos
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth >= MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}"
            ));
        }
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => break,
                other => {
                    return Err(format!(
                        "JSON object expected ',' or '}}' at {}, got '{}'",
                        self.pos - 1,
                        other as char
                    ));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth >= MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting exceeds maximum depth of {MAX_JSON_DEPTH}"
            ));
        }
        self.expect(b'[')?;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            arr.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => break,
                other => {
                    return Err(format!(
                        "JSON array expected ',' or ']' at {}, got '{}'",
                        self.pos - 1,
                        other as char
                    ));
                }
            }
        }
        Ok(JsonValue::Array(arr))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        // Raw (unescaped) bytes are validated/copied in spans between escapes,
        // so multi-byte UTF-8 costs O(length of span), not O(rest of input) per char.
        let mut seg_start = self.pos;
        loop {
            let b = self
                .peek()
                .ok_or_else(|| "Unterminated JSON string".to_string())?;
            match b {
                b'"' => {
                    let seg = std::str::from_utf8(&self.bytes[seg_start..self.pos])
                        .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                    out.push_str(seg);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let seg = std::str::from_utf8(&self.bytes[seg_start..self.pos])
                        .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                    out.push_str(seg);
                    self.pos += 1; // consume '\'
                    let esc = self.next()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("Invalid UTF-16 surrogate pair in JSON".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    "Invalid Unicode code point in JSON".to_string()
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "Invalid Unicode escape in JSON".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("Invalid JSON escape '\\{}'", other as char)),
                    }
                    seg_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "Unescaped control character in JSON string at offset {}",
                        self.pos
                    ));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Truncated \\uXXXX escape in JSON".to_string())?;
        let s =
            std::str::from_utf8(slice).map_err(|_| "Non-ASCII hex escape in JSON".to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("Invalid hex escape \\u{s}"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        // Strict RFC 8259 grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!(
                    "Invalid JSON number at offset {start}: digit expected"
                ));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "Invalid JSON number at offset {start}: digit expected after '.'"
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "Invalid JSON number at offset {start}: digit expected in exponent"
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in JSON number".to_string())?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("Invalid JSON number '{s}'"))?;
        if !n.is_finite() {
            return Err(format!("JSON number out of range '{s}'"));
        }
        Ok(JsonValue::Number(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gmm_snippet() {
        let s = r#"{"formatVersion":"1.1","variants":[{"name":"release","attributes":{"org.gradle.usage":"java-runtime"},"files":[{"name":"a.aar","url":"a-1.0.aar"}],"dependencies":[{"group":"androidx.core","module":"core","version":{"requires":"1.15.0"}}]}]}"#;
        let v = parse_json(s).expect("parse");
        assert_eq!(v.get_str("formatVersion"), Some("1.1"));
        let vars = v.get("variants").and_then(|x| x.as_array()).expect("vars");
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].get_str("name"), Some("release"));
    }

    #[test]
    fn parses_unicode_escape() {
        let v = parse_json(r#""hello \u00b7 rust""#).expect("parse");
        assert_eq!(v.as_str(), Some("hello · rust"));
    }

    #[test]
    fn rejects_excessively_deep_nesting_without_stack_overflow() {
        let deep = format!("{}1{}", "[".repeat(512), "]".repeat(512));
        assert!(parse_json(&deep).is_err());
        let deep_obj = format!("{}1{}", "{\"a\":".repeat(512), "}".repeat(512));
        assert!(parse_json(&deep_obj).is_err());
        // Reasonable nesting still parses.
        let ok = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json(&ok).is_ok());
    }

    #[test]
    fn rejects_invalid_numbers_and_control_characters() {
        for bad in ["01", "1.", "-", "1e", "1e+", "+1", ".5", ""] {
            assert!(parse_json(bad).is_err(), "expected rejection of {bad:?}");
        }
        for good in ["0", "-0", "123", "-12.5", "1e10", "1.5E-3", "0.25"] {
            assert!(parse_json(good).is_ok(), "expected acceptance of {good:?}");
        }
        assert!(parse_json("\"tab\there\"").is_err());
        assert!(parse_json("\"newline\nhere\"").is_err());
        assert!(parse_json("[01]").is_err());
    }

    #[test]
    fn parses_long_multibyte_string() {
        let inner = "héllo·wörld—emoji😀".repeat(2_000);
        let v = parse_json(&format!("\"{inner}\"")).expect("parse");
        assert_eq!(v.as_str(), Some(inner.as_str()));
    }
}
