use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_number_str(&self) -> Option<&str> {
        match self {
            JsonValue::Number(n) => Some(n.as_str()),
            _ => None,
        }
    }
}

pub fn parse(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser::new(input);
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(format!(
            "unexpected trailing character at byte {}",
            parser.pos
        ));
    }
    Ok(value)
}

pub fn format_pretty(value: &JsonValue, colored: bool) -> String {
    let mut out = String::new();
    write_pretty(value, 0, colored, &mut out);
    out
}

fn write_pretty(value: &JsonValue, indent: usize, colored: bool, out: &mut String) {
    match value {
        JsonValue::Null => push_styled(out, "null", "\x1b[33m", colored),
        JsonValue::Bool(b) => {
            let text = if *b { "true" } else { "false" };
            push_styled(out, text, "\x1b[33m", colored);
        }
        JsonValue::Number(n) => push_styled(out, n, "\x1b[35m", colored),
        JsonValue::String(s) => {
            let escaped = escape_json_string(s);
            push_styled(out, &escaped, "\x1b[32m", colored);
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                push_indent(out, indent + 2);
                write_pretty(item, indent + 2, colored, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (idx, (key, val)) in entries.iter().enumerate() {
                push_indent(out, indent + 2);
                let escaped_key = escape_json_string(key);
                push_styled(out, &escaped_key, "\x1b[1;36m", colored);
                out.push_str(": ");
                write_pretty(val, indent + 2, colored, out);
                if idx + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push('}');
        }
    }
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn push_styled(out: &mut String, text: &str, ansi_code: &str, colored: bool) {
    if colored {
        out.push_str(ansi_code);
        out.push_str(text);
        out.push_str("\x1b[0m");
    } else {
        out.push_str(text);
    }
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(format!(
                "unexpected byte '{}' at byte {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {}", start)),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction in number at byte {}", self.pos));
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
                return Err(format!("invalid exponent in number at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_string())?;
        Ok(slice.to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next_byte() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }

        let mut out = String::new();
        loop {
            let b = self
                .next_byte()
                .ok_or_else(|| "unterminated JSON string".to_string())?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated escape sequence".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u')
                                {
                                    return Err(format!(
                                        "unpaired high surrogate at byte {}",
                                        self.pos
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid low surrogate at byte {}",
                                        self.pos
                                    ));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid Unicode code point".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!("unpaired low surrogate at byte {}", self.pos));
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid Unicode code point".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!(
                                "invalid escape '\\{}' at byte {}",
                                other as char, self.pos
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "unescaped control character in string at byte {}",
                        self.pos - 1
                    ));
                }
                first => {
                    let start = self.pos - 1;
                    let width = utf8_char_width(first)?;
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err("truncated UTF-8 sequence in string".to_string());
                    }
                    let ch_str = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in string".to_string())?;
                    out.push_str(ch_str);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid unicode escape".to_string())?;
        let val =
            u16::from_str_radix(hex, 16).map_err(|_| format!("invalid hex escape '\\u{}'", hex))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // consume '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            self.skip_ws();
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // consume '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(format!(
                    "expected ':' after object key at byte {}",
                    self.pos
                ));
            }
            self.skip_ws();
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(entries)),
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn utf8_char_width(first: u8) -> Result<usize, String> {
    if first < 0x80 {
        Ok(1)
    } else if (0xC2..=0xDF).contains(&first) {
        Ok(2)
    } else if (0xE0..=0xEF).contains(&first) {
        Ok(3)
    } else if (0xF0..=0xF4).contains(&first) {
        Ok(4)
    } else {
        Err("invalid UTF-8 leading byte".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_api_sample_and_preserves_order() {
        let raw = r#"{"status":"success","country":"United States","lat":37.386,"lon":-122.0838,"query":"8.8.8.8","mobile":false,"extra":null,"tags":["dns","anycast"]}"#;
        let parsed = parse(raw).expect("valid json");
        let pretty = format_pretty(&parsed, false);
        let expected = "\
{
  \"status\": \"success\",
  \"country\": \"United States\",
  \"lat\": 37.386,
  \"lon\": -122.0838,
  \"query\": \"8.8.8.8\",
  \"mobile\": false,
  \"extra\": null,
  \"tags\": [
    \"dns\",
    \"anycast\"
  ]
}";
        assert_eq!(pretty, expected);
    }

    #[test]
    fn parses_unicode_and_surrogate_pairs() {
        let raw = r#"{"city":"München","emoji":"\uD83D\uDE80","escaped":"a\"b\\c\nd"}"#;
        let parsed = parse(raw).expect("valid json");
        match parsed {
            JsonValue::Object(entries) => {
                assert_eq!(entries[0].1, JsonValue::String("München".to_string()));
                assert_eq!(entries[1].1, JsonValue::String("🚀".to_string()));
                assert_eq!(entries[2].1, JsonValue::String("a\"b\\c\nd".to_string()));
            }
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn colored_output_contains_ansi_sequences() {
        let parsed = parse(r#"{"ok":true,"n":42}"#).unwrap();
        let colored = format_pretty(&parsed, true);
        assert!(colored.contains("\x1b[1;36m\"ok\"\x1b[0m"));
        assert!(colored.contains("\x1b[33mtrue\x1b[0m"));
        assert!(colored.contains("\x1b[35m42\x1b[0m"));
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(parse("").is_err());
        assert!(parse("{bad: 1}").is_err());
        assert!(parse("{\"a\": 1} extra").is_err());
        assert!(parse("[1, 2,]").is_err());
        assert!(parse("01").is_err());
    }
}
