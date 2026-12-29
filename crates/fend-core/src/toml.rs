//! Strict reader for the TOML used by policy and project files.
//!
//! Anything that is malformed, defined twice, or outside the supported subset
//! (dates and arrays of tables are not supported) is an error. Policy files are
//! a security boundary, so nothing may be skipped or guessed.

use std::collections::BTreeMap;

/// Project files are untrusted, so nesting must not be able to exhaust the stack.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<Value>),
    Table(Table),
}

impl Value {
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::Integer(_) => "integer",
            Self::Float(_) => "float",
            Self::Bool(_) => "boolean",
            Self::Array(_) => "array",
            Self::Table(_) => "table",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Entry {
    pub(crate) line: usize,
    pub(crate) value: Value,
}

/// How a table came to exist, which decides what may still be added to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Parent of a `[parent.child]` header.
    Implicit,
    Header,
    DottedKey,
    Inline,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Table {
    pub(crate) entries: BTreeMap<String, Entry>,
    origin: Origin,
}

impl Table {
    fn new(origin: Origin) -> Self {
        Self {
            entries: BTreeMap::new(),
            origin,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TomlError {
    pub(crate) line: usize,
    pub(crate) message: String,
}

type Result<T> = std::result::Result<T, TomlError>;

/// Parse a document. A leading byte order mark is ignored.
pub(crate) fn parse(content: &str) -> Result<Table> {
    let mut parser = Parser {
        rest: content.strip_prefix('\u{FEFF}').unwrap_or(content),
        line: 1,
    };
    let mut root = Table::new(Origin::Header);
    let mut section: Vec<String> = Vec::new();

    loop {
        parser.skip_blank_lines()?;
        let line = parser.line;
        match parser.peek() {
            None => return Ok(root),
            Some('[') => {
                parser.bump();
                if parser.peek() == Some('[') {
                    return Err(parser.error("arrays of tables are not supported"));
                }
                section = parser.key_path()?;
                parser.expect(']')?;
                parser.end_of_line()?;
                open_section(&mut root, &section, line)?;
            }
            Some(_) => {
                let path = parser.key_path()?;
                parser.expect('=')?;
                parser.skip_spaces();
                let value = parser.value(0)?;
                parser.end_of_line()?;
                let table = section_mut(&mut root, &section, line)?;
                insert(table, &path, Entry { line, value })?;
            }
        }
    }
}

fn error<T>(line: usize, message: impl Into<String>) -> Result<T> {
    Err(TomlError {
        line,
        message: message.into(),
    })
}

fn open_section(root: &mut Table, path: &[String], line: usize) -> Result<()> {
    let Some((last, parents)) = path.split_last() else {
        return error(line, "empty table name");
    };
    let mut table = root;
    for name in parents {
        table = child_table(table, name, Origin::Implicit, line)?;
    }
    if !table.entries.contains_key(last) {
        child_table(table, last, Origin::Header, line)?;
        return Ok(());
    }
    let table = child_table(table, last, Origin::Header, line)?;
    if table.origin != Origin::Implicit {
        return error(line, format!("table [{}] is defined twice", path.join(".")));
    }
    table.origin = Origin::Header;
    Ok(())
}

fn section_mut<'a>(root: &'a mut Table, path: &[String], line: usize) -> Result<&'a mut Table> {
    let mut table = root;
    for name in path {
        table = child_table(table, name, Origin::Implicit, line)?;
    }
    Ok(table)
}

/// The table called `name`, created with `origin` if it does not exist yet.
fn child_table<'a>(
    parent: &'a mut Table,
    name: &str,
    origin: Origin,
    line: usize,
) -> Result<&'a mut Table> {
    let entry = parent
        .entries
        .entry(name.to_string())
        .or_insert_with(|| Entry {
            line,
            value: Value::Table(Table::new(origin)),
        });
    match &mut entry.value {
        Value::Table(table) if table.origin != Origin::Inline => Ok(table),
        _ => error(line, format!("{name:?} is already defined")),
    }
}

fn insert(table: &mut Table, path: &[String], entry: Entry) -> Result<()> {
    let line = entry.line;
    let Some((last, parents)) = path.split_last() else {
        return error(line, "empty key");
    };
    let mut table = table;
    for name in parents {
        table = child_table(table, name, Origin::DottedKey, line)?;
        if table.origin != Origin::DottedKey {
            return error(line, format!("table {name:?} is already defined"));
        }
    }
    if table.entries.contains_key(last) {
        return error(
            line,
            format!("key {:?} is set more than once", path.join(".")),
        );
    }
    table.entries.insert(last.clone(), entry);
    Ok(())
}

struct Parser<'a> {
    rest: &'a str,
    line: usize,
}

impl Parser<'_> {
    fn error(&self, message: impl Into<String>) -> TomlError {
        TomlError {
            line: self.line,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<char> {
        self.rest.chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.rest = &self.rest[ch.len_utf8()..];
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn eat(&mut self, token: &str) -> bool {
        if !self.rest.starts_with(token) {
            return false;
        }
        for _ in token.chars() {
            self.bump();
        }
        true
    }

    fn expect(&mut self, expected: char) -> Result<()> {
        self.skip_spaces();
        if self.peek() == Some(expected) {
            self.bump();
            Ok(())
        } else {
            Err(self.error(format!("expected {expected:?}")))
        }
    }

    fn skip_spaces(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn eat_newline(&mut self) -> bool {
        self.eat("\r\n") || self.eat("\n")
    }

    fn skip_comment(&mut self) -> Result<()> {
        if self.peek() != Some('#') {
            return Ok(());
        }
        while !self.rest.is_empty() && !self.rest.starts_with("\r\n") {
            match self.peek() {
                Some('\n') => break,
                Some(ch) if is_forbidden_control(ch) => {
                    return Err(self.error("control character in comment"))
                }
                _ => self.bump(),
            };
        }
        Ok(())
    }

    /// Skip whitespace, comments and newlines.
    fn skip_blank_lines(&mut self) -> Result<()> {
        loop {
            self.skip_spaces();
            self.skip_comment()?;
            if !self.eat_newline() {
                return Ok(());
            }
        }
    }

    fn end_of_line(&mut self) -> Result<()> {
        self.skip_spaces();
        self.skip_comment()?;
        if self.rest.is_empty() || self.eat_newline() {
            Ok(())
        } else {
            Err(self.error("unexpected characters after value"))
        }
    }

    /// Possibly dotted key, e.g. ` network . "mode" `.
    fn key_path(&mut self) -> Result<Vec<String>> {
        let mut path = Vec::new();
        loop {
            self.skip_spaces();
            let key = match self.peek() {
                Some('"') => {
                    self.bump();
                    self.basic_string()?
                }
                Some('\'') => {
                    self.bump();
                    self.literal_string()?
                }
                _ => self.bare_key()?,
            };
            path.push(key);
            if path.len() > MAX_DEPTH {
                return Err(self.error("key is nested too deeply"));
            }
            self.skip_spaces();
            if self.peek() != Some('.') {
                return Ok(path);
            }
            self.bump();
        }
    }

    fn bare_key(&mut self) -> Result<String> {
        let end = self
            .rest
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'))
            .unwrap_or(self.rest.len());
        if end == 0 {
            return Err(self.error("expected a key"));
        }
        let (key, rest) = self.rest.split_at(end);
        self.rest = rest;
        Ok(key.to_string())
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(self.error("value is nested too deeply"));
        }
        match self.peek() {
            Some('"') => {
                if self.eat("\"\"\"") {
                    return self.multiline_string("\"\"\"").map(Value::String);
                }
                self.bump();
                self.basic_string().map(Value::String)
            }
            Some('\'') => {
                if self.eat("'''") {
                    return self.multiline_string("'''").map(Value::String);
                }
                self.bump();
                self.literal_string().map(Value::String)
            }
            Some('[') => self.array(depth),
            Some('{') => self.inline_table(depth),
            _ => self.scalar(),
        }
    }

    fn basic_string(&mut self) -> Result<String> {
        let mut text = String::new();
        loop {
            match self.next_in_line()? {
                '"' => return Ok(text),
                '\\' => text.push(self.escape()?),
                ch => text.push(ch),
            }
        }
    }

    fn literal_string(&mut self) -> Result<String> {
        let mut text = String::new();
        loop {
            match self.next_in_line()? {
                '\'' => return Ok(text),
                ch => text.push(ch),
            }
        }
    }

    fn next_in_line(&mut self) -> Result<char> {
        match self.peek() {
            None | Some('\n') => Err(self.error("unterminated string")),
            Some(ch) if is_forbidden_control(ch) => Err(self.error("control character in string")),
            Some(ch) => {
                self.bump();
                Ok(ch)
            }
        }
    }

    fn escape(&mut self) -> Result<char> {
        let digits = match self.bump() {
            Some('b') => return Ok('\u{8}'),
            Some('t') => return Ok('\t'),
            Some('n') => return Ok('\n'),
            Some('f') => return Ok('\u{c}'),
            Some('r') => return Ok('\r'),
            Some('"') => return Ok('"'),
            Some('\\') => return Ok('\\'),
            Some('u') => 4,
            Some('U') => 8,
            _ => return Err(self.error("invalid escape in string")),
        };
        let mut code = 0u32;
        for _ in 0..digits {
            let digit = self.bump().and_then(|ch| ch.to_digit(16));
            code = match digit {
                Some(digit) => (code << 4) | digit,
                None => return Err(self.error("invalid unicode escape")),
            };
        }
        char::from_u32(code).ok_or_else(|| self.error("invalid unicode escape"))
    }

    fn multiline_string(&mut self, delimiter: &str) -> Result<String> {
        let escapes = delimiter.starts_with('"');
        let mut text = String::new();
        self.eat_newline();
        loop {
            if self.eat(delimiter) {
                // Up to two quotes may directly precede the delimiter.
                let quote = &delimiter[..1];
                for _ in 0..2 {
                    if self.eat(quote) {
                        text.push_str(quote);
                    }
                }
                return Ok(text);
            }
            if self.eat_newline() {
                text.push('\n');
                continue;
            }
            match self.next_in_line()? {
                '\\' if escapes => {
                    let after = self.rest.trim_start_matches([' ', '\t']);
                    if after.starts_with('\n') || after.starts_with("\r\n") {
                        // A line-ending backslash joins the next non-blank text.
                        self.skip_spaces();
                        while self.eat_newline() {
                            self.skip_spaces();
                        }
                    } else {
                        text.push(self.escape()?);
                    }
                }
                ch => text.push(ch),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value> {
        self.bump();
        let mut items = Vec::new();
        loop {
            self.skip_blank_lines()?;
            if self.eat("]") {
                return Ok(Value::Array(items));
            }
            items.push(self.value(depth + 1)?);
            self.skip_blank_lines()?;
            if !self.eat(",") && self.peek() != Some(']') {
                return Err(self.error("expected ',' or ']' in array"));
            }
        }
    }

    fn inline_table(&mut self, depth: usize) -> Result<Value> {
        self.bump();
        let mut table = Table::new(Origin::Inline);
        self.skip_spaces();
        if self.eat("}") {
            return Ok(Value::Table(table));
        }
        loop {
            let line = self.line;
            let path = self.key_path()?;
            self.expect('=')?;
            self.skip_spaces();
            let value = self.value(depth + 1)?;
            insert(&mut table, &path, Entry { line, value })?;
            self.skip_spaces();
            if self.eat("}") {
                return Ok(Value::Table(table));
            }
            self.expect(',')?;
        }
    }

    fn scalar(&mut self) -> Result<Value> {
        let end = self
            .rest
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || "+-_.:".contains(ch)))
            .unwrap_or(self.rest.len());
        let (token, rest) = self.rest.split_at(end);
        let value = match token {
            "" => return Err(self.error("expected a value")),
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => parse_number(token).ok_or_else(|| {
                self.error(format!("invalid value {token:?}; strings must be quoted"))
            })?,
        };
        self.rest = rest;
        Ok(value)
    }
}

/// Decimal integers and floats, with `_` allowed between digits.
fn parse_number(token: &str) -> Option<Value> {
    let bytes = token.as_bytes();
    let misplaced_underscore = bytes.iter().enumerate().any(|(index, byte)| {
        let digit_at = |at: Option<usize>| {
            at.and_then(|at| bytes.get(at))
                .is_some_and(u8::is_ascii_digit)
        };
        *byte == b'_' && !(digit_at(index.checked_sub(1)) && digit_at(index.checked_add(1)))
    });
    if misplaced_underscore {
        return None;
    }
    let digits = token.replace('_', "");
    let unsigned = digits.strip_prefix(['+', '-']).unwrap_or(&digits);
    let leading_zero =
        unsigned.len() > 1 && unsigned.starts_with('0') && unsigned.as_bytes()[1].is_ascii_digit();
    if !unsigned.starts_with(|ch: char| ch.is_ascii_digit()) || leading_zero {
        return None;
    }
    if unsigned.bytes().all(|byte| byte.is_ascii_digit()) {
        return digits.parse().ok().map(Value::Integer);
    }
    let float_chars = |byte: u8| byte.is_ascii_digit() || b"+-.eE".contains(&byte);
    if !unsigned.bytes().all(float_chars) || unsigned.ends_with('.') {
        return None;
    }
    digits.parse().ok().map(Value::Float)
}

fn is_forbidden_control(ch: char) -> bool {
    ch.is_ascii_control() && ch != '\t'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(table: &'a Table, path: &str) -> &'a Value {
        let mut keys = path.split('.');
        let mut value = &table.entries[keys.next().unwrap()].value;
        for key in keys {
            let Value::Table(table) = value else {
                panic!("{key} is not in a table")
            };
            value = &table.entries[key].value;
        }
        value
    }

    fn string(text: &str) -> Value {
        Value::String(text.to_string())
    }

    #[test]
    fn parses_supported_syntax() {
        let doc = parse(concat!(
            "\u{FEFF}# comment\r\n",
            "top.level = \"dotted\"\r\n",
            "[ a . \"b\" ] # header\n",
            "s = \"q\\\"\\u0041 # [\" # trailing\n",
            "l = 'C:\\'\n",
            "n = -1_000\nz = 0\nf = 1.5e3\nt = true\n",
            "list = [ # open\n  \"x\", # ]\n  'y',\n]\n",
            "inline = { k = 1, d.e = [] }\n",
            "m = \"\"\"\nfirst\\\n   second\"\"\"\n",
            "[a]\nother = false",
        ))
        .unwrap();

        assert_eq!(get(&doc, "top.level"), &string("dotted"));
        assert_eq!(get(&doc, "a.b.s"), &string("q\"A # ["));
        assert_eq!(get(&doc, "a.b.l"), &string("C:\\"));
        assert_eq!(get(&doc, "a.b.n"), &Value::Integer(-1000));
        assert_eq!(get(&doc, "a.b.z"), &Value::Integer(0));
        assert_eq!(get(&doc, "a.b.f"), &Value::Float(1500.0));
        assert_eq!(get(&doc, "a.b.t"), &Value::Bool(true));
        assert_eq!(
            get(&doc, "a.b.list"),
            &Value::Array(vec![string("x"), string("y")])
        );
        assert_eq!(get(&doc, "a.b.inline.k"), &Value::Integer(1));
        assert_eq!(get(&doc, "a.b.inline.d.e"), &Value::Array(vec![]));
        assert_eq!(get(&doc, "a.b.m"), &string("firstsecond"));
        assert_eq!(get(&doc, "a.other"), &Value::Bool(false));
    }

    #[test]
    fn rejects_malformed_documents() {
        for content in [
            "key",
            "key =",
            "= 1",
            "key = bare",
            "key = off",
            "key = \"open",
            "key = \"line\nbreak\"",
            "key = \"bad \\x escape\"",
            "key = \"\\uD800\"",
            "key = 1 2",
            "key = 01",
            "key = 1__0",
            "key = 99999999999999999999",
            "key = 2024-01-01",
            "key = [1 2]",
            "key = [1",
            "key = { a = 1",
            "key = { a = 1, a = 2 }",
            "key = 1\nkey = 2",
            "[section",
            "[]",
            "[a] trailing",
            "[a]\n[a]",
            "[[a]]",
            "a = 1\n[a]",
            "a = { b = 1 }\n[a.c]",
            "a.b = 1\n[a]",
            "[a.b]\nc = 1\n[a]\nb.d = 2",
            "key = \"nul \0\"",
            "key = 1\rother = 2",
            "\u{FEFF}\u{FEFF}key = 1",
        ] {
            assert!(parse(content).is_err(), "{content:?}");
        }
    }

    #[test]
    fn errors_carry_the_line_number() {
        assert_eq!(parse("a = 1\n\n[b]\nc = ?").unwrap_err().line, 4);
        assert_eq!(parse("a = [\n1,\n2\nb = 3").unwrap_err().line, 4);
    }

    #[test]
    fn deep_nesting_is_an_error_not_a_stack_overflow() {
        assert!(parse(&format!("a = {}", "[".repeat(100_000))).is_err());
        assert!(parse(&format!("a = {}", "{a=".repeat(100_000))).is_err());
        assert!(parse(&format!("{}a = 1", "a.".repeat(100_000))).is_err());
    }
}
