//! A strict RFC 8259 reader for one JSON object, reading strings and
//! validating every other value it steps over.

use alloc::string::String;
use core::char;

use crate::crypto::jwk::JwkError;

/// Deepest array or object nesting stepped over inside a member value.
pub(super) const MAX_DEPTH: usize = 16;

/// A member value: string text, or any other JSON value.
pub(super) enum JsonValue {
    Text(String),
    Other,
}

pub(super) struct JsonReader<'a> {
    rest: &'a str,
}

impl<'a> JsonReader<'a> {
    pub(super) const fn new(text: &'a str) -> Self {
        Self { rest: text }
    }

    /// Reads an object, handing each member's name to `member`, which must
    /// read that member's value.
    pub(super) fn object(
        &mut self,
        mut member: impl FnMut(&mut Self, String) -> Result<(), JwkError>,
    ) -> Result<(), JwkError> {
        self.expect("{")?;
        if self.eat("}") {
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            let name = self.string()?;
            self.expect(":")?;
            member(self, name)?;
            if self.eat("}") {
                return Ok(());
            }
            self.expect(",")?;
        }
    }

    /// Reads a value whose arrays and objects nest at most `depth` deep.
    pub(super) fn value(&mut self, depth: usize) -> Result<JsonValue, JwkError> {
        self.skip_whitespace();
        match self.rest.chars().next() {
            Some('"') => return self.string().map(JsonValue::Text),
            Some('{') => {
                let inner = Self::descend(depth)?;
                self.object(|reader, _| reader.value(inner).map(drop))?;
            }
            Some('[') => self.array(Self::descend(depth)?)?,
            Some('-' | '0'..='9') => self.number()?,
            _ => self.literal()?,
        }
        Ok(JsonValue::Other)
    }

    /// Checks that nothing but whitespace is left.
    pub(super) fn finish(mut self) -> Result<(), JwkError> {
        self.skip_whitespace();
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(JwkError::MalformedJson)
        }
    }

    fn descend(depth: usize) -> Result<usize, JwkError> {
        depth
            .checked_sub(1)
            .ok_or(JwkError::NestingTooDeep { max: MAX_DEPTH })
    }

    fn array(&mut self, depth: usize) -> Result<(), JwkError> {
        self.expect("[")?;
        if self.eat("]") {
            return Ok(());
        }
        loop {
            self.value(depth)?;
            if self.eat("]") {
                return Ok(());
            }
            self.expect(",")?;
        }
    }

    fn literal(&mut self) -> Result<(), JwkError> {
        if ["true", "false", "null"]
            .into_iter()
            .any(|word| self.take(word))
        {
            Ok(())
        } else {
            Err(JwkError::MalformedJson)
        }
    }

    fn number(&mut self) -> Result<(), JwkError> {
        self.take("-");
        if !self.take("0") {
            self.digits()?;
        }
        if self.take(".") {
            self.digits()?;
        }
        if self.take("e") || self.take("E") {
            let _signed = self.take("+") || self.take("-");
            self.digits()?;
        }
        Ok(())
    }

    fn digits(&mut self) -> Result<(), JwkError> {
        let after = self.rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if after.len() == self.rest.len() {
            return Err(JwkError::MalformedJson);
        }
        self.rest = after;
        Ok(())
    }

    fn string(&mut self) -> Result<String, JwkError> {
        if !self.take("\"") {
            return Err(JwkError::MalformedJson);
        }
        let mut text = String::new();
        loop {
            match self.next_char()? {
                '"' => return Ok(text),
                '\\' => text.push(self.escape()?),
                '\0'..='\u{1F}' => return Err(JwkError::MalformedJson),
                other => text.push(other),
            }
        }
    }

    fn escape(&mut self) -> Result<char, JwkError> {
        Ok(match self.next_char()? {
            plain @ ('"' | '\\' | '/') => plain,
            'b' => '\u{8}',
            'f' => '\u{C}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => return self.unicode_escape(),
            _ => return Err(JwkError::MalformedJson),
        })
    }

    /// A `\u` escape past its `u`; a code point beyond the basic plane is a
    /// pair of them.
    fn unicode_escape(&mut self) -> Result<char, JwkError> {
        let first = self.code_unit()?;
        if let Some(scalar) = char::from_u32(u32::from(first)) {
            return Ok(scalar);
        }
        if !self.take("\\u") {
            return Err(JwkError::MalformedJson);
        }
        let second = self.code_unit()?;
        char::decode_utf16([first, second])
            .next()
            .and_then(Result::ok)
            .ok_or(JwkError::MalformedJson)
    }

    fn code_unit(&mut self) -> Result<u16, JwkError> {
        (0..4).try_fold(0_u16, |unit, _| {
            self.next_char()?
                .to_digit(16)
                .and_then(|digit| u16::try_from(digit).ok())
                .map(|digit| (unit << 4) | digit)
                .ok_or(JwkError::MalformedJson)
        })
    }

    fn next_char(&mut self) -> Result<char, JwkError> {
        let mut chars = self.rest.chars();
        let next = chars.next().ok_or(JwkError::MalformedJson)?;
        self.rest = chars.as_str();
        Ok(next)
    }

    fn skip_whitespace(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    /// Consumes `token` if it is next.
    fn take(&mut self, token: &str) -> bool {
        self.rest
            .strip_prefix(token)
            .map(|rest| self.rest = rest)
            .is_some()
    }

    /// Consumes `token` if it is next after whitespace.
    fn eat(&mut self, token: &str) -> bool {
        self.skip_whitespace();
        self.take(token)
    }

    fn expect(&mut self, token: &str) -> Result<(), JwkError> {
        if self.eat(token) {
            Ok(())
        } else {
            Err(JwkError::MalformedJson)
        }
    }
}
