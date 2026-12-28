// Copyright 2015-2016 Benjamin Fry
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::serialize::txt::errors::{LexerError, LexerResult};

/// A Lexer for Zone files
///
/// The lexer only holds the text, tokens are produced by a [`Cursor`] which borrows it. This
/// allows tokens to borrow from the text, and to outlive subsequent calls to
/// [`Cursor::next_token()`].
#[cfg(feature = "std")]
pub(crate) struct Lexer<'a> {
    txt: Cow<'a, str>,
    position: Position,
}

#[cfg(feature = "std")]
impl<'a> Lexer<'a> {
    /// Creates a new lexer with the given data to parse
    pub(crate) fn new(txt: impl Into<Cow<'a, str>>) -> Self {
        Lexer {
            txt: txt.into(),
            position: Position::START,
        }
    }

    /// Returns a cursor over the text, starting where the lexer was last suspended
    pub(crate) fn cursor(&self) -> Cursor<'_> {
        Cursor {
            txt: &self.txt,
            position: self.position,
        }
    }

    /// Records the position of a cursor, such that the next [`Lexer::cursor()`] continues from it
    pub(crate) fn suspend(&mut self, position: Position) {
        self.position = position;
    }
}

/// A position in the text of a [`Lexer`]
#[derive(Clone, Copy)]
pub(crate) struct Position {
    /// Byte offset of the next unread character, always on a char boundary
    offset: usize,
    /// Leading whitespace is only significant (a `Blank`) at the start of a line
    start_of_line: bool,
}

impl Position {
    const START: Self = Self {
        offset: 0,
        start_of_line: true,
    };
}

/// Produces the tokens of a zone file, borrowing from the text wherever possible
pub(crate) struct Cursor<'d> {
    txt: &'d str,
    position: Position,
}

impl<'d> Cursor<'d> {
    /// Creates a cursor at the start of the given text
    pub(crate) fn new(txt: &'d str) -> Self {
        Self {
            txt,
            position: Position::START,
        }
    }

    /// The current position, see [`Lexer::suspend()`]
    #[cfg(feature = "std")]
    pub(crate) fn position(&self) -> Position {
        self.position
    }

    /// Return the next Token in the string
    pub(crate) fn next_token(&mut self) -> LexerResult<Option<LexToken<'d>>> {
        let bytes = self.txt.as_bytes();

        if self.position.start_of_line {
            let Some(&byte) = bytes.get(self.position.offset) else {
                return Ok(None);
            };

            let class = CLASS[byte as usize];
            if class & NEWLINE != 0 {
                return self.eol().map(Some);
            }

            self.position.start_of_line = false;
            // white space at the start of line is a Blank, only one character is consumed, the
            // remainder is gobbled when lexing the rest of the line
            let blank = match class & NON_ASCII != 0 {
                false => (class & WHITESPACE != 0) as usize,
                true => match self.peek() {
                    Some(ch) if ch.is_whitespace() => ch.len_utf8(),
                    _ => 0,
                },
            };

            if blank > 0 {
                self.position.offset += blank;
                return Ok(Some(LexToken::Blank));
            }
        }

        loop {
            let Some(&byte) = bytes.get(self.position.offset) else {
                return Ok(None);
            };

            let class = CLASS[byte as usize];
            if class == 0 {
                return self.char_data().map(Some);
            }

            if class & WHITESPACE != 0 {
                if class & NEWLINE != 0 {
                    return self.eol().map(Some);
                }

                self.position.offset += 1; // gobble other whitespace
                continue;
            }

            return match byte {
                b'@' => {
                    self.position.offset += 1;
                    Ok(Some(LexToken::At))
                }
                b'(' => {
                    self.position.offset += 1;
                    self.list()
                }
                b')' => Err(LexerError::IllegalCharacter(')')),
                b'$' => {
                    self.position.offset += 1;
                    self.dollar().map(Some)
                }
                b'"' => {
                    self.position.offset += 1;
                    self.quoted().map(Some)
                }
                b';' => {
                    self.skip_comment();
                    match self.position.offset == bytes.len() {
                        true => Ok(None),
                        false => self.eol().map(Some),
                    }
                }
                _ if class & NON_ASCII != 0 => match self.peek() {
                    Some(ch) if ch.is_whitespace() => {
                        self.position.offset += ch.len_utf8();
                        continue;
                    }
                    Some(ch) if ch.is_control() => Err(LexerError::UnrecognizedChar(ch)),
                    _ => self.char_data().map(Some),
                },
                _ if class & CONTROL != 0 => Err(LexerError::UnrecognizedChar(byte as char)),
                // not special at the start of a token, e.g. `\`
                _ => self.char_data().map(Some),
            };
        }
    }

    /// `[a-zA-Z, non-control utf8]+`, outside of a list
    fn char_data(&mut self) -> LexerResult<LexToken<'d>> {
        let data = self.scan_char_data()?;
        match self.txt.as_bytes().get(self.position.offset) {
            Some(b')') => Err(LexerError::IllegalCharacter(')')),
            _ => Ok(LexToken::CharData(Cow::Borrowed(data))),
        }
    }

    /// Scans character data up to, and not including, the next whitespace, `)`, `;`, or the end
    /// of the text
    fn scan_char_data(&mut self) -> LexerResult<&'d str> {
        let bytes = self.txt.as_bytes();
        let start = self.position.offset;
        let mut end = start;

        while let Some(&byte) = bytes.get(end) {
            let class = CLASS[byte as usize];
            if class & CHAR_DATA_STOP == 0 {
                end += 1;
                continue;
            }

            if class & NON_ASCII != 0 {
                match self.txt[end..].chars().next() {
                    Some(ch) if ch.is_whitespace() => break,
                    Some(ch) if ch.is_control() => return Err(LexerError::UnrecognizedChar(ch)),
                    Some(ch) => {
                        end += ch.len_utf8();
                        continue;
                    }
                    None => break,
                }
            }

            if class & CONTROL != 0 {
                return Err(LexerError::UnrecognizedChar(byte as char));
            }

            break; // whitespace, ')' or ';'
        }

        self.position.offset = end;
        Ok(&self.txt[start..end])
    }

    /// `(..)`, the opening `(` has been consumed
    fn list(&mut self) -> LexerResult<Option<LexToken<'d>>> {
        let bytes = self.txt.as_bytes();
        let mut list = Vec::new();

        loop {
            let Some(&byte) = bytes.get(self.position.offset) else {
                return Err(LexerError::UnclosedList);
            };

            let class = CLASS[byte as usize];
            if class & WHITESPACE != 0 {
                self.position.offset += 1;
                continue;
            }

            match byte {
                b';' => {
                    self.skip_comment();
                    if self.position.offset == bytes.len() {
                        // TODO: return `LexerError::UnclosedList` instead of `Ok(None)` when
                        // a list hits EOF inside a comment.
                        return Ok(None);
                    }
                    continue;
                }
                b')' => {
                    self.position.offset += 1;
                    return Ok(Some(LexToken::List(list)));
                }
                _ if class & NON_ASCII != 0 => match self.peek() {
                    Some(ch) if ch.is_whitespace() => {
                        self.position.offset += ch.len_utf8();
                        continue;
                    }
                    Some(ch) if ch.is_control() => return Err(LexerError::UnrecognizedChar(ch)),
                    _ => {}
                },
                _ if class & CONTROL != 0 => {
                    return Err(LexerError::UnrecognizedChar(byte as char));
                }
                _ => {}
            }

            let data = Cow::Borrowed(self.scan_char_data()?);
            if self.position.offset == bytes.len() {
                // TODO: return `LexerError::UnclosedList` instead of yielding the trailing item
                // when a list hits EOF mid-token.
                return Ok(Some(LexToken::CharData(data)));
            }

            list.push(data);
        }
    }

    /// `$INCLUDE`, `$ORIGIN` or `$TTL`, the `$` has been consumed
    fn dollar(&mut self) -> LexerResult<LexToken<'d>> {
        let bytes = self.txt.as_bytes();
        let start = self.position.offset;
        // TODO: scan up to the next delimiter and include the unrecognized directive name
        // in `LexerError::UnrecognizedDollar` instead of an empty string.
        while bytes
            .get(self.position.offset)
            .is_some_and(u8::is_ascii_uppercase)
        {
            self.position.offset += 1;
        }

        match &bytes[start..self.position.offset] {
            b"INCLUDE" => Ok(LexToken::Include),
            b"ORIGIN" => Ok(LexToken::Origin),
            b"TTL" => Ok(LexToken::Ttl),
            _ => Err(LexerError::UnrecognizedDollar(String::new())),
        }
    }

    /// `".*"`, the opening `"` has been consumed
    fn quoted(&mut self) -> LexerResult<LexToken<'d>> {
        let start = self.position.offset;
        self.skip_quoted();

        match self.txt.as_bytes().get(self.position.offset) {
            // end and gobble the '"'
            Some(b'"') => {
                let data = &self.txt[start..self.position.offset];
                self.position.offset += 1;
                Ok(LexToken::CharData(Cow::Borrowed(data)))
            }
            Some(_) => self.quoted_with_escapes(start),
            None => Err(LexerError::UnclosedQuotedString),
        }
    }

    /// The remainder of a quoted string, starting at its first escape sequence
    #[cold]
    fn quoted_with_escapes(&mut self, start: usize) -> LexerResult<LexToken<'d>> {
        let bytes = self.txt.as_bytes();
        let mut data = String::from(&self.txt[start..self.position.offset]);

        loop {
            match bytes.get(self.position.offset) {
                // end and gobble the '"'
                Some(b'"') => {
                    self.position.offset += 1;
                    return Ok(LexToken::CharData(Cow::Owned(data)));
                }
                Some(b'\\') => {
                    self.position.offset += 1; // consume the escape
                    data.push(self.escape_seq()?);
                }
                Some(_) => {
                    let start = self.position.offset;
                    self.skip_quoted();
                    data.push_str(&self.txt[start..self.position.offset]);
                }
                None => return Err(LexerError::UnclosedQuotedString),
            }
        }
    }

    /// Decodes an escaped character, the `\` has been consumed
    fn escape_seq(&mut self) -> LexerResult<char> {
        let ch = self.peek().ok_or(LexerError::EOF)?;
        if ch.is_control() {
            return Err(LexerError::IllegalCharacter(ch));
        }

        if !ch.is_numeric() {
            // this is an escaped char: \X
            self.position.offset += ch.len_utf8(); // gobble the char
            return Ok(ch);
        }

        // in this case it's an escaped octal: \DDD
        let d1 = self.digit()?;
        let d2 = self.digit()?;
        let d3 = self.digit()?;

        let val = (d1 << 16) + (d2 << 8) + d3;
        char::from_u32(val).ok_or(LexerError::UnrecognizedOctet(val))
    }

    fn digit(&mut self) -> LexerResult<u32> {
        let ch = self.peek().ok_or(LexerError::EOF)?;
        self.position.offset += ch.len_utf8(); // gobble
        ch.to_digit(10).ok_or(LexerError::IllegalCharacter(ch))
    }

    /// `\n` or `\r\n`, any number of `\r` may precede the `\n`
    fn eol(&mut self) -> LexerResult<LexToken<'d>> {
        let bytes = self.txt.as_bytes();
        while bytes.get(self.position.offset) == Some(&b'\r') {
            self.position.offset += 1;
        }

        match self.peek() {
            Some('\n') => {
                self.position.offset += 1;
                self.position.start_of_line = true;
                Ok(LexToken::EOL)
            }
            Some(ch) => Err(LexerError::IllegalCharacter(ch)),
            None => Err(LexerError::EOF),
        }
    }

    /// Advances to the `\r` or `\n` that ends the comment, or the end of the text
    fn skip_comment(&mut self) {
        let bytes = self.txt.as_bytes();
        while let Some(&byte) = bytes.get(self.position.offset) {
            if CLASS[byte as usize] & NEWLINE != 0 {
                break;
            }
            self.position.offset += 1;
        }
    }

    /// Advances to the next `"` or `\`, or the end of the text
    fn skip_quoted(&mut self) {
        let bytes = self.txt.as_bytes();
        while let Some(&byte) = bytes.get(self.position.offset) {
            if CLASS[byte as usize] & QUOTE_STOP != 0 {
                break;
            }
            self.position.offset += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.txt[self.position.offset..].chars().next()
    }
}

/// Uppercases the ASCII letters of `data`, only allocating if there is anything to change
#[cfg(feature = "std")]
pub(crate) fn to_ascii_uppercase(data: Cow<'_, str>) -> Cow<'_, str> {
    match data {
        Cow::Borrowed(s) if !s.bytes().any(|b| b.is_ascii_lowercase()) => Cow::Borrowed(s),
        Cow::Borrowed(s) => Cow::Owned(s.to_ascii_uppercase()),
        Cow::Owned(mut s) => {
            s.make_ascii_uppercase();
            Cow::Owned(s)
        }
    }
}

/// `\t`, `\n`, `\x0B`, `\x0C`, `\r` and ` `, i.e. the ASCII subset of [`char::is_whitespace()`]
const WHITESPACE: u8 = 1 << 0;
/// `\r` and `\n`, these are also [`WHITESPACE`]
const NEWLINE: u8 = 1 << 1;
/// ASCII control characters which are not [`WHITESPACE`]
const CONTROL: u8 = 1 << 2;
/// `)` and `;`, which terminate character data
const CLOSE_OR_COMMENT: u8 = 1 << 3;
/// `@`, `(`, `$` and `"`, which are only special at the start of a token
const TOKEN_START: u8 = 1 << 4;
/// `"` and `\`, which are special inside of a quoted string
const QUOTE_STOP: u8 = 1 << 5;
/// Part of a multi-byte character, which needs to be decoded to be classified
const NON_ASCII: u8 = 1 << 6;

/// The classes at which a scan over unquoted character data needs to stop to take a closer look
const CHAR_DATA_STOP: u8 = WHITESPACE | CONTROL | CLOSE_OR_COMMENT | NON_ASCII;

/// The structural class(es) of every byte, `0` for bytes which are never special outside of a
/// quoted string
const CLASS: [u8; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = match i as u8 {
            b'\r' | b'\n' => WHITESPACE | NEWLINE,
            b'\t' | 0x0B | 0x0C | b' ' => WHITESPACE,
            0x00..=0x1F | 0x7F => CONTROL,
            b')' | b';' => CLOSE_OR_COMMENT,
            b'"' => TOKEN_START | QUOTE_STOP,
            b'@' | b'(' | b'$' => TOKEN_START,
            b'\\' => QUOTE_STOP,
            0x80..=0xFF => NON_ASCII,
            _ => 0,
        };
        i += 1;
    }
    table
};

/// Tokens emitted from each Lexer pass, borrowing from the text where possible
///
/// This is the crate internal counterpart of [`Token`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LexToken<'a> {
    /// only if the first part of the line
    Blank,
    /// (..) TODO, this is probably wrong, List maybe should just skip line endings
    List(Vec<Cow<'a, str>>),
    /// [a-zA-Z, non-control utf8, ., -, 0-9]+, ".*"
    CharData(Cow<'a, str>),
    /// @
    At,
    /// $INCLUDE
    Include,
    /// $ORIGIN
    Origin,
    /// $TTL
    Ttl,
    /// \n or \r\n
    EOL,
}

impl LexToken<'_> {
    /// Converts to the owned, public token, e.g. to report it in an error
    pub(crate) fn into_token(self) -> Token {
        match self {
            Self::Blank => Token::Blank,
            Self::List(list) => Token::List(list.into_iter().map(Cow::into_owned).collect()),
            Self::CharData(data) => Token::CharData(data.into_owned()),
            Self::At => Token::At,
            Self::Include => Token::Include,
            Self::Origin => Token::Origin,
            Self::Ttl => Token::Ttl,
            Self::EOL => Token::EOL,
        }
    }
}

/// Tokens emited from each Lexer pass
#[allow(clippy::exhaustive_enums)]
#[derive(Eq, PartialEq, Debug, Clone)]
pub enum Token {
    /// only if the first part of the line
    Blank,
    /// (..) TODO, this is probably wrong, List maybe should just skip line endings
    List(Vec<String>),
    /// [a-zA-Z, non-control utf8, ., -, 0-9]+, ".*"
    CharData(String),
    /// @
    At,
    /// $INCLUDE
    Include,
    /// $ORIGIN
    Origin,
    /// $TTL
    Ttl,
    /// \n or \r\n
    EOL,
}

#[cfg(test)]
mod lex_test {
    use super::*;

    fn next_token<'a>(lexer: &mut Cursor<'a>) -> Option<LexToken<'a>> {
        let result = lexer.next_token();
        assert!(result.is_ok(), "{result:?}");
        result.unwrap()
    }

    #[test]
    fn blank() {
        // first blank
        let mut lexer = Cursor::new("     dead beef");
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("dead".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("beef".into())
        );

        // not the second blank
        let mut lexer = Cursor::new("dead beef");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("dead".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("beef".into())
        );

        let mut lexer = Cursor::new("dead beef\r\n after");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("dead".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("beef".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("after".into())
        );

        let mut lexer = Cursor::new(
            "dead beef ();comment
         after",
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("dead".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("beef".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::List(vec![]));
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("after".into())
        );
    }

    #[test]
    fn escape() {
        assert_eq!(
            Cursor::new("a\\Aa").next_token().unwrap().unwrap(),
            LexToken::CharData("a\\Aa".into())
        );
        assert_eq!(
            Cursor::new("a\\$").next_token().unwrap().unwrap(),
            LexToken::CharData("a\\$".into())
        );
        assert_eq!(
            Cursor::new("a\\077").next_token().unwrap().unwrap(),
            LexToken::CharData("a\\077".into())
        );
    }

    #[test]
    fn quoted_txt() {
        assert_eq!(
            Cursor::new("\"Quoted\"").next_token().unwrap().unwrap(),
            LexToken::CharData("Quoted".into())
        );
        assert_eq!(
            Cursor::new("\";@$\"").next_token().unwrap().unwrap(),
            LexToken::CharData(";@$".into())
        );
        assert_eq!(
            Cursor::new("\"some \\A\"").next_token().unwrap().unwrap(),
            LexToken::CharData("some A".into())
        );
        assert_eq!(
            Cursor::new("\"a\\Aa\"").next_token().unwrap().unwrap(),
            LexToken::CharData("aAa".into())
        );
        assert_eq!(
            Cursor::new("\"a\\$\"").next_token().unwrap().unwrap(),
            LexToken::CharData("a$".into())
        );
        assert_eq!(
            Cursor::new("\"a\\077\"").next_token().unwrap().unwrap(),
            LexToken::CharData("a\u{707}".into())
        );

        assert!(Cursor::new("\"a\\\"").next_token().is_err());
        assert!(Cursor::new("\"a\\0\"").next_token().is_err());
        assert!(Cursor::new("\"a\\07\"").next_token().is_err());

        let mut lexer = Cursor::new("\"multi\nline\ntext\"");

        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("multi\nline\ntext".into())
        );
        assert_eq!(next_token(&mut lexer), None);

        let mut lexer = Cursor::new("\"multi\r\nline\r\ntext\"\r\n");

        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("multi\r\nline\r\ntext".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer), None);

        assert!(Cursor::new("\"multi").next_token().is_err());
    }

    #[test]
    fn unicode() {
        assert_eq!(
            Cursor::new("♥").next_token().unwrap().unwrap(),
            LexToken::CharData("♥".into())
        );
    }

    // fun with tests!!! lots of options
    #[test]
    fn lex() {
        assert_eq!(
            next_token(&mut Cursor::new(".")).unwrap(),
            LexToken::CharData(".".into())
        );
        assert_eq!(
            next_token(&mut Cursor::new("            .")).unwrap(),
            LexToken::Blank
        );
        assert_eq!(
            next_token(&mut Cursor::new("abc")).unwrap(),
            LexToken::CharData("abc".into())
        );
        assert_eq!(
            next_token(&mut Cursor::new("abc.")).unwrap(),
            LexToken::CharData("abc.".into())
        );
        assert_eq!(next_token(&mut Cursor::new(";abc")), None);
        assert_eq!(next_token(&mut Cursor::new(";;@$-\"")), None);
        assert_eq!(next_token(&mut Cursor::new("@")).unwrap(), LexToken::At);
        assert_eq!(
            next_token(&mut Cursor::new("123")).unwrap(),
            LexToken::CharData("123".into())
        );
        assert_eq!(
            next_token(&mut Cursor::new("$INCLUDE")).unwrap(),
            LexToken::Include
        );
        assert_eq!(
            next_token(&mut Cursor::new("$ORIGIN")).unwrap(),
            LexToken::Origin
        );
        assert_eq!(next_token(&mut Cursor::new("$TTL")).unwrap(), LexToken::Ttl);
        assert_eq!(next_token(&mut Cursor::new("\n")), Some(LexToken::EOL));
        assert_eq!(next_token(&mut Cursor::new("\r\n")), Some(LexToken::EOL));
    }

    #[test]
    fn list() {
        let mut lexer = Cursor::new("(");
        assert!(lexer.next_token().is_err());

        assert!(Cursor::new(")").next_token().is_err());

        let mut lexer = Cursor::new("()");
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::List(vec![]));
        assert_eq!(next_token(&mut lexer), None);

        let mut lexer = Cursor::new("(abc)");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::List(vec!["abc".into()])
        );
        assert_eq!(next_token(&mut lexer), None);

        let mut lexer = Cursor::new("(\nabc\n)");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::List(vec!["abc".into()])
        );
        assert_eq!(next_token(&mut lexer), None);

        let mut lexer = Cursor::new("(\nabc\nabc)");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::List(vec!["abc".into(), "abc".into()])
        );
        assert_eq!(next_token(&mut lexer), None);

        let mut lexer = Cursor::new("(\nabc;comment\n)");
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::List(vec!["abc".into()])
        );
        assert_eq!(next_token(&mut lexer), None);
    }

    #[test]
    fn soa() {
        let mut lexer = Cursor::new(
            "@   IN  SOA     VENERA      Action\\.domains (
                                 \
                        20     ; SERIAL
                                 7200   ; REFRESH
                                 \
                        600    ; RETRY
                                 3600000; EXPIRE
                                 \
                        60)    ; MINIMUM

        NS      A.ISI.EDU.
        NS      VENERA
        \
                        NS      VAXA
        MX      10      VENERA
        MX      20      VAXA

\
                        A       A       26.3.0.103

VENERA  A       10.1.0.52
        A       \
                        128.9.0.32

$INCLUDE <SUBSYS>ISI-MAILBOXES.TXT",
        );

        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::At);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("IN".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("SOA".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VENERA".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("Action\\.domains".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::List(vec![
                "20".into(),
                "7200".into(),
                "600".into(),
                "3600000".into(),
                "60".into(),
            ])
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("NS".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("A.ISI.EDU.".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("NS".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VENERA".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("NS".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VAXA".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("MX".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("10".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VENERA".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("MX".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("20".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VAXA".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("A".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("A".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("26.3.0.103".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("VENERA".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("A".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("10.1.0.52".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Blank);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("A".into())
        );
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("128.9.0.32".into())
        );
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::EOL);
        assert_eq!(next_token(&mut lexer).unwrap(), LexToken::Include);
        assert_eq!(
            next_token(&mut lexer).unwrap(),
            LexToken::CharData("<SUBSYS>ISI-MAILBOXES.TXT".into())
        );
        assert!(next_token(&mut lexer).is_none());
    }

    #[test]
    fn borrows() {
        for input in ["abc", "\"abc def\"", "(abc def)", "\"\""] {
            match Cursor::new(input).next_token().unwrap().unwrap() {
                LexToken::CharData(Cow::Borrowed(_)) => {}
                LexToken::List(list) => assert!(list.iter().all(|s| matches!(s, Cow::Borrowed(_)))),
                token => panic!("unexpected token for {input:?}: {token:?}"),
            }
        }
    }

    // Covers current lexer edge-case behavior for malformed `$` directives, unclosed lists at
    // EOF, and `\DDD` escapes (TODO: tighten error handling in a follow-up).
    #[test]
    fn edge_cases() {
        fn lex(input: &str) -> LexerResult<Vec<Token>> {
            let mut cursor = Cursor::new(input);
            let mut tokens = Vec::new();
            while let Some(token) = cursor.next_token()? {
                tokens.push(token.into_token());
            }
            Ok(tokens)
        }

        let data = |s: &str| Token::CharData(s.into());

        // dollars
        assert_eq!(lex("$FOO"), Err(LexerError::UnrecognizedDollar("".into())));
        assert_eq!(lex("$ttl"), Err(LexerError::UnrecognizedDollar("".into())));
        assert_eq!(lex("$TTLx"), Ok(vec![Token::Ttl, data("x")]));
        assert_eq!(lex("a$TTL"), Ok(vec![data("a$TTL")]));

        // lists
        assert_eq!(lex("(a ;comment"), Ok(vec![]));
        assert_eq!(lex("(a b"), Ok(vec![data("b")]));
        assert_eq!(lex("(a "), Err(LexerError::UnclosedList));
        assert_eq!(
            lex("(\"a b\" @ $TTL)"),
            Ok(vec![Token::List(vec![
                "\"a".into(),
                "b\"".into(),
                "@".into(),
                "$TTL".into()
            ])])
        );
        assert_eq!(lex("a)"), Err(LexerError::IllegalCharacter(')')));
        assert_eq!(lex("(a\u{0})"), Err(LexerError::UnrecognizedChar('\u{0}')));

        // quotes
        assert_eq!(lex("a\"b c\""), Ok(vec![data("a\"b"), data("c\"")]));
        assert_eq!(lex("\"a\"b"), Ok(vec![data("a"), data("b")]));
        assert_eq!(lex("\"\\123\""), Ok(vec![data("\u{10203}")]));
        assert_eq!(lex("\"a\\"), Err(LexerError::EOF));
        assert_eq!(lex("\"\\12"), Err(LexerError::EOF));
        assert_eq!(lex("\"\\1a3\""), Err(LexerError::IllegalCharacter('a')));
        assert_eq!(lex("\"\\²\""), Err(LexerError::IllegalCharacter('²')));
        assert_eq!(lex("\"\\\n\""), Err(LexerError::IllegalCharacter('\n')));
        assert_eq!(lex("\"\\♥\\\"\\\\\""), Ok(vec![data("♥\"\\")]));
        assert_eq!(lex("\"a"), Err(LexerError::UnclosedQuotedString));

        // line endings
        assert_eq!(lex("a\r\r\nb"), Ok(vec![data("a"), Token::EOL, data("b")]));
        assert_eq!(lex("a\rb"), Err(LexerError::IllegalCharacter('b')));
        assert_eq!(lex("a\r"), Err(LexerError::EOF));
        assert_eq!(lex("a;b\r"), Err(LexerError::EOF));
        assert_eq!(
            lex("a ;b\n c"),
            Ok(vec![data("a"), Token::EOL, Token::Blank, data("c")])
        );

        // whitespace and control characters
        assert_eq!(
            lex("\u{a0}\u{3000}a\u{2028}b"),
            Ok(vec![Token::Blank, data("a"), data("b")])
        );
        assert_eq!(lex("a\u{85}b"), Ok(vec![data("a"), data("b")]));
        assert_eq!(lex("a\u{80}"), Err(LexerError::UnrecognizedChar('\u{80}')));
        assert_eq!(lex("\u{7f}"), Err(LexerError::UnrecognizedChar('\u{7f}')));
        assert_eq!(lex("é\\(@"), Ok(vec![data("é\\(@")]));
        assert_eq!(lex("@a"), Ok(vec![Token::At, data("a")]));
    }
}
