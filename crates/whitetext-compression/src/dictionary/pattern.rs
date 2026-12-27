//! URL Patterns without regular expressions, for the `match` of a
//! dictionary (RFC 9842 §2.1.1).
//!
//! This follows the URL Pattern Standard: a pattern string is split into
//! the components of a URL (its "constructor string parser"), those that
//! are missing come from the base URL, and each component is a sequence of
//! parts. A part becomes a few instructions of a small automaton, which
//! follows all alternatives at once. The time that this takes is at most in
//! proportion to the length of the URL times that of the pattern, and it has
//! a limit ([`Budget`]), since both may come from an attacker.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::Uri;

/// The longest pattern string that is accepted.
const MAX_LEN: usize = 1024;

/// The most wildcards, named groups and `{}` groups of a pattern. Each one
/// may keep an alternative alive while a URL is read.
const MAX_GROUPS: usize = 32;

/// The longest component, with what it has from the URL of the dictionary.
const MAX_COMPONENT: usize = 4096;

/// How many steps a [`Budget`] has. A pattern takes a few steps for each
/// byte of a URL, unless it is made to take many.
const MAX_WORK: usize = 1 << 19;

/// The steps that comparing patterns may still take. Without any left, no
/// pattern matches.
#[derive(Debug)]
pub(super) struct Budget(usize);

impl Budget {
    pub(super) fn new() -> Self {
        Self(MAX_WORK)
    }

    /// Takes `steps`; `false` if there are not as many.
    fn take(&mut self, steps: usize) -> bool {
        let left = self.0.checked_sub(steps);
        self.0 = left.unwrap_or(0);
        left.is_some()
    }
}

/// The schemes that the URL Standard calls special, whose URLs have an
/// authority, with their default ports.
const SPECIAL: [(&str, &str); 5] = [
    ("http", "80"),
    ("https", "443"),
    ("ws", "80"),
    ("wss", "443"),
    ("ftp", "21"),
];

/// Which requests a dictionary is for: the `match` of its
/// `Use-As-Dictionary`, and the URL that it came from.
///
/// A pattern is a URL, or the end of one, in which `*` stands for any text,
/// `:name` for a path segment and `{a}?` for an optional `a`. What it does
/// not say comes from the dictionary's URL if it is to the left of what it
/// says, and may be anything if it is to the right: `/app/*` is for every
/// query. A pattern only ever matches URLs of the dictionary's origin.
///
/// ```
/// use whitetext_compression::dictionary::MatchPattern;
/// use whitetext_core::Uri;
///
/// let uri = |s: &str| Uri::from_bytes(s.as_bytes()).unwrap();
/// let pattern =
///     MatchPattern::new("/app/*/main.js", &uri("https://example.com/app/1/main.js")).unwrap();
/// assert!(pattern.matches(&uri("https://example.com/app/2/main.js?q")));
/// assert!(!pattern.matches(&uri("https://example.com/app/main.js")));
/// assert!(!pattern.matches(&uri("https://example.net/app/2/main.js")));
/// ```
#[derive(Clone, Debug)]
pub struct MatchPattern {
    source: String,
    origin: Origin,
    protocol: Program,
    hostname: Program,
    port: Program,
    pathname: Program,
    search: Program,
    /// Requests have no fragment.
    empty_hash: bool,
}

/// Why a string is not usable as the `match` of a dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidPattern {
    /// The dictionary's URL has no scheme or authority.
    BaseUri,
    /// The string is not a URL Pattern.
    Syntax,
    /// The pattern uses a regular expression, which RFC 9842 forbids.
    RegularExpression,
    /// The pattern asks for user information, which HTTP URLs do not have.
    UserInformation,
    /// The pattern is longer, with what it has from the dictionary's URL,
    /// or has more groups than this implementation accepts.
    TooLong,
}

impl fmt::Display for InvalidPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BaseUri => "the dictionary has no absolute URL",
            Self::Syntax => "invalid URL pattern",
            Self::RegularExpression => "URL pattern with a regular expression",
            Self::UserInformation => "URL pattern with user information",
            Self::TooLong => "URL pattern over the limits",
        })
    }
}

impl core::error::Error for InvalidPattern {}

/// The origin of a URL (RFC 9110 §4.3.1), and the parts of the URL that
/// follow it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    scheme: String,
    host: String,
    /// Empty for the default port of the scheme.
    port: String,
}

impl Origin {
    pub(super) fn of(uri: &Uri) -> Option<Self> {
        let scheme = uri.scheme()?.as_str().to_string();
        let authority = uri.authority()?;
        let port = authority.port().map(|port| port.to_string());
        let port = port.filter(|port| !is_default_port(&scheme, port));
        Some(Self {
            host: authority.host().to_ascii_lowercase(),
            port: port.unwrap_or_default(),
            scheme,
        })
    }
}

fn is_default_port(scheme: &str, port: &str) -> bool {
    SPECIAL.contains(&(scheme, port))
}

impl MatchPattern {
    /// The pattern `source`, relative to `base`, the URL that the dictionary
    /// was requested from.
    pub fn new(source: &str, base: &Uri) -> Result<Self, InvalidPattern> {
        let origin = Origin::of(base).ok_or(InvalidPattern::BaseUri)?;
        if source.len() > MAX_LEN {
            return Err(InvalidPattern::TooLong);
        }
        let mut parts = Constructor::parse(source)?;
        parts.inherit(&origin, base);
        let mut groups = 0;
        let mut compile = |kind, component: &Option<String>| match component {
            Some(source) if source.len() > MAX_COMPONENT => Err(InvalidPattern::TooLong),
            Some(source) => Program::compile(kind, source, &mut groups),
            None => Ok(Program::anything()),
        };
        let [protocol, hostname, port, pathname, search, hash] = &parts.components;
        let port = match (protocol, port) {
            (Some(protocol), Some(port)) if is_default_port(protocol, port) => &Some(String::new()),
            _ => port,
        };
        let hash = compile(Kind::Hash, hash)?;
        Ok(Self {
            protocol: compile(Kind::Protocol, protocol)?,
            hostname: compile(Kind::Hostname, hostname)?,
            port: compile(Kind::Port, port)?,
            pathname: compile(Kind::Pathname, pathname)?,
            search: compile(Kind::Search, search)?,
            empty_hash: hash.matches(b"", &mut Budget::new()),
            source: source.to_string(),
            origin,
        })
    }

    /// The `match` string.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// Whether the dictionary is for a request for `uri`: the two have the
    /// same origin, and the pattern matches (RFC 9842 §2.2.2).
    ///
    /// A very long URL that takes too much time to compare with the pattern
    /// does not match.
    pub fn matches(&self, uri: &Uri) -> bool {
        self.matches_within(uri, &mut Budget::new())
    }

    /// Whether the pattern matches `uri`, as far as `budget` allows.
    pub(super) fn matches_within(&self, uri: &Uri, budget: &mut Budget) -> bool {
        let Some(origin) = Origin::of(uri) else {
            return false;
        };
        let path = uri.path_and_query();
        origin == self.origin
            && self.empty_hash
            && self.protocol.matches(origin.scheme.as_bytes(), budget)
            && self.hostname.matches(origin.host.as_bytes(), budget)
            && self.port.matches(origin.port.as_bytes(), budget)
            && self.pathname.matches(path.path().as_bytes(), budget)
            && self
                .search
                .matches(path.query().unwrap_or("").as_bytes(), budget)
    }

    /// About how many bytes the pattern takes in memory.
    pub(super) fn size(&self) -> usize {
        let programs = [
            &self.protocol,
            &self.hostname,
            &self.port,
            &self.pathname,
            &self.search,
        ];
        let steps: usize = programs.iter().map(|program| program.steps.len()).sum();
        self.source.len() + self.origin.host.len() + steps * size_of::<Step>()
    }

    /// The origin of the dictionary.
    pub(super) fn origin(&self) -> &Origin {
        &self.origin
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Open,
    Close,
    /// `(`, which begins a regular expression.
    Regexp,
    Name,
    Char,
    EscapedChar,
    /// `?` or `+`.
    Modifier,
    Asterisk,
    /// A `:` without a name or a `\` at the end.
    Invalid,
    End,
}

/// A token of a pattern string. The value of a name is without its `:`, and
/// that of an escaped character without the `\`.
#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    kind: TokenKind,
    /// Where the token begins.
    start: usize,
    value: &'a str,
}

fn tokenize(input: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::with_capacity(input.len() + 1);
    let mut chars = input.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        let end = |next: Option<&(usize, char)>| next.map_or(input.len(), |&(index, _)| index);
        let mut from = start;
        let kind = match c {
            '{' => TokenKind::Open,
            '}' => TokenKind::Close,
            '(' => TokenKind::Regexp,
            '*' => TokenKind::Asterisk,
            '+' | '?' => TokenKind::Modifier,
            '\\' => {
                if chars.next().is_some() {
                    from = start + 1;
                    TokenKind::EscapedChar
                } else {
                    TokenKind::Invalid
                }
            }
            ':' => {
                let mut len = 0;
                while chars
                    .next_if(|&(_, c)| {
                        c.is_ascii_alphabetic()
                            || matches!(c, '_' | '$')
                            || (len > 0 && c.is_ascii_digit())
                    })
                    .is_some()
                {
                    len += 1;
                }
                if len > 0 {
                    from = start + 1;
                    TokenKind::Name
                } else {
                    TokenKind::Invalid
                }
            }
            _ => TokenKind::Char,
        };
        tokens.push(Token {
            kind,
            start,
            value: &input[from..end(chars.peek())],
        });
    }
    tokens.push(Token {
        kind: TokenKind::End,
        start: input.len(),
        value: "",
    });
    tokens
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Init,
    Protocol,
    Authority,
    Hostname,
    Port,
    Pathname,
    Search,
    Hash,
}

/// The components of a pattern string: protocol, hostname, port, pathname,
/// search and hash. `None` for one that is missing.
struct Components {
    components: [Option<String>; 6],
}

/// The "constructor string parser" of the URL Pattern Standard.
struct Constructor<'a> {
    input: &'a str,
    tokens: Vec<Token<'a>>,
    index: usize,
    component_start: usize,
    state: State,
    special: bool,
    components: [Option<String>; 6],
}

/// The place of the component of `state` in [`Components`].
const fn place(state: State) -> Option<usize> {
    match state {
        State::Init | State::Authority => None,
        State::Protocol => Some(0),
        State::Hostname => Some(1),
        State::Port => Some(2),
        State::Pathname => Some(3),
        State::Search => Some(4),
        State::Hash => Some(5),
    }
}

impl<'a> Constructor<'a> {
    fn parse(input: &'a str) -> Result<Components, InvalidPattern> {
        let mut parser = Self {
            input,
            tokens: tokenize(input),
            index: 0,
            component_start: 0,
            state: State::Init,
            special: false,
            components: [const { None }; 6],
        };
        parser.run()?;
        let mut components = parser.components;
        if components[1].is_some() && components[2].is_none() {
            components[2] = Some(String::new());
        }
        Ok(Components { components })
    }

    fn run(&mut self) -> Result<(), InvalidPattern> {
        let mut depth = 0_usize;
        let mut ipv6_depth = 0_usize;
        loop {
            let token = self.tokens[self.index];
            if token.kind == TokenKind::End {
                match self.state {
                    State::Init => {
                        self.rewind();
                        if self.is_char(self.index, "#") {
                            self.change(State::Hash, 1);
                        } else if self.is_search_prefix() {
                            self.change(State::Search, 1);
                        } else {
                            self.change(State::Pathname, 0);
                        }
                        continue;
                    }
                    State::Authority => {
                        self.rewind();
                        self.state = State::Hostname;
                        continue;
                    }
                    _ => {
                        self.end_component();
                        return Ok(());
                    }
                }
            }
            if token.kind == TokenKind::Open {
                depth += 1;
                self.index += 1;
                continue;
            }
            if depth > 0 {
                if token.kind == TokenKind::Close {
                    depth -= 1;
                }
                self.index += 1;
                continue;
            }
            let index = self.index;
            match self.state {
                State::Init => {
                    if self.is_char(index, ":") {
                        self.rewind();
                        self.state = State::Protocol;
                        continue;
                    }
                }
                State::Protocol => {
                    if self.is_char(index, ":") {
                        self.special = self.is_special()?;
                        if self.is_char(index + 1, "/") && self.is_char(index + 2, "/") {
                            self.change(State::Authority, 3);
                        } else if self.special {
                            self.change(State::Authority, 1);
                        } else {
                            self.change(State::Pathname, 1);
                        }
                        continue;
                    }
                }
                State::Authority => {
                    if self.is_char(index, "@") {
                        return Err(InvalidPattern::UserInformation);
                    }
                    if self.is_char(index, "/")
                        || self.is_search_prefix()
                        || self.is_char(index, "#")
                    {
                        self.rewind();
                        self.state = State::Hostname;
                        continue;
                    }
                }
                State::Hostname if self.is_char(index, "[") => ipv6_depth += 1,
                State::Hostname if self.is_char(index, "]") => {
                    ipv6_depth = ipv6_depth.saturating_sub(1);
                }
                State::Hostname if self.is_char(index, ":") && ipv6_depth == 0 => {
                    self.change(State::Port, 1);
                    continue;
                }
                State::Hostname | State::Port if self.is_char(index, "/") => {
                    self.change(State::Pathname, 0);
                    continue;
                }
                State::Hostname | State::Port | State::Pathname if self.is_search_prefix() => {
                    self.change(State::Search, 1);
                    continue;
                }
                State::Hostname | State::Port | State::Pathname | State::Search
                    if self.is_char(index, "#") =>
                {
                    self.change(State::Hash, 1);
                    continue;
                }
                _ => {}
            }
            self.index += 1;
        }
    }

    fn rewind(&mut self) {
        self.index = self.component_start;
    }

    /// Whether the token at `index` stands for the character `c` itself.
    fn is_char(&self, index: usize, c: &str) -> bool {
        self.tokens.get(index).is_some_and(|token| {
            token.value == c
                && matches!(
                    token.kind,
                    TokenKind::Char | TokenKind::EscapedChar | TokenKind::Invalid
                )
        })
    }

    /// Whether the query begins at the current token: a `?` that is not the
    /// modifier of what is before it.
    fn is_search_prefix(&self) -> bool {
        if self.is_char(self.index, "?") {
            return true;
        }
        self.tokens[self.index].value == "?"
            && !self.index.checked_sub(1).is_some_and(|previous| {
                matches!(
                    self.tokens[previous].kind,
                    TokenKind::Name | TokenKind::Regexp | TokenKind::Close | TokenKind::Asterisk
                )
            })
    }

    /// The text of the current component.
    fn component(&self) -> &'a str {
        let start = self.tokens[self.component_start].start;
        &self.input[start..self.tokens[self.index].start]
    }

    fn end_component(&mut self) {
        if let Some(place) = place(self.state) {
            self.components[place] = Some(self.component().to_string());
        }
    }

    /// Whether the protocol, which ends here, matches a special scheme.
    fn is_special(&self) -> Result<bool, InvalidPattern> {
        let protocol = Program::compile(Kind::Protocol, self.component(), &mut 0)?;
        Ok(SPECIAL
            .iter()
            .any(|(scheme, _)| protocol.matches(scheme.as_bytes(), &mut Budget::new()))
            || protocol.matches(b"file", &mut Budget::new()))
    }

    /// Goes on with the component of `state`, `skip` tokens further on.
    /// Components that are passed over are empty.
    fn change(&mut self, state: State, skip: usize) {
        self.end_component();
        let from = self.state;
        if from != State::Init {
            let is_later = |state| matches!(state, State::Search | State::Hash);
            if matches!(from, State::Protocol | State::Authority)
                && (is_later(state) || matches!(state, State::Port | State::Pathname))
                && self.components[1].is_none()
            {
                self.components[1] = Some(String::new());
            }
            if !matches!(from, State::Pathname | State::Search)
                && is_later(state)
                && self.components[3].is_none()
            {
                self.components[3] = Some(if self.special { "/" } else { "" }.to_string());
            }
            if from != State::Search && state == State::Hash && self.components[4].is_none() {
                self.components[4] = Some(String::new());
            }
        }
        self.state = state;
        self.index += skip;
        self.component_start = self.index;
    }
}

impl Components {
    /// Fills in what the pattern leaves out from the URL of the dictionary:
    /// a component is taken if the pattern has neither it nor any before it
    /// (the "process a URLPatternInit" steps).
    fn inherit(&mut self, origin: &Origin, base: &Uri) {
        let first = self.components.iter().position(Option::is_some);
        let first = first.unwrap_or(self.components.len());
        let path = base.path_and_query();
        let inherited = [
            origin.scheme.as_str(),
            &origin.host,
            &origin.port,
            path.path(),
            path.query().unwrap_or(""),
        ];
        for (component, value) in self.components[..first].iter_mut().zip(inherited) {
            *component = Some(escape(value));
        }
        // A path that is not absolute is relative to that of the URL.
        if first == 3
            && let Some(pathname) = &mut self.components[3]
            && !["/", "\\/", "{/"]
                .iter()
                .any(|root| pathname.starts_with(root))
        {
            let directory = path.path().rfind('/').map_or("/", |i| &path.path()[..=i]);
            *pathname = escape(directory) + pathname;
        }
    }
}

/// `text` as a pattern that matches only it.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '+' | '*' | '?' | ':' | '{' | '}' | '(' | ')' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Protocol,
    Hostname,
    Port,
    Pathname,
    Search,
    Hash,
}

impl Kind {
    /// What a named group does not go past.
    fn delimiter(self) -> Option<u8> {
        match self {
            Self::Hostname => Some(b'.'),
            Self::Pathname => Some(b'/'),
            _ => None,
        }
    }

    /// Adds the bytes that `text` has in a URL to `out`.
    fn encode(self, text: &str, out: &mut Vec<u8>) {
        for byte in text.bytes() {
            let encoded = match self {
                Self::Protocol | Self::Hostname | Self::Port => {
                    out.push(byte.to_ascii_lowercase());
                    continue;
                }
                Self::Pathname => matches!(
                    byte,
                    b' ' | b'"' | b'#' | b'<' | b'>' | b'?' | b'^' | b'`' | b'{' | b'}'
                ),
                Self::Search => matches!(byte, b' ' | b'"' | b'#' | b'\'' | b'<' | b'>'),
                Self::Hash => matches!(byte, b' ' | b'"' | b'<' | b'>' | b'`'),
            };
            if encoded || !(0x20..0x7f).contains(&byte) {
                let digit = |n: u8| b"0123456789ABCDEF"[usize::from(n)];
                out.extend([b'%', digit(byte >> 4), digit(byte & 15)]);
            } else {
                out.push(byte);
            }
        }
    }
}

/// An instruction of a [`Program`]. The instructions that read a byte go on
/// with the next one.
#[derive(Clone, Copy, Debug)]
enum Step {
    Byte(u8),
    Any,
    NotByte(u8),
    /// Goes on at both places, given relative to this one.
    Fork(i32, i32),
}

/// The value of a part between its prefix and suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    /// `*`: any text.
    Anything,
    /// `:name`: a segment that is not empty.
    Segment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Modifier {
    None,
    Optional,
    ZeroOrMore,
    OneOrMore,
}

/// A component, as an automaton over the bytes of the URL. The end of the
/// steps accepts.
#[derive(Clone, Debug)]
struct Program {
    steps: Vec<Step>,
}

impl Program {
    fn anything() -> Self {
        let mut steps = Vec::new();
        push_value(Value::Anything, Kind::Hash, &mut steps);
        Self { steps }
    }

    /// Parses a component (the "parse a pattern string" steps).
    fn compile(kind: Kind, source: &str, groups: &mut usize) -> Result<Self, InvalidPattern> {
        let mut parser = Parser {
            kind,
            tokens: tokenize(source),
            index: 0,
            fixed: Vec::new(),
            names: Vec::new(),
            steps: Vec::new(),
        };
        parser.run(groups)?;
        let steps = parser.steps;
        // The standard passes fixed text through the URL parser, which
        // refuses a scheme with other characters.
        let is_scheme = |step: &Step| match step {
            Step::Byte(byte) => byte.is_ascii_alphanumeric() || b"+-.".contains(byte),
            _ => true,
        };
        if kind == Kind::Protocol && !steps.iter().all(is_scheme) {
            return Err(InvalidPattern::Syntax);
        }
        Ok(Self { steps })
    }

    fn matches(&self, input: &[u8], budget: &mut Budget) -> bool {
        let mut current = States::new(self.steps.len());
        let mut next = States::new(self.steps.len());
        self.enter(0, &mut current);
        for &byte in input {
            next.clear();
            if !budget.take(current.list.len()) {
                return false;
            }
            for &at in &current.list {
                let taken = match self.steps.get(at) {
                    Some(Step::Byte(expected)) => byte == *expected,
                    Some(Step::NotByte(delimiter)) => byte != *delimiter,
                    Some(Step::Any) => true,
                    Some(Step::Fork(..)) | None => false,
                };
                if taken {
                    self.enter(at + 1, &mut next);
                }
            }
            if next.list.is_empty() {
                return false;
            }
            core::mem::swap(&mut current, &mut next);
        }
        current.seen[self.steps.len()]
    }

    /// Adds the state `at` to `states`, and all that it forks to.
    fn enter(&self, at: usize, states: &mut States) {
        states.waiting.push(at);
        while let Some(at) = states.waiting.pop() {
            if core::mem::replace(&mut states.seen[at], true) {
                continue;
            }
            states.list.push(at);
            if let Some(&Step::Fork(first, second)) = self.steps.get(at) {
                let target = |by: i32| at.wrapping_add_signed(by as isize);
                states.waiting.push(target(second));
                states.waiting.push(target(first));
            }
        }
    }
}

/// The states that a [`Program`] is in, without duplicates.
struct States {
    list: Vec<usize>,
    seen: Vec<bool>,
    /// Those that are still to be added.
    waiting: Vec<usize>,
}

impl States {
    fn new(steps: usize) -> Self {
        Self {
            list: Vec::new(),
            seen: alloc::vec![false; steps + 1],
            waiting: Vec::new(),
        }
    }

    fn clear(&mut self) {
        for at in self.list.drain(..) {
            self.seen[at] = false;
        }
    }
}

/// Adds the steps of `value`.
fn push_value(value: Value, kind: Kind, steps: &mut Vec<Step>) {
    match value {
        Value::Anything => steps.extend([Step::Fork(1, 3), Step::Any, Step::Fork(-1, 1)]),
        Value::Segment => {
            steps.push(kind.delimiter().map_or(Step::Any, Step::NotByte));
            steps.push(Step::Fork(-1, 1));
        }
    }
}

struct Parser<'a> {
    kind: Kind,
    tokens: Vec<Token<'a>>,
    index: usize,
    /// Fixed text that is not in `steps` yet.
    fixed: Vec<u8>,
    names: Vec<&'a str>,
    steps: Vec<Step>,
}

impl<'a> Parser<'a> {
    fn run(&mut self, groups: &mut usize) -> Result<(), InvalidPattern> {
        loop {
            let char_token = self.take(TokenKind::Char);
            if let Some(value) = self.value()? {
                // A `/` before a group of a path belongs to the group.
                let mut prefix = Vec::new();
                match char_token {
                    Some("/") if self.kind == Kind::Pathname => prefix.push(b'/'),
                    Some(text) => self.kind.encode(text, &mut self.fixed),
                    None => {}
                }
                let modifier = self.modifier();
                self.part(&prefix, Some(value), &[], modifier, groups)?;
                continue;
            }
            if let Some(text) = char_token.or_else(|| self.take(TokenKind::EscapedChar)) {
                self.kind.encode(text, &mut self.fixed);
                continue;
            }
            if self.take(TokenKind::Open).is_some() {
                let prefix = self.text();
                let value = self.value()?;
                let suffix = self.text();
                if self.take(TokenKind::Close).is_none() {
                    return Err(self.unexpected());
                }
                let modifier = self.modifier();
                self.part(&prefix, value, &suffix, modifier, groups)?;
                continue;
            }
            self.flush();
            return match self.take(TokenKind::End) {
                Some(_) => Ok(()),
                None => Err(self.unexpected()),
            };
        }
    }

    fn unexpected(&self) -> InvalidPattern {
        match self.tokens[self.index].kind {
            TokenKind::Regexp => InvalidPattern::RegularExpression,
            _ => InvalidPattern::Syntax,
        }
    }

    /// The value of the next token, if it is a `kind`.
    fn take(&mut self, kind: TokenKind) -> Option<&'a str> {
        let token = self.tokens.get(self.index)?;
        (token.kind == kind).then(|| {
            self.index += 1;
            token.value
        })
    }

    /// A name or a `*`.
    fn value(&mut self) -> Result<Option<Value>, InvalidPattern> {
        if let Some(name) = self.take(TokenKind::Name) {
            if self.names.contains(&name) {
                return Err(InvalidPattern::Syntax);
            }
            self.names.push(name);
            // `:name(...)`
            if self.tokens[self.index].kind == TokenKind::Regexp {
                return Err(InvalidPattern::RegularExpression);
            }
            return Ok(Some(Value::Segment));
        }
        Ok(self.take(TokenKind::Asterisk).map(|_| Value::Anything))
    }

    fn modifier(&mut self) -> Modifier {
        match self.take(TokenKind::Modifier) {
            Some("?") => Modifier::Optional,
            Some(_) => Modifier::OneOrMore,
            None if self.take(TokenKind::Asterisk).is_some() => Modifier::ZeroOrMore,
            None => Modifier::None,
        }
    }

    /// Fixed text inside of a `{}` group.
    fn text(&mut self) -> Vec<u8> {
        let mut text = Vec::new();
        while let Some(c) = self
            .take(TokenKind::Char)
            .or_else(|| self.take(TokenKind::EscapedChar))
        {
            self.kind.encode(c, &mut text);
        }
        text
    }

    /// Adds the steps of the fixed text so far.
    fn flush(&mut self) {
        self.steps.extend(self.fixed.drain(..).map(Step::Byte));
    }

    /// Adds a part (the "add a part" steps), with the steps that its regular
    /// expression in the standard stands for.
    fn part(
        &mut self,
        prefix: &[u8],
        value: Option<Value>,
        suffix: &[u8],
        modifier: Modifier,
        groups: &mut usize,
    ) -> Result<(), InvalidPattern> {
        *groups += 1;
        if *groups > MAX_GROUPS {
            return Err(InvalidPattern::TooLong);
        }
        let Some(value) = value else {
            // `{text}` is the text, and `{}` nothing.
            if modifier == Modifier::None {
                self.fixed.extend_from_slice(prefix);
            } else if !prefix.is_empty() {
                self.flush();
                let once = bytes(prefix).collect();
                self.repeat(once, modifier);
            }
            return Ok(());
        };
        self.flush();
        let mut once: Vec<_> = bytes(prefix).collect();
        push_value(value, self.kind, &mut once);
        let mut again: Vec<_> = bytes(suffix).chain(bytes(prefix)).collect();
        push_value(value, self.kind, &mut again);
        if prefix.is_empty() && suffix.is_empty() {
            self.repeat(once, modifier);
            return Ok(());
        }
        // `(?:prefix((?:value)(?:suffix prefix(?:value))*)suffix)`, which may
        // be optional.
        if matches!(modifier, Modifier::ZeroOrMore | Modifier::OneOrMore) {
            let len = again.len() as i32;
            once.push(Step::Fork(1, len + 2));
            once.append(&mut again);
            once.push(Step::Fork(-len, 1));
        }
        once.extend(bytes(suffix));
        let modifier = match modifier {
            Modifier::None | Modifier::OneOrMore => Modifier::None,
            Modifier::Optional | Modifier::ZeroOrMore => Modifier::Optional,
        };
        self.repeat(once, modifier);
        Ok(())
    }

    /// Adds `steps`, as often as `modifier` says.
    fn repeat(&mut self, mut steps: Vec<Step>, modifier: Modifier) {
        let len = steps.len() as i32;
        if matches!(modifier, Modifier::Optional | Modifier::ZeroOrMore) {
            let end = if modifier == Modifier::Optional { 1 } else { 2 };
            self.steps.push(Step::Fork(1, len + end));
        }
        self.steps.append(&mut steps);
        if matches!(modifier, Modifier::ZeroOrMore | Modifier::OneOrMore) {
            self.steps.push(Step::Fork(-len, 1));
        }
    }
}

fn bytes(text: &[u8]) -> impl Iterator<Item = Step> {
    text.iter().map(|&byte| Step::Byte(byte))
}

#[cfg(test)]
#[path = "pattern_tests.rs"]
mod tests;
