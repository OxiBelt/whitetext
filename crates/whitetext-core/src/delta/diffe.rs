//! The output of `diff -e`, the delta coding `diffe` (RFC 3229 §10.1): a
//! script of the editor `ed` that changes lines of the base.
//!
//! Only scripts such as `diff -e` writes are deltas here, not every `ed`
//! script: the commands `a`, `c` and `d` with line numbers, from the last
//! change to the first, and for a line that is a single dot, which would
//! end the text of a command, `s/.//` on a line of two dots. Any other
//! command is an error, such as those that write files or run programs.
//!
//! The format has text of whole lines: content that does not end with a
//! newline has no such delta. It is not compressed, so a compression after it
//! often pays off (RFC 3229 §10.9).

mod lines;

use alloc::format;
use alloc::vec::Vec;

use super::coding::{ApplyError, append};
use lines::changes;

/// What `diff -e` writes to turn `..` into `.`: that of GNU, which that of
/// BSD has too after a line number, and an older one.
const UNDOUBLE: [&[u8]; 2] = [b"s/.//\n", b"s/^\\.\\././\n"];

/// A change: the lines `first..last` of the base, counted from 0, become the
/// text of `texts[..]`.
struct Change {
    first: usize,
    last: usize,
    texts: core::ops::Range<usize>,
}

/// Applies `delta` to `base`, which has to be empty or end with a newline.
/// The result has at most `max_output` bytes.
pub fn apply(base: &[u8], delta: &[u8], max_output: usize) -> Result<Vec<u8>, ApplyError> {
    if !is_whole(base) {
        return Err(ApplyError::Invalid);
    }
    // Where each line of the base starts, and its end.
    let mut starts = Vec::from([0]);
    starts.extend(split(base).scan(0, |end, line| {
        *end += line.len();
        Some(*end)
    }));
    let mut texts: Vec<&[u8]> = Vec::new();
    let mut changes: Vec<Change> = Vec::new();
    let mut script = Script { rest: delta };
    while let Some(line) = script.line()? {
        let command = Command::parse(line)?;
        let (first, last) = command.lines()?;
        // Each change comes before the last one, whose line numbers are
        // still those of the base then.
        let limit = changes.last().map_or(starts.len() - 1, |c| c.first);
        if last > limit {
            return Err(ApplyError::Invalid);
        }
        let start = texts.len();
        if command.name != b'd' {
            script.text(first, &mut texts)?;
        }
        changes.push(Change {
            first,
            last,
            texts: start..texts.len(),
        });
    }
    let mut out = Vec::new();
    let mut done = 0;
    for change in changes.iter().rev() {
        append(
            &mut out,
            &base[starts[done]..starts[change.first]],
            max_output,
        )?;
        for text in &texts[change.texts.clone()] {
            append(&mut out, text, max_output)?;
        }
        done = change.last;
    }
    append(&mut out, &base[starts[done]..], max_output)?;
    Ok(out)
}

/// Whether `data` consists of whole lines.
fn is_whole(data: &[u8]) -> bool {
    data.last().is_none_or(|&byte| byte == b'\n')
}

/// The lines of `data`, with their newlines.
fn split(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split_inclusive(|&byte| byte == b'\n')
}

/// The rest of a script.
struct Script<'a> {
    rest: &'a [u8],
}

impl<'a> Script<'a> {
    /// The next line, with its newline; an error if it has none.
    fn line(&mut self) -> Result<Option<&'a [u8]>, ApplyError> {
        let Some(line) = split(self.rest).next() else {
            return Ok(None);
        };
        self.rest = &self.rest[line.len()..];
        if is_whole(line) {
            Ok(Some(line))
        } else {
            Err(ApplyError::Invalid)
        }
    }

    /// The text of a command: the lines up to a single dot, and those that
    /// further commands add after a line that is a dot itself. These may name
    /// that line by its number, as `before` lines come before the text.
    fn text(&mut self, before: usize, texts: &mut Vec<&'a [u8]>) -> Result<(), ApplyError> {
        let mut current = before;
        loop {
            let text = self.rest;
            let mut length = 0;
            let mut last: &[u8] = b"";
            loop {
                let line = self.line()?.ok_or(ApplyError::Invalid)?;
                if line == b".\n" {
                    break;
                }
                length += line.len();
                last = line;
                current += 1;
            }
            let command = at_line(self.rest, current);
            let undoubled = UNDOUBLE.iter().find_map(|s| command.strip_prefix(*s));
            let Some(rest) = undoubled else {
                texts.push(&text[..length]);
                return Ok(());
            };
            if last != b"..\n" {
                return Err(ApplyError::Invalid);
            }
            texts.push(&text[..length - last.len()]);
            // One of the two dots, and the newline.
            texts.push(&last[1..]);
            self.rest = rest;
            let Some(rest) = at_line(rest, current).strip_prefix(b"a\n") else {
                return Ok(());
            };
            self.rest = rest;
        }
    }
}

/// `command` without its line number, if that is `line`.
fn at_line(command: &[u8], line: usize) -> &[u8] {
    match number(command) {
        Ok((number, rest)) if number == line => rest,
        _ => command,
    }
}

/// A command with its line numbers.
struct Command {
    from: usize,
    to: Option<usize>,
    name: u8,
}

impl Command {
    fn parse(line: &[u8]) -> Result<Self, ApplyError> {
        let (from, rest) = number(line)?;
        let (to, rest) = match rest.strip_prefix(b",") {
            Some(rest) => {
                let (to, rest) = number(rest)?;
                (Some(to), rest)
            }
            None => (None, rest),
        };
        match rest {
            &[name @ (b'a' | b'c' | b'd'), b'\n'] => Ok(Self { from, to, name }),
            _ => Err(ApplyError::Invalid),
        }
    }

    /// The lines of the base that the command replaces, counted from 0:
    /// none, before the first of the two, if they are equal.
    fn lines(&self) -> Result<(usize, usize), ApplyError> {
        match (self.name, self.to) {
            (b'a', None) => Ok((self.from, self.from)),
            (b'a', Some(_)) => Err(ApplyError::Invalid),
            (_, to) => {
                let to = to.unwrap_or(self.from);
                if self.from == 0 || to < self.from {
                    return Err(ApplyError::Invalid);
                }
                Ok((self.from - 1, to))
            }
        }
    }
}

fn number(line: &[u8]) -> Result<(usize, &[u8]), ApplyError> {
    let digits = line.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (digits, rest) = line.split_at(digits);
    let value = core::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(ApplyError::Invalid)?;
    Ok((value, rest))
}

/// The delta that makes `target` of `base`. `None` if one of them is not
/// text of whole lines: it has a NUL, or does not end with a newline.
///
/// This takes time linear in the two lengths but for a logarithmic factor;
/// the changes are not always the fewest possible.
pub fn encode(base: &[u8], target: &[u8]) -> Option<Vec<u8>> {
    let is_text = |data: &[u8]| is_whole(data) && !data.contains(&0);
    if !is_text(base) || !is_text(target) {
        return None;
    }
    let old: Vec<_> = split(base).collect();
    let new: Vec<_> = split(target).collect();
    let mut out = Vec::new();
    for (lines, text) in changes(&old, &new).into_iter().rev() {
        let text = &new[text];
        // The first line that changes, counted from 1.
        let first = lines.start + 1;
        let command = if text.is_empty() { 'd' } else { 'c' };
        out.extend_from_slice(
            match lines.len() {
                0 => format!("{}a\n", lines.start),
                1 => format!("{first}{command}\n"),
                _ => format!("{first},{}{command}\n", lines.end),
            }
            .as_bytes(),
        );
        write_text(text, &mut out);
    }
    Some(out)
}

/// Writes the text of a command, and its end.
fn write_text(text: &[&[u8]], out: &mut Vec<u8>) {
    let mut is_open = !text.is_empty();
    for line in text {
        if !is_open {
            out.extend_from_slice(b"a\n");
            is_open = true;
        }
        if *line == b".\n" {
            out.extend_from_slice(b"..\n.\n");
            out.extend_from_slice(UNDOUBLE[0]);
            is_open = false;
        } else {
            out.extend_from_slice(line);
        }
    }
    if is_open {
        out.extend_from_slice(b".\n");
    }
}

#[cfg(test)]
mod tests;
