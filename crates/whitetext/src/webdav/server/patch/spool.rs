//! The data of a patch, kept until all of it is there.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Weak;

use tokio::io::AsyncWriteExt;

use crate::byterange_patch::Store;

/// What a patch does, with its data in `file`, one piece after the other.
/// So a request costs no more than it sends until it is complete.
#[derive(Debug)]
pub(super) struct Spool {
    file: tokio::fs::File,
    /// The length of the document that the patch is for.
    length: u64,
    /// How much data there may be.
    room: u64,
    steps: Vec<Step>,
}

/// A step of a [`Spool`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// The next `length` bytes of the data go to `offset`.
    Write { offset: u64, length: u64 },
    /// The document gets this length.
    SetLength(u64),
}

impl Store for Spool {
    async fn length(&mut self) -> io::Result<u64> {
        Ok(self.length)
    }

    async fn write(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let more = data.len() as u64;
        // Parts that write the same bytes over and over.
        self.room = self
            .room
            .checked_sub(more)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        self.file.write_all(data).await?;
        match self.steps.last_mut() {
            Some(Step::Write {
                offset: start,
                length,
            }) if *start + *length == offset => *length += more,
            _ => self.steps.push(Step::Write {
                offset,
                length: more,
            }),
        }
        Ok(())
    }

    async fn set_length(&mut self, length: u64) -> io::Result<()> {
        self.steps.push(Step::SetLength(length));
        Ok(())
    }
}

impl Spool {
    /// A spool in `file`, which is empty, for a patch of a document of
    /// `length` bytes with at most `room` bytes of data.
    pub(super) fn new(file: tokio::fs::File, length: u64, room: u64) -> Self {
        Self {
            file,
            length,
            room,
            steps: Vec::new(),
        }
    }

    /// Brings the data to the disk, and returns the steps, or `None` if the
    /// data is the whole document as it is.
    pub(super) async fn end(mut self, is_new: bool) -> io::Result<Option<Vec<Step>>> {
        self.file.flush().await?;
        let whole = match &*self.steps {
            [] => true,
            [Step::Write { offset: 0, .. }] => true,
            [Step::Write { offset: 0, length }, Step::SetLength(all)] => length == all,
            _ => false,
        };
        if is_new && whole {
            self.file.sync_all().await?;
            return Ok(None);
        }
        Ok(Some(self.steps))
    }
}

/// Writes a file, of which `from` says how many bytes, if any, changed by
/// `steps` with the data of `spool`, to the file `to`, while the `request`
/// is there.
pub(super) fn apply(
    from: Option<(&Path, u64)>,
    spool: &Path,
    steps: &[Step],
    to: &Path,
    request: &Weak<()>,
) -> io::Result<()> {
    /// How much is copied before the request is looked for.
    const PIECE: u64 = 64 * 1024 * 1024;
    let mut to = File::options().write(true).open(to)?;
    if let Some((from, mut left)) = from {
        // Never more than was checked, if the file grows.
        let mut from = File::open(from)?;
        while left > 0 {
            let piece = left.min(PIECE);
            if io::copy(&mut Read::by_ref(&mut from).take(piece), &mut to)? == 0 {
                break;
            }
            left -= piece;
            if request.strong_count() == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
    }
    let mut spool = File::open(spool)?;
    for step in steps {
        match step {
            Step::Write { offset, length } => {
                // The file system fills what is skipped with zeros.
                to.seek(SeekFrom::Start(*offset))?;
                let written = io::copy(&mut Read::by_ref(&mut spool).take(*length), &mut to)?;
                if written != *length {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Step::SetLength(length) => to.set_len(*length)?,
        }
    }
    to.flush()?;
    to.sync_all()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn applies_the_steps_while_they_are_wanted() {
        let dir = std::env::temp_dir().join(format!("whitetext-spool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (from, spool, to) = (dir.join("from"), dir.join("spool"), dir.join("to"));
        std::fs::write(&from, "0123456789").unwrap();
        std::fs::write(&spool, "abcde").unwrap();
        let steps = [
            Step::SetLength(8),
            Step::Write {
                offset: 7,
                length: 2,
            },
            Step::Write {
                offset: 1,
                length: 3,
            },
        ];
        let wanted = Arc::new(());
        let request = Arc::downgrade(&wanted);
        for (file, expected) in [
            (Some((&*from, 10)), &b"0cde456ab"[..]),
            // The file grew since it was looked at.
            (Some((&*from, 5)), b"0cde4\0\0ab"),
            (None, b"\0cde\0\0\0ab"),
        ] {
            std::fs::write(&to, "").unwrap();
            apply(file, &spool, &steps, &to, &request).unwrap();
            assert_eq!(std::fs::read(&to).unwrap(), expected);
        }
        drop(wanted);
        let stopped = apply(Some((&*from, 10)), &spool, &steps, &to, &request);
        assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::Interrupted);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
