//! Applying the operations of a JSON Patch (RFC 6902 §4, §5).

use core::fmt;

use super::Operation;
use crate::StatusCode;
use crate::json::{MAX_DEPTH, Value, equivalent, read_steps};
use crate::json_pointer::{JsonPointer, array_index};

/// What applying a [`Patch`](super::Patch) may take. The size of the patch
/// and the document are for the caller to limit; these limits are on what a
/// small patch can make of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyLimits {
    /// The most steps in all. A step is a value that is looked at, copied
    /// or, as an element of an array or a member of an object, moved to
    /// make or close a gap, or 32 bytes of a text that is compared or
    /// copied.
    pub max_steps: u64,
    /// The most memory that the values made by `copy` operations take, in
    /// bytes: 32 for each value, 24 for each name, and their texts. The
    /// members of a large object count 40 and their names once more, for
    /// its index. What the allocator adds is not counted.
    pub max_copied: usize,
}

impl ApplyLimits {
    /// 10 000 000 steps, a fraction of a second, and 8 MiB of copies.
    pub const DEFAULT: Self = Self {
        max_steps: 10_000_000,
        max_copied: 8 << 20,
    };
}

impl Default for ApplyLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a [`Patch`](super::Patch) does not apply to a document: the first
/// operation that fails, and one reason. If there are several, such as a
/// value that is too deep for a place that does not exist, which one it is
/// is not specified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyError {
    index: usize,
    kind: ApplyErrorKind,
}

/// The kind of an [`ApplyError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyErrorKind {
    /// The value at `path` does not exist or, for a value to add, the array
    /// or object that would hold it does not, or it has no such place.
    TargetNotFound,
    /// The value at `from` does not exist.
    SourceNotFound,
    /// The value at `path` is not the one of the `test` operation.
    TestFailed,
    /// The operation would remove the whole document. RFC 6902 does not say
    /// what would be left.
    RemovesDocument,
    /// The operation would move a value into itself (§4.4).
    MovesIntoItself,
    /// The document would nest more than [`MAX_DEPTH`] levels deep.
    TooDeep,
    /// The patch takes more steps than [`ApplyLimits::max_steps`].
    TooManySteps,
    /// The patch copies more than [`ApplyLimits::max_copied`].
    TooMuchCopied,
}

impl ApplyError {
    /// The position in the patch of the operation that failed, from 0.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Why the operation failed.
    pub fn kind(&self) -> ApplyErrorKind {
        self.kind
    }

    /// The status with which a server answers the `PATCH` request (RFC 5789
    /// §2.2): 409 (Conflict) if the patch does not fit the state of the
    /// resource, so that the client can get it and try again, and 422
    /// (Unprocessable Content) if the server does not process such a patch.
    pub fn status(&self) -> StatusCode {
        match self.kind {
            ApplyErrorKind::TargetNotFound
            | ApplyErrorKind::SourceNotFound
            | ApplyErrorKind::TestFailed => StatusCode::CONFLICT,
            ApplyErrorKind::RemovesDocument
            | ApplyErrorKind::MovesIntoItself
            | ApplyErrorKind::TooDeep
            | ApplyErrorKind::TooManySteps
            | ApplyErrorKind::TooMuchCopied => StatusCode::UNPROCESSABLE_CONTENT,
        }
    }
}

impl fmt::Display for ApplyErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TargetNotFound => "the document has no such \"path\"",
            Self::SourceNotFound => "the document has no such \"from\"",
            Self::TestFailed => "the value is not the tested one",
            Self::RemovesDocument => "the whole document cannot be removed",
            Self::MovesIntoItself => "a value cannot be moved into itself",
            Self::TooDeep => "the document would be nested too deeply",
            Self::TooManySteps => "the patch takes too many steps",
            Self::TooMuchCopied => "the patch copies too much",
        })
    }
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { index, kind } = self;
        write!(f, "operation {index} of the JSON Patch failed: {kind}")
    }
}

impl core::error::Error for ApplyError {}

pub(super) fn apply(
    operations: &[Operation],
    document: &Value,
    limits: ApplyLimits,
) -> Result<Value, ApplyError> {
    let mut target = Target {
        document: document.clone(),
        budget: Budget {
            steps: limits.max_steps,
            copied: limits.max_copied,
        },
    };
    for (index, operation) in operations.iter().enumerate() {
        target
            .apply(operation)
            .map_err(|kind| ApplyError { index, kind })?;
    }
    Ok(target.document)
}

/// The document while it changes, and what is left of the limits.
struct Target {
    document: Value,
    budget: Budget,
}

impl Target {
    fn apply(&mut self, operation: &Operation) -> Result<(), ApplyErrorKind> {
        self.budget.spend(1)?;
        match operation {
            Operation::Add { path, value } => {
                self.budget.measure(value, room(path))?;
                self.add(path, value.clone())
            }
            Operation::Remove { path } => {
                self.remove(path, ApplyErrorKind::TargetNotFound)?;
                Ok(())
            }
            Operation::Replace { path, value } => {
                self.budget.measure(value, room(path))?;
                let target = path.resolve_mut(&mut self.document);
                *target.ok_or(ApplyErrorKind::TargetNotFound)? = value.clone();
                Ok(())
            }
            Operation::Move { from, path } => self.move_value(from, path),
            Operation::Copy { from, path } => {
                let source = from.resolve(&self.document);
                let source = source.ok_or(ApplyErrorKind::SourceNotFound)?;
                // Both before the copy is made.
                self.budget.measure(source, room(path))?;
                self.budget.copy(source)?;
                let copy = source.clone();
                self.add(path, copy)
            }
            Operation::Test { path, value } => {
                let target = path.resolve(&self.document);
                let target = target.ok_or(ApplyErrorKind::TargetNotFound)?;
                match equivalent(target, value, &mut self.budget.steps) {
                    Some(true) => Ok(()),
                    Some(false) => Err(ApplyErrorKind::TestFailed),
                    None => Err(ApplyErrorKind::TooManySteps),
                }
            }
        }
    }

    /// Adds `value`, which fits there, at `path`.
    fn add(&mut self, path: &JsonPointer, value: Value) -> Result<(), ApplyErrorKind> {
        if path.is_root() {
            self.document = value;
            return Ok(());
        }
        match path.resolve_parent_mut(&mut self.document) {
            Some((Value::Object(object), name)) => {
                object.insert(name, value);
            }
            Some((Value::Array(array), index)) => {
                let index = match &*index {
                    "-" => array.len(),
                    index => array_index(index)
                        .filter(|index| *index <= array.len())
                        .ok_or(ApplyErrorKind::TargetNotFound)?,
                };
                self.budget.spend(array.len() - index)?;
                array.insert(index, value);
            }
            _ => return Err(ApplyErrorKind::TargetNotFound),
        }
        Ok(())
    }

    /// Removes the value at `path`, or fails with `missing` if there is
    /// none.
    fn remove(
        &mut self,
        path: &JsonPointer,
        missing: ApplyErrorKind,
    ) -> Result<Value, ApplyErrorKind> {
        if path.is_root() {
            return Err(ApplyErrorKind::RemovesDocument);
        }
        match path.resolve_parent_mut(&mut self.document) {
            Some((Value::Object(object), name)) if object.contains_key(&name) => {
                self.budget.spend(object.len())?;
                object.remove(&name).ok_or(missing)
            }
            Some((Value::Array(array), index)) => {
                let index = array_index(&index)
                    .filter(|index| *index < array.len())
                    .ok_or(missing)?;
                self.budget.spend(array.len() - index)?;
                Ok(array.remove(index))
            }
            _ => Err(missing),
        }
    }

    fn move_value(&mut self, from: &JsonPointer, path: &JsonPointer) -> Result<(), ApplyErrorKind> {
        if from.is_proper_prefix_of(path) {
            return Err(ApplyErrorKind::MovesIntoItself);
        }
        let source = from.resolve(&self.document);
        let source = source.ok_or(ApplyErrorKind::SourceNotFound)?;
        if from == path {
            // Removed and added at the same place, which can be the whole
            // document.
            return Ok(());
        }
        // A value that does not move further down fits where it goes.
        if room(path) < room(from) {
            self.budget.measure(source, room(path))?;
        }
        let value = self.remove(from, ApplyErrorKind::SourceNotFound)?;
        self.add(path, value)
    }
}

/// How many levels of arrays and objects a value at `path` can have.
fn room(path: &JsonPointer) -> usize {
    MAX_DEPTH.saturating_sub(path.tokens().count())
}

/// What is left of the limits.
struct Budget {
    steps: u64,
    copied: usize,
}

impl Budget {
    fn spend(&mut self, steps: usize) -> Result<(), ApplyErrorKind> {
        let left = self.steps.checked_sub(steps as u64);
        self.steps = left.ok_or(ApplyErrorKind::TooManySteps)?;
        Ok(())
    }

    /// Spends the steps of looking at `value` and copying it, and checks
    /// that it has at most `room` levels of arrays and objects.
    fn measure(&mut self, value: &Value, room: usize) -> Result<(), ApplyErrorKind> {
        let inner = room.checked_sub(1).ok_or(ApplyErrorKind::TooDeep);
        match value {
            Value::Null | Value::Bool(_) => self.spend(1),
            Value::Number(n) => self.spend(read_steps(n.as_str().len())),
            Value::String(s) => self.spend(read_steps(s.len())),
            Value::Array(items) => {
                self.spend(1)?;
                let inner = inner?;
                items.iter().try_for_each(|item| self.measure(item, inner))
            }
            Value::Object(object) => {
                self.spend(1)?;
                let inner = inner?;
                object.iter().try_for_each(|(name, item)| {
                    self.spend(read_steps(name.len()))?;
                    self.measure(item, inner)
                })
            }
        }
    }

    fn take(&mut self, bytes: usize) -> Result<(), ApplyErrorKind> {
        let left = self.copied.checked_sub(bytes);
        self.copied = left.ok_or(ApplyErrorKind::TooMuchCopied)?;
        Ok(())
    }

    /// Takes the memory of a copy of `value`, whose nesting was measured.
    fn copy(&mut self, value: &Value) -> Result<(), ApplyErrorKind> {
        match value {
            Value::Null | Value::Bool(_) => self.take(32),
            Value::Number(n) => self.take(n.as_str().len().saturating_add(32)),
            Value::String(s) => self.take(s.len().saturating_add(32)),
            Value::Array(items) => {
                self.take(32)?;
                items.iter().try_for_each(|item| self.copy(item))
            }
            Value::Object(object) => {
                self.take(32)?;
                let indexed = object.is_indexed();
                object.iter().try_for_each(|(name, item)| {
                    self.take(name.len().saturating_add(24))?;
                    if indexed {
                        self.take(name.len().saturating_add(40))?;
                    }
                    self.copy(item)
                })
            }
        }
    }
}
