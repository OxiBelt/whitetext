//! The operations of a JSON Patch (RFC 6902 §4) and their objects.

use crate::json::{Object, Value};
use crate::json_pointer::JsonPointer;

/// An operation of a [`Patch`](super::Patch) (RFC 6902 §4).
#[derive(Clone, Debug, PartialEq)]
pub enum Operation {
    /// Inserts a value into an array before the element at `path` (or at
    /// the end, for its length or `-`), sets a member of an object, or
    /// replaces the whole document (§4.1). The enclosing array or object
    /// must exist.
    Add {
        /// Where the value goes.
        path: JsonPointer,
        /// The value.
        value: Value,
    },
    /// Removes the value at `path`, which must exist (§4.2) and not be the
    /// whole document.
    Remove {
        /// The value to remove.
        path: JsonPointer,
    },
    /// Replaces the value at `path`, which must exist (§4.3).
    Replace {
        /// The value to replace.
        path: JsonPointer,
        /// The new value.
        value: Value,
    },
    /// Removes the value at `from`, which must exist, and adds it at `path`
    /// (§4.4), which must not be inside it.
    Move {
        /// The value to move.
        from: JsonPointer,
        /// Where it goes, in the document without it.
        path: JsonPointer,
    },
    /// Adds a copy of the value at `from`, which must exist, at `path`
    /// (§4.5).
    Copy {
        /// The value to copy.
        from: JsonPointer,
        /// Where the copy goes.
        path: JsonPointer,
    },
    /// Fails unless the value at `path` exists and equals `value`
    /// ([`Value::is_equivalent`], §4.6).
    Test {
        /// The value to test.
        path: JsonPointer,
        /// What it must equal.
        value: Value,
    },
}

impl Operation {
    /// The location on which the operation works, its `path` member.
    pub fn path(&self) -> &JsonPointer {
        match self {
            Self::Add { path, .. }
            | Self::Remove { path }
            | Self::Replace { path, .. }
            | Self::Move { path, .. }
            | Self::Copy { path, .. }
            | Self::Test { path, .. } => path,
        }
    }

    /// The operation's name, its `op` member.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Add { .. } => "add",
            Self::Remove { .. } => "remove",
            Self::Replace { .. } => "replace",
            Self::Move { .. } => "move",
            Self::Copy { .. } => "copy",
            Self::Test { .. } => "test",
        }
    }

    /// Reads an operation object, or says what is wrong with it.
    pub(super) fn from_value(value: Value) -> Result<Self, &'static str> {
        let Value::Object(mut object) = value else {
            return Err("not an object");
        };
        let path = match object.get("path") {
            Some(Value::String(path)) => {
                JsonPointer::parse(path).map_err(|_| "\"path\" is not a JSON Pointer")?
            }
            Some(_) => return Err("\"path\" is not a string"),
            None => return Err("no \"path\""),
        };
        let op = object.remove("op").ok_or("no \"op\"")?;
        let mut value = || object.remove("value").ok_or("no \"value\"");
        match op.as_str().ok_or("\"op\" is not a string")? {
            "add" => Ok(Self::Add {
                path,
                value: value()?,
            }),
            "remove" => Ok(Self::Remove { path }),
            "replace" => Ok(Self::Replace {
                path,
                value: value()?,
            }),
            "move" => Ok(Self::Move {
                from: from(&object)?,
                path,
            }),
            "copy" => Ok(Self::Copy {
                from: from(&object)?,
                path,
            }),
            "test" => Ok(Self::Test {
                path,
                value: value()?,
            }),
            _ => Err("unknown \"op\""),
        }
    }

    /// The operation object.
    pub(super) fn to_value(&self) -> Value {
        let mut object = Object::new();
        object.insert("op", self.name());
        if let Self::Move { from, .. } | Self::Copy { from, .. } = self {
            object.insert("from", from.as_str());
        }
        object.insert("path", self.path().as_str());
        if let Self::Add { value, .. } | Self::Replace { value, .. } | Self::Test { value, .. } =
            self
        {
            object.insert("value", value.clone());
        }
        object.into()
    }
}

/// The `from` member of a `move` or `copy`.
fn from(object: &Object) -> Result<JsonPointer, &'static str> {
    match object.get("from") {
        Some(Value::String(from)) => {
            JsonPointer::parse(from).map_err(|_| "\"from\" is not a JSON Pointer")
        }
        Some(_) => Err("\"from\" is not a string"),
        None => Err("no \"from\""),
    }
}
