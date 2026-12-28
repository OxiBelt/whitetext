//! Fields: header and trailer sections (RFC 9110 §5).

mod map;
mod name;
mod reserved;
mod value;

pub use map::{HeaderMap, Iter};
pub use name::{HeaderName, InvalidHeaderName};
pub use reserved::remove_reserved;
pub use value::{HeaderValue, InvalidHeaderValue, ToStrError};
