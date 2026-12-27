//! The `message` media types (RFC 2046 §5.2): encapsulated messages,
//! fragments of messages, and references to external bodies.
//!
//! These are mostly for mail, and may appear in the parts of `multipart`
//! bodies. Everything here works on content held in memory, whose size the
//! caller limits when reading it. Nothing here fetches an external body: an
//! [`ExternalBody`] is a request by whoever wrote it to access something,
//! which must not happen without asking the user (§5.2.3.6).
//!
//! ```
//! use whitetext_core::mime::message::Message;
//!
//! let message = Message::parse(b"Subject: hi\r\n\r\nHello.\r\n", 100)?;
//! assert_eq!(message.headers.get("subject").unwrap(), "hi");
//! assert_eq!(message.body, b"Hello.\r\n");
//! # Ok::<(), whitetext_core::mime::HeadersError>(())
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{ContentId, Entity, EntityError, HeadersError, parse_headers};
use crate::field::ParamValue;
use crate::header::{HeaderMap, HeaderName};
use crate::media_type::MediaType;

/// A message (`message/rfc822`, RFC 2046 §5.2.1): header fields and a body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// The header fields.
    pub headers: HeaderMap,
    /// The body, empty if the message has none.
    pub body: Vec<u8>,
}

impl Message {
    /// Splits `content` into at most `max_fields` header fields and the
    /// body, which an empty line separates. Without one, all of it is
    /// header fields.
    pub fn parse(content: &[u8], max_fields: usize) -> Result<Self, HeadersError> {
        let (section, body) = if let Some(body) = content.strip_prefix(b"\r\n") {
            (&b""[..], body)
        } else {
            match content.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(end) => (&content[..end + 2], &content[end + 4..]),
                None => (content, &b""[..]),
            }
        };
        Ok(Self {
            headers: parse_headers(section, max_fields)?,
            body: body.to_vec(),
        })
    }
}

/// The parameters of a `message/partial` entity (RFC 2046 §5.2.2): which
/// fragment of which message it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Partial {
    /// The identifier that the fragments of a message share.
    pub id: Vec<u8>,
    /// The number of the fragment, from 1 on.
    pub number: u32,
    /// The number of fragments, which the last fragment must give.
    pub total: Option<u32>,
}

impl Partial {
    /// Reads the parameters of `media`. Fails if it is not
    /// `message/partial`, a parameter is missing, repeated or not a number,
    /// or the fragment number is 0 or over the total.
    pub fn from_media_type(media: &MediaType) -> Result<Self, MessageError> {
        if media.essence() != "message/partial" {
            return Err(MessageError::WrongType);
        }
        check_unique_params(media)?;
        let number = |name| {
            media
                .param(name)
                .map(|value| parse_number(value).ok_or(MessageError::InvalidParameter))
                .transpose()
        };
        let id = media.param("id").ok_or(MessageError::InvalidParameter)?;
        let partial = Self {
            id: id.as_bytes().to_vec(),
            number: number("number")?.ok_or(MessageError::InvalidParameter)?,
            total: number("total")?,
        };
        if partial.number == 0 || partial.total.is_some_and(|total| total < partial.number) {
            return Err(MessageError::InvalidParameter);
        }
        Ok(partial)
    }
}

/// Recipients disagree on which of two parameters with one name counts.
fn check_unique_params(media: &MediaType) -> Result<(), MessageError> {
    let mut names: Vec<&str> = media.params().iter().map(|(name, _)| name).collect();
    names.sort_unstable();
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        Err(MessageError::InvalidParameter)
    } else {
        Ok(())
    }
}

/// Decimal digits, and nothing else, as a number.
fn parse_number<N: core::str::FromStr>(value: &ParamValue<'_>) -> Option<N> {
    value
        .to_str()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()
}

/// Puts a fragmented message together (RFC 2046 §5.2.2.1).
///
/// `fragments` are the messages that carried the fragments, in any order,
/// each with a `Content-Type` of `message/partial`, and the message inside
/// may have up to `max_fields` header fields. The result has the fields of
/// the first carrier, except those that describe its content
/// (`Content-*`, `Subject`, `Message-ID`, `Encrypted`, `MIME-Version`),
/// followed by those of the message inside that do; every other field is
/// dropped. It may be a fragment of a larger message itself.
///
/// Fails if the fragments are not of the same message, one is missing or
/// repeated, or they disagree on their number, or if one has header fields
/// that [`Entity::from_headers`] refuses, such as two `Content-Type`.
pub fn reassemble(fragments: Vec<Message>, max_fields: usize) -> Result<Message, MessageError> {
    let mut parts = Vec::with_capacity(fragments.len());
    for fragment in fragments {
        let default = MediaType::known(MediaType::TEXT_PLAIN);
        let entity =
            Entity::from_headers(&fragment.headers, &default).map_err(MessageError::Entity)?;
        let partial = Partial::from_media_type(entity.declared_media_type())?;
        parts.push((partial, fragment));
    }
    parts.sort_by_key(|(partial, _)| partial.number);
    let total = parts.last().and_then(|(last, _)| last.total);
    let complete = total.is_some_and(|total| u32::try_from(parts.len()) == Ok(total))
        && parts.iter().zip(1..).all(|((partial, _), number)| {
            partial.number == number
                && partial.id == parts[0].0.id
                && (partial.total.is_none() || partial.total == total)
        });
    if !complete {
        return Err(MessageError::Incomplete);
    }

    let mut content = Vec::new();
    for (_, fragment) in &parts {
        content.extend_from_slice(&fragment.body);
    }
    let inner = Message::parse(&content, max_fields).map_err(MessageError::Headers)?;
    let mut headers = HeaderMap::new();
    let outer = parts.into_iter().next().map(|(_, first)| first.headers);
    for (name, value) in outer.iter().flat_map(HeaderMap::iter) {
        if !describes_content(name) {
            headers.append(name.clone(), value.clone());
        }
    }
    for (name, value) in inner.headers.iter() {
        if describes_content(name) {
            headers.append(name.clone(), value.clone());
        }
    }
    Ok(Message {
        headers,
        body: inner.body,
    })
}

/// Whether a field of a reassembled message comes from the message inside
/// (RFC 2046 §5.2.2.1 rules 2 and 3).
fn describes_content(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with("content-")
        || matches!(
            name,
            "subject" | "message-id" | "encrypted" | "mime-version"
        )
}

/// A `message/external-body` entity (RFC 2046 §5.2.3): where to find
/// content that was not sent.
///
/// The data comes from the sender. Check it like any other request to
/// access a file or host, and ask the user before following it (§5.2.3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalBody {
    /// The media type of the entity, whose other parameters (`name`,
    /// `site`, `directory`, `mode`, `server`, `subject`) depend on the
    /// access type.
    media_type: MediaType,
    access_type: String,
    size: Option<u64>,
    id: ContentId,
    message: Message,
}

impl ExternalBody {
    /// Reads an entity of type `media` with the decoded `content`: the
    /// header fields of the external content, at most `max_fields`, and
    /// what follows them. Fails if a mandatory parameter of an access type
    /// that RFC 2046 defines or the `Content-ID` is missing, or a parameter
    /// is repeated.
    pub fn parse(
        media: &MediaType,
        content: &[u8],
        max_fields: usize,
    ) -> Result<Self, MessageError> {
        if media.essence() != "message/external-body" {
            return Err(MessageError::WrongType);
        }
        check_unique_params(media)?;
        let mut access_type = media
            .param("access-type")
            .and_then(ParamValue::to_str)
            .map(String::from)
            .ok_or(MessageError::InvalidParameter)?;
        access_type.make_ascii_lowercase();
        let mandatory: &[&str] = match access_type.as_str() {
            "ftp" | "anon-ftp" | "tftp" => &["name", "site"],
            "local-file" => &["name"],
            "mail-server" => &["server"],
            _ => &[],
        };
        if mandatory.iter().any(|name| media.param(name).is_none()) {
            return Err(MessageError::InvalidParameter);
        }
        let size = media
            .param("size")
            .map(|size| parse_number(size).ok_or(MessageError::InvalidParameter))
            .transpose()?;
        let message = Message::parse(content, max_fields).map_err(MessageError::Headers)?;
        let id = message
            .headers
            .get(HeaderName::CONTENT_ID)
            .and_then(|id| ContentId::parse(id.as_bytes()).ok())
            .ok_or(MessageError::MissingContentId)?;
        Ok(Self {
            media_type: media.clone(),
            access_type,
            size,
            id,
            message,
        })
    }

    /// How to access the content, in lowercase: `ftp`, `anon-ftp`, `tftp`,
    /// `local-file`, `mail-server`, or another type.
    pub fn access_type(&self) -> &str {
        &self.access_type
    }

    /// The value of a parameter that describes the content, such as `name`
    /// or `expiration`.
    pub fn param(&self, name: &str) -> Option<&ParamValue<'static>> {
        self.media_type.param(name)
    }

    /// The size of the content in bytes, before any transfer encoding.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Whether recipients may write the content too (`permission`,
    /// `read-write`), so that a copy is only a cache.
    pub fn is_writable(&self) -> bool {
        self.param("permission")
            .is_some_and(|permission| permission.eq_ignore_ascii_case("read-write"))
    }

    /// The identifier of the external content.
    pub fn id(&self) -> &ContentId {
        &self.id
    }

    /// The header fields of the external content.
    pub fn headers(&self) -> &HeaderMap {
        &self.message.headers
    }

    /// The "phantom body": what follows the header fields. It is not the
    /// content. For the access type `mail-server` it is the command to send
    /// (§5.2.3.5); otherwise it is to be ignored.
    pub fn phantom_body(&self) -> &[u8] {
        &self.message.body
    }
}

/// Why a `message` entity cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageError {
    /// The media type is another one.
    WrongType,
    /// A mandatory parameter is missing, or a parameter is invalid or
    /// repeated.
    InvalidParameter,
    /// The header section of the message inside does not parse.
    Headers(HeadersError),
    /// The header fields of a fragment contradict each other.
    Entity(EntityError),
    /// The fragments do not make up one message.
    Incomplete,
    /// An external body has no valid `Content-ID`.
    MissingContentId,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongType => "not the expected message type",
            Self::InvalidParameter => "missing or invalid parameter of a message type",
            Self::Headers(error) => return error.fmt(f),
            Self::Entity(error) => return error.fmt(f),
            Self::Incomplete => "fragments do not make up one message",
            Self::MissingContentId => "external body without a Content-ID",
        })
    }
}

impl core::error::Error for MessageError {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn message(text: &str) -> Message {
        Message::parse(text.as_bytes(), 16).unwrap()
    }

    #[test]
    fn splits_messages() {
        let both = message("A: 1\r\n\r\nx\r\n\r\ny");
        assert_eq!(both.headers.len(), 1);
        assert_eq!(both.body, b"x\r\n\r\ny");
        let headers = message("A: 1\r\nB: 2\r\n");
        assert_eq!((headers.headers.len(), headers.body.len()), (2, 0));
        let body = message("\r\nA: 1\r\n\r\n");
        assert_eq!((body.headers.len(), body.body.len()), (0, 8));
        assert_eq!(message(""), Message::default());
        assert!(Message::parse(b"no header", 16).is_err());
        assert!(Message::parse(b"A: 1\r\nB: 2\r\n\r\n", 1).is_err());
    }

    /// The example of RFC 2046 §5.2.2.2.
    fn fragments() -> Vec<Message> {
        let first = message(
            "X-Weird-Header-1: Foo\r\n\
             From: Bill@host.com\r\n\
             Subject: Audio mail (part 1 of 2)\r\n\
             Message-ID: <id1@host.com>\r\n\
             MIME-Version: 1.0\r\n\
             Content-type: message/partial; id=\"ABC@host.com\";\r\n\
             \x20             number=1; total=2\r\n\
             \r\n\
             X-Weird-Header-1: Bar\r\n\
             X-Weird-Header-2: Hello\r\n\
             Message-ID: <anotherid@foo.com>\r\n\
             Subject: Audio mail\r\n\
             MIME-Version: 1.0\r\n\
             Content-type: audio/basic\r\n\
             Content-transfer-encoding: base64\r\n\
             \r\n\
             first\r\n",
        );
        let second = message(
            "From: Bill@host.com\r\n\
             Subject: Audio mail (part 2 of 2)\r\n\
             MIME-Version: 1.0\r\n\
             Message-ID: <id2@host.com>\r\n\
             Content-type: message/partial;\r\n\
             \x20             id=\"ABC@host.com\"; number=2; total=2\r\n\
             \r\n\
             second\r\n",
        );
        vec![second, first]
    }

    #[test]
    fn reassembles_messages() {
        let whole = reassemble(fragments(), 16).unwrap();
        let expected = message(
            "X-Weird-Header-1: Foo\r\n\
             From: Bill@host.com\r\n\
             Message-ID: <anotherid@foo.com>\r\n\
             Subject: Audio mail\r\n\
             MIME-Version: 1.0\r\n\
             Content-type: audio/basic\r\n\
             Content-transfer-encoding: base64\r\n\
             \r\n\
             first\r\nsecond\r\n",
        );
        assert_eq!(whole, expected);
    }

    #[test]
    fn refuses_incomplete_messages() {
        let [second, first]: [Message; 2] = fragments().try_into().unwrap();
        let partial = |parameters: &str| {
            message(&format!(
                "Content-Type: message/partial; {parameters}\r\n\r\nx\r\n"
            ))
        };
        for fragments in [
            vec![],
            vec![first.clone()],
            vec![second.clone()],
            vec![first.clone(), first.clone()],
            vec![first.clone(), second.clone(), second.clone()],
            vec![first.clone(), partial("id=other; number=2; total=2")],
            vec![first.clone(), partial("id=\"ABC@host.com\"; number=2")],
            vec![
                first,
                partial("id=\"ABC@host.com\"; number=3; total=3"),
                second,
            ],
        ] {
            assert_eq!(reassemble(fragments, 16), Err(MessageError::Incomplete));
        }
        for parameters in [
            "number=1; total=1",
            "id=a; total=1",
            "id=a; number=0; total=1",
            "id=a; number=2; total=1",
            "id=a; number=+1; total=1",
            "id=a; number=1; total=\"\"",
            "id=a; number=99999999999",
            "id=a; number=1; total=1; number=2",
            "id=a; ID=b; number=1; total=1",
        ] {
            assert_eq!(
                reassemble(vec![partial(parameters)], 16),
                Err(MessageError::InvalidParameter),
                "{parameters}"
            );
        }
        assert_eq!(
            reassemble(vec![message("Content-Type: text/plain\r\n")], 16),
            Err(MessageError::WrongType)
        );
        let field = "Content-Type: message/partial; id=a; number=1; total=1\r\n";
        for (more, error) in [
            (
                "Content-Type: text/plain\r\n",
                EntityError::Repeated(HeaderName::CONTENT_TYPE),
            ),
            (
                "Content-Transfer-Encoding: base64\r\n",
                EntityError::EncodedComposite,
            ),
        ] {
            assert_eq!(
                reassemble(vec![message(&format!("{field}{more}\r\n"))], 16),
                Err(MessageError::Entity(error))
            );
        }
        assert_eq!(
            reassemble(vec![partial("id=a; number=1; total=1")], 16),
            Err(MessageError::Headers(HeadersError::InvalidLine))
        );
    }

    #[test]
    fn external_bodies() {
        let content = b"Content-type: image/jpeg\r\nContent-ID: <id42@example.com>\r\n\r\nphantom";
        let media: MediaType = "message/external-body; access-type=LOCAL-FILE; size=12;\
             name=\"/u/nsb/Me.jpeg\"; permission=Read-Write"
            .parse()
            .unwrap();
        let external = ExternalBody::parse(&media, content, 4).unwrap();
        assert_eq!(external.access_type(), "local-file");
        assert_eq!(
            external.param("name").unwrap().as_bytes(),
            b"/u/nsb/Me.jpeg"
        );
        assert_eq!(external.size(), Some(12));
        assert!(external.is_writable());
        assert_eq!(external.id().as_str(), "id42@example.com");
        assert_eq!(external.headers().len(), 2);
        assert_eq!(external.phantom_body(), b"phantom");
        assert_eq!(
            ExternalBody::parse(&media, b"Content-type: image/jpeg\r\n", 4),
            Err(MessageError::MissingContentId)
        );
        for (bad, error) in [
            ("message/rfc822", MessageError::WrongType),
            ("message/external-body", MessageError::InvalidParameter),
            (
                "message/external-body;access-type=x;access-type=ftp",
                MessageError::InvalidParameter,
            ),
            (
                "message/external-body;access-type=ftp;name=a",
                MessageError::InvalidParameter,
            ),
            (
                "message/external-body;access-type=mail-server",
                MessageError::InvalidParameter,
            ),
            (
                "message/external-body;access-type=x-other;size=-1",
                MessageError::InvalidParameter,
            ),
        ] {
            let media: MediaType = bad.parse().unwrap();
            assert_eq!(ExternalBody::parse(&media, content, 4), Err(error), "{bad}");
        }
    }
}
