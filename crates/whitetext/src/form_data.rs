//! Forms in `multipart/form-data` (RFC 7578), sent in requests and read
//! from them.
//!
//! This module holds everything of `whitetext_core::form_data`, the format
//! without I/O, and adds:
//!
//! - [`encode`], the `Content-Type` and content of a [`Form`] in memory,
//!   which `client::Client::post_form` sends;
//! - [`Reader`], which gives the fields of a [`Body`] one after the other,
//!   or all of them as a [`Form`]. `server::form_data` turns its errors into
//!   responses.
//!
//! A form with files too large for memory is sent through
//! [`multipart::channel`]:
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::form_data::{FieldHead, Limits, Reader};
//! use whitetext::media_type::MediaType;
//! use whitetext::multipart;
//! use whitetext::{HeaderMap, HeaderName};
//!
//! let boundary = multipart::random_boundary()?;
//! let content_type = boundary.multipart_type("form-data")?;
//! let (mut sender, body) = multipart::channel(boundary, 4);
//! tokio::spawn(async move {
//!     let video = MediaType::parse(b"video/mp4").unwrap();
//!     let head = FieldHead::file("clip", "clip.mp4", video);
//!     sender.part(&head.to_headers()).await?;
//!     for _ in 0..3 {
//!         sender.send_data(vec![0; 1000]).await?;
//!     }
//!     sender.finish().await
//! });
//!
//! let mut message = HeaderMap::new();
//! message.append(HeaderName::CONTENT_TYPE, content_type);
//! let mut reader = Reader::new(&message, body, Limits::default())?;
//! while let Some(mut field) = reader.next_field().await? {
//!     assert_eq!(field.head().name(), Some("clip"));
//!     let mut size = 0;
//!     while let Some(data) = field.data().await {
//!         size += data?.len();
//!     }
//!     assert_eq!(size, 3000);
//! }
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::form_data::*;

use std::io;

use whitetext_core::{HeaderMap, HeaderValue};

use crate::body::Body;
use crate::error::{Error as BodyError, ErrorKind};
use crate::multipart::{self, Parse, Pump, append_limited};

/// The `Content-Type` and the content of a request that submits `form`,
/// with a [random boundary](multipart::random_boundary) that is not in it.
/// Fails if the system has no random numbers to give.
pub fn encode(form: &Form) -> io::Result<(HeaderValue, Vec<u8>)> {
    loop {
        let boundary = multipart::random_boundary()?;
        if let Some(content) = form.encode(&boundary) {
            let content_type = boundary
                .multipart_type("form-data")
                .map_err(io::Error::other)?;
            return Ok((content_type, content));
        }
    }
}

impl Parse for Parser {
    type Event = Event;

    fn push(&mut self, data: &[u8]) {
        self.push(data);
    }

    fn next(&mut self) -> Result<Option<Event>, BodyError> {
        self.next().map_err(|error| ErrorKind::Form(error).into())
    }

    fn finish(&self) -> Result<(), BodyError> {
        self.finish().map_err(|error| ErrorKind::Form(error).into())
    }
}

/// Reads the fields of a form one after the other, as they arrive.
///
/// The content of the fields comes decoded from its
/// `Content-Transfer-Encoding`, if the sender used one. The form may be of
/// any size, as only what was received and not yet read is held in memory:
/// limit what is kept of it.
///
/// The methods that wait are cancel safe, but for
/// [`collect_limited`](Self::collect_limited).
#[derive(Debug)]
pub struct Reader {
    pump: Pump<Parser>,
    /// Whether the data of a field is next.
    in_field: bool,
}

impl Reader {
    /// Reads `body`, of a message with `headers`. Fails with
    /// [`Error::WrongType`] if the message does not have one valid
    /// `Content-Type`, of `multipart/form-data`, and with
    /// [`Error::InvalidBoundary`] if that has no valid boundary.
    pub fn new(headers: &HeaderMap, body: Body, limits: Limits) -> Result<Self, Error> {
        let media_type = multipart::content_type(headers).map_err(|_| Error::WrongType)?;
        Ok(Self {
            pump: Pump::new(body, Parser::new(&media_type, limits)?),
            in_field: false,
        })
    }

    /// The next field, once its header section arrived, or `None` after the
    /// last one. What was not read of the field before is skipped.
    ///
    /// `None` means that the body was read to its end and was complete.
    /// After an error, every call fails.
    pub async fn next_field(&mut self) -> Result<Option<FieldReader<'_>>, BodyError> {
        while let Some(event) = self.pump.event().await? {
            if let Event::Field(head) = event {
                self.in_field = true;
                return Ok(Some(FieldReader { head, reader: self }));
            }
        }
        Ok(None)
    }

    /// Reads the fields that are left into memory. Fails with
    /// [`ErrorKind::BodyTooLarge`] if the whole body has more than `limit`
    /// bytes, names, delimiters and what was read before included, and at
    /// once if it is known to be longer.
    pub async fn collect_limited(mut self, limit: usize) -> Result<Form, BodyError> {
        self.pump.limit(limit)?;
        let mut form = Form::new();
        while let Some(event) = self.pump.event().await? {
            match event {
                Event::Field(head) => form.fields.push(Field {
                    head,
                    data: Vec::new(),
                }),
                Event::Data(data) => {
                    if let Some(field) = form.fields.last_mut() {
                        field.data.extend_from_slice(&data);
                    }
                }
                Event::FieldEnd | Event::End => {}
            }
        }
        Ok(form)
    }

    /// The next piece of the current field's data, or `None` at its end.
    async fn data(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        if self.in_field {
            if let Some(Event::Data(data)) = self.pump.event().await? {
                return Ok(Some(data));
            }
            self.in_field = false;
        }
        Ok(None)
    }
}

/// A field of a form that a [`Reader`] reads.
#[derive(Debug)]
pub struct FieldReader<'a> {
    head: FieldHead,
    reader: &'a mut Reader,
}

impl FieldReader<'_> {
    /// The name, file name and type.
    pub fn head(&self) -> &FieldHead {
        &self.head
    }

    /// The next piece of data, or `None` at the end of the field. Data that
    /// came before an error is not to be trusted: the field may be cut
    /// short.
    pub async fn data(&mut self) -> Option<Result<Vec<u8>, BodyError>> {
        self.reader.data().await.transpose()
    }

    /// Reads the data that is left into memory, failing with
    /// [`ErrorKind::BodyTooLarge`] beyond `limit` bytes.
    pub async fn collect_limited(mut self, limit: usize) -> Result<Field, BodyError> {
        let mut out = Vec::new();
        while let Some(data) = self.data().await {
            append_limited(&mut out, &data?, limit)?;
        }
        Ok(Field {
            head: self.head,
            data: out,
        })
    }
}
