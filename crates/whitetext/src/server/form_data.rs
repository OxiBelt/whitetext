//! Receiving forms (RFC 7578) in a [`Service`](super::Service).
//!
//! [`read`] takes a small form into memory, or gives the response that
//! refuses the request:
//!
//! ```no_run
//! use whitetext::form_data::Limits;
//! use whitetext::server::{Server, form_data};
//! use whitetext::{Body, Method, Request, Response, ResponseHead, StatusCode};
//!
//! # async fn run() -> std::io::Result<()> {
//! let server = Server::bind("127.0.0.1:8080").await?;
//! server
//!     .serve(|request: Request<Body>| async move {
//!         if request.head.method != Method::POST {
//!             return Response::new(ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED), Body::empty());
//!         }
//!         let form = match form_data::read(request, Limits::default(), 1024 * 1024).await {
//!             Ok(form) => form,
//!             Err(refusal) => return refusal,
//!         };
//!         let name = form.text_of("name").unwrap_or_default();
//!         let body = Body::from(format!("Hello, {name}"));
//!         Response::new(ResponseHead::new(StatusCode::OK), body)
//!     })
//!     .await
//! # }
//! ```
//!
//! Larger forms are read field by field with
//! [`form_data::Reader`](crate::form_data::Reader); [`refusal`] gives the
//! response to its errors.

use whitetext_core::form_data::{Error, Form, Limits};
use whitetext_core::mime::HeadersError;
use whitetext_core::multipart;
use whitetext_core::{HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};

use crate::body::Body;
use crate::error::{Error as BodyError, ErrorKind};
use crate::form_data::Reader;

/// Reads the form in `request`, whose content may have up to `max_len`
/// bytes, or gives the [`refusal`] to answer with.
///
/// This waits as long as the client takes to send the form. To limit that,
/// put it in a `tokio::time::timeout`.
pub async fn read(
    request: Request<Body>,
    limits: Limits,
    max_len: usize,
) -> Result<Form, Response<Body>> {
    let reader = Reader::new(&request.head.headers, request.body, limits)
        .map_err(|error| refusal(&ErrorKind::Form(error).into()))?;
    let form = reader.collect_limited(max_len).await;
    form.map_err(|error| refusal(&error))
}

/// The response, without content, to a request whose form, or other
/// `multipart` body, could not be read because of `error`:
///
/// - 415 (Unsupported Media Type) with `Accept: multipart/form-data` if the
///   content is not a form (RFC 9110 §15.5.16);
/// - 413 (Content Too Large) if it is over a limit;
/// - 408 (Request Timeout) for [`ErrorKind::Timeout`], which the server
///   does not produce: it is for callers who limit the time themselves;
/// - 400 (Bad Request) for the rest: content that does not parse or that
///   is not complete.
pub fn refusal(error: &BodyError) -> Response<Body> {
    let status = match error.kind() {
        ErrorKind::Form(Error::WrongType) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ErrorKind::BodyTooLarge => StatusCode::CONTENT_TOO_LARGE,
        ErrorKind::Form(Error::Multipart(error)) | ErrorKind::Multipart(error)
            if is_over_a_limit(error) =>
        {
            StatusCode::CONTENT_TOO_LARGE
        }
        ErrorKind::Timeout => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut head = ResponseHead::new(status);
    if status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
        head.headers.insert(
            HeaderName::ACCEPT,
            HeaderValue::from_static("multipart/form-data"),
        );
    }
    Response::new(head, Body::empty())
}

fn is_over_a_limit(error: &multipart::Error) -> bool {
    use multipart::Error::{EpilogueTooLong, Head, HeadTooLong, PreambleTooLong, TooManyParts};
    matches!(
        error,
        EpilogueTooLong
            | HeadTooLong
            | PreambleTooLong
            | TooManyParts
            | Head(HeadersError::TooManyFields)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        let form = |error| ErrorKind::Form(Error::Multipart(error));
        for (kind, status) in [
            (ErrorKind::Form(Error::WrongType), 415),
            (ErrorKind::Form(Error::InvalidBoundary), 400),
            (ErrorKind::Form(Error::InvalidDisposition), 400),
            (ErrorKind::BodyTooLarge, 413),
            (ErrorKind::BodyIncomplete, 400),
            (ErrorKind::Timeout, 408),
            (form(multipart::Error::Truncated), 400),
            (form(multipart::Error::InvalidDelimiter), 400),
            (form(multipart::Error::TooManyParts), 413),
            (form(multipart::Error::Head(HeadersError::InvalidLine)), 400),
            (
                form(multipart::Error::Head(HeadersError::TooManyFields)),
                413,
            ),
            (ErrorKind::Multipart(multipart::Error::HeadTooLong), 413),
        ] {
            let error = BodyError::from(kind);
            let response = refusal(&error);
            assert_eq!(response.head.status.as_u16(), status, "{error}");
            assert_eq!(
                response.head.headers.contains(HeaderName::ACCEPT),
                status == 415
            );
        }
    }
}
