//! Credentials of the `Concealed` scheme (RFC 9729), which are for one TLS
//! connection and so are made when a request goes out on it.

use std::fmt;
use std::sync::Arc;

use browntls::ClientConnection;
use whitetext_core::{Authority, HeaderName, HeaderValue, RequestHead};
use whitetext_security::concealed::{ClientKey, EXPORT_LEN, EXPORTER_LABEL, Export, Target};

use super::{Builder, Client, ProtectionSpace};
use crate::error::{Error, ErrorKind};

/// How many credentials a connection keeps. It is for one origin, or the
/// few that share it, so they mostly differ by how requests write the host.
const MAX_KEPT: usize = 4;

/// The keys that a client authenticates with by the `Concealed` scheme
/// (RFC 9729), each for one origin.
///
/// Every `https` request to the origin of a key carries credentials made
/// with it, without a challenge: a server that uses the scheme does not
/// tell that it does, and may answer a request without credentials as if
/// there was nothing. The credentials are a signature of keying material
/// of the TLS connection that the request goes out on, made once per
/// connection, and worth nothing on another one.
///
/// A request that has an `Authorization` field, of its own or from the
/// client's `Authenticator`, keeps it; the authenticator does not see the
/// field that this adds. A request goes out without credentials if it is a
/// `CONNECT` that is not an extended one, or on a TLS 1.2 connection
/// without the extended master secret, whose keying material is not its own
/// (§7). It then gets the answer that the server gives to everyone.
/// `Proxy-Authorization` is not supported.
///
/// A gateway that relays the requests of others with such a client sends
/// them all as its own: it should use a client without keys.
///
/// Do not use a key for more than one origin, or the origins can tell that
/// their user is the same (§8).
///
/// ```no_run
/// # fn run(tls: whitetext::tls::browntls::ClientConfig, seed: &[u8; 32])
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{Client, ConcealedKeys, ProtectionSpace};
/// use whitetext::security::concealed::{Algorithm, ClientKey};
/// use whitetext::security::crypto::PrivateKeyFormat;
/// # #[cfg(feature = "rustcrypto")]
/// use whitetext::security::crypto::rustcrypto::provider;
///
/// # #[cfg(feature = "rustcrypto")] {
/// let algorithm = Algorithm::Ed25519;
/// let key = provider()
///     .signature(algorithm.signature_algorithm())?
///     .signing_key(PrivateKeyFormat::Raw, seed)?;
/// let key = ClientKey::new("basement", algorithm, key)?;
/// let space = ProtectionSpace::new("https://example.com")?;
/// let client = Client::builder()
///     .tls(tls)
///     .concealed(ConcealedKeys::new().with_key(space, key)?)
///     .build();
/// # }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct ConcealedKeys {
    keys: Vec<(ProtectionSpace, Arc<ClientKey>)>,
}

impl ConcealedKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `key` for the origin of `space`. The first key added for an
    /// origin is used. The realm of `space` is sent with the credentials:
    /// RFC 9729 has no way for a server to tell its realm, so set one only
    /// if the server's operator said so.
    ///
    /// Fails with [`ErrorKind::UnsupportedScheme`] for an `http` origin,
    /// where the scheme cannot be used (§7), and with
    /// [`ErrorKind::Authentication`] if the key does not sign, or if the
    /// realm is longer than
    /// [`MAX_FIELD_LEN`](whitetext_security::concealed::MAX_FIELD_LEN) or
    /// has characters that a header field cannot hold.
    pub fn with_key(mut self, space: ProtectionSpace, key: ClientKey) -> Result<Self, Error> {
        if !space.is_secure() {
            return Err(ErrorKind::UnsupportedScheme.into());
        }
        // Credentials for no connection, to learn now whether there will be
        // any.
        key.credentials(&Export::new([0; EXPORT_LEN]), space.realm())
            .map_err(|error| ErrorKind::Authentication(Box::new(error)))?;
        self.keys.push((space, Arc::new(key)));
        Ok(self)
    }

    /// Whether there is a key for `request`.
    pub(super) fn covers(&self, request: &RequestHead) -> bool {
        self.find(request).is_some()
    }

    /// The key for `request`, with its number.
    fn find(&self, request: &RequestHead) -> Option<(usize, &ProtectionSpace, &ClientKey)> {
        self.keys
            .iter()
            .enumerate()
            .find(|(_, (space, _))| space.contains(request))
            .map(|(i, (space, key))| (i, space, &**key))
    }
}

/// The origins and realms, not the keys or their IDs.
impl fmt::Debug for ConcealedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.keys.iter().map(|(space, _)| space))
            .finish()
    }
}

impl Builder {
    /// Authenticates requests to the origins of `keys` with the `Concealed`
    /// scheme (RFC 9729). A shared `MemoryCache` neither stores nor answers
    /// these requests.
    pub fn concealed(mut self, keys: ConcealedKeys) -> Self {
        self.config.concealed = keys;
        self
    }
}

impl Client {
    /// Whether `request` will carry credentials that it does not have yet.
    #[cfg(feature = "cache")]
    pub(super) fn will_authenticate(&self, request: &RequestHead) -> bool {
        self.inner.config.concealed.covers(request)
    }
}

/// Makes the credentials for the requests on one connection.
#[derive(Debug)]
pub(super) struct Signer {
    keys: ConcealedKeys,
    /// The credentials made so far, by the number of their key and their
    /// target.
    made: Vec<(usize, Target, HeaderValue)>,
}

impl Signer {
    pub(super) fn new(keys: &ConcealedKeys) -> Self {
        Self {
            keys: keys.clone(),
            made: Vec::new(),
        }
    }

    /// Adds credentials to `head`, a request about to go out on
    /// `connection`, if there is a key for it and it has none yet; tells
    /// whether it did. `host` is the `Host` field that it goes out with, if
    /// it takes the place of the authority, as in HTTP/1.1.
    pub(super) fn authorize(
        &mut self,
        connection: &ClientConnection,
        head: &mut RequestHead,
        host: Option<Authority>,
    ) -> bool {
        if head.headers.contains(HeaderName::AUTHORIZATION) {
            return false;
        }
        let Some((number, space, key)) = self.keys.find(head) else {
            return false;
        };
        let target = match (&head.scheme, host) {
            // Both ends take the host as it is written.
            (Some(scheme), Some(host)) if Target::of(head).is_some() => Target::new(scheme, &host),
            _ => Target::of(head),
        };
        let Some(target) = target else {
            return false;
        };
        let known = self
            .made
            .iter()
            .find(|(n, t, _)| *n == number && *t == target)
            .map(|(_, _, value)| value.clone());
        let value = match known {
            Some(value) => value,
            None => {
                let Some(value) = sign(connection, key, &target, space.realm()) else {
                    return false;
                };
                if self.made.len() == MAX_KEPT {
                    self.made.remove(0);
                }
                self.made.push((number, target, value.clone()));
                value
            }
        };
        head.headers.append(HeaderName::AUTHORIZATION, value);
        true
    }
}

/// Credentials with `key`; `None` if the connection has no keying material
/// for it, or if the provider fails.
fn sign(
    connection: &ClientConnection,
    key: &ClientKey,
    target: &Target,
    realm: Option<&[u8]>,
) -> Option<HeaderValue> {
    let context = key.context(target, realm);
    // Fails for TLS 1.2 without the extended master secret.
    let export = connection
        .export_keying_material([0; EXPORT_LEN], EXPORTER_LABEL.as_bytes(), Some(&context))
        .ok()?;
    let credentials = key.credentials(&Export::new(export), realm).ok()?;
    Some(credentials.to_header_value())
}
