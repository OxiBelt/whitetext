//! `PATCH` with byte ranges (draft-ietf-httpapi-patch-byterange-05) of the
//! files of the tree.

use std::fs::Metadata;
use std::io;
use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;
use whitetext_core::conditional::{Outcome, Preconditions, Validators};
use whitetext_core::etag::EntityTag;
use whitetext_core::prefer::{Prefer, TRANSACTION, Transaction, applied_value};
use whitetext_core::webdav::{IfHeader, Write};

use self::slots::Turn;
use self::spool::Spool;
use super::files::{Place, quota_exceeded};
use super::path::DavPath;
use super::prefer::Wanted;
use super::{Exchange, FileSystem, Found, Inner, etag, io_error, status};
use crate::byterange_patch::{
    self, ApplyError, ApplyLimits, PatchError, Reader, Resource, Step, Store,
};
use crate::{Body, HeaderName, HeaderValue, Method, RequestHead, Response, StatusCode};

mod slots;
mod spool;

pub(super) use slots::{Going, Patches};

/// What a `PATCH` is about to change, once it may.
struct Target {
    /// The file, unless the request makes one.
    metadata: Option<Metadata>,
    conditions: Option<IfHeader>,
    limits: ApplyLimits,
    /// Whether the quota sets the limit.
    quota: bool,
}

impl Target {
    fn write(&self) -> Write {
        match self.metadata {
            Some(_) => Write::Content,
            None => Write::Create,
        }
    }

    /// The refusal of a longer file than the limits allow.
    fn too_long(&self) -> Response<Body> {
        if self.quota {
            quota_exceeded()
        } else {
            status(ApplyError::TooLong.status())
        }
    }

    fn refusal(&self, error: PatchError) -> Response<Body> {
        match error {
            PatchError::Apply(ApplyError::TooLong) => self.too_long(),
            PatchError::Store(error) if error.kind() == io::ErrorKind::FileTooLarge => {
                self.too_long()
            }
            PatchError::Store(error) => io_error(error),
            error => error.response(),
        }
    }
}

/// Whether `a` and `b` are of the same file. Elsewhere than on Unix, a
/// file made when another was has the same metadata, and on Windows one that
/// takes the name of a file removed just before (file system tunneling).
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.created().ok() == b.created().ok()
    }
}

/// Whether `now` is of the file of `before`, which was not written since.
fn unchanged(before: &Metadata, now: &Metadata) -> bool {
    same_file(before, now) && etag(before) == etag(now)
}

/// Evaluates `If-Match`, `If-None-Match` and `If-Unmodified-Since`.
fn check_preconditions(
    head: &RequestHead,
    metadata: Option<&Metadata>,
) -> Result<(), Response<Body>> {
    let tag = metadata.and_then(|metadata| EntityTag::parse(etag(metadata).as_bytes()).ok());
    let mut current = match metadata {
        Some(_) => Validators::new(),
        None => Validators::missing(),
    };
    current.etag = tag.as_ref();
    current.last_modified = metadata
        .and_then(|metadata| metadata.modified().ok())
        .map(crate::clock::from_system_time);
    match Preconditions::from_headers(&head.headers).evaluate(&Method::PATCH, &current) {
        Outcome::Proceed => Ok(()),
        _ => Err(status(StatusCode::PRECONDITION_FAILED)),
    }
}

impl FileSystem {
    /// Serves `PATCH` with a byte range patch
    /// (draft-ietf-httpapi-patch-byterange-05, feature `byterange-patch`),
    /// which writes ranges of bytes of a file, appends to it or makes one,
    /// and names its formats in the `Accept-Patch` field of `OPTIONS`.
    ///
    /// A patch cannot leave a gap: a range that starts after the end of the
    /// file gets 409 (Conflict). A file cannot get longer than a `PUT` may
    /// make it ([`with_max_put`](Self::with_max_put)): 400 (Bad Request), or
    /// 507 (Insufficient Storage) for the quota; a longer one that is there
    /// already cannot be patched. The objects of calendars and address books
    /// are written as a whole: 405 (Method Not Allowed). `If-Match`,
    /// `If-None-Match` and `If-Unmodified-Since` are evaluated.
    ///
    /// Normally, a patch is applied to a copy of the file, which replaces it
    /// at the end as for a `PUT`, or not at all; 409 says that something else
    /// changed the file meanwhile. With the preference `transaction=persist`,
    /// the file itself is changed as the data arrives, which a `GET` at the
    /// same time can show in part, also under its other names if it has hard
    /// links, and keeps what an interrupted or failed request wrote, so that
    /// an upload in segments (§6) can go on from the length that `HEAD` gives.
    /// Such a request gets 409 when a later `PATCH` of the same path takes
    /// over, which going on after a lost connection needs (one that is applied
    /// to a copy does so at its end), and when the file is moved, removed or
    /// replaced. It is finished by a task of its own if the connection ends.
    ///
    /// The server knows what its own requests change. Whether another program
    /// replaced a file is known from its inode on Unix, and from its creation
    /// time elsewhere. Windows can give a file the creation time of one of the
    /// same name that was removed just before, so with `transaction=persist` a
    /// patch can miss there that another program replaced the file, and
    /// succeed although its data went to the old one. Where file names differ
    /// only in case or in their Unicode form but name the same file, as is
    /// usual on macOS and Windows, requests that use both names at the same
    /// time are not kept apart.
    pub fn with_byterange_patch(mut self) -> Self {
        self.inner_mut().ext.patches = Some(Patches::default());
        self
    }
}

impl Inner {
    /// Holds what replaces or makes files, when `PATCH` depends on it. Taken
    /// before [`hold_writes`](Self::hold_writes) where both are.
    pub(super) async fn hold_replacing(&self) -> Option<OwnedMutexGuard<()>> {
        match &self.ext.patches {
            Some(patches) => Some(patches.replacing.clone().lock_owned().await),
            None => None,
        }
    }

    /// Keeps `PATCH` from replacing files at or below `paths`, which a
    /// request is about to remove or replace, without holding up others.
    /// Called before [`hold_writes`](Self::hold_writes), too.
    pub(super) async fn begin_replacing(&self, paths: &[&DavPath]) -> Option<Going> {
        match &self.ext.patches {
            Some(patches) => Some(patches.begin(paths).await),
            None => None,
        }
    }

    /// Notes that the resource of `path` went or was replaced, before that
    /// is not [held](Self::hold_replacing) or
    /// [announced](Self::begin_replacing) anymore.
    pub(super) fn note_replaced(&self, path: &DavPath) {
        if let Some(patches) = &self.ext.patches {
            patches.replaced(path);
        }
    }

    /// `PATCH`.
    pub(super) async fn patch(
        self: &Arc<Self>,
        mut exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let Some(patches) = &self.ext.patches else {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        };
        let body = exchange.take_body();
        // What the resource is comes first, then what the request is, and
        // the preconditions last.
        self.patched(&exchange.path).await?;
        let mut reader =
            Reader::new(&exchange.head.headers, body).map_err(|error| error.response())?;
        let prefer = Prefer::parse(
            exchange
                .head
                .headers
                .get_all(HeaderName::PREFER)
                .map(|value| value.as_bytes()),
        );
        let transaction = prefer.transaction();
        let applied = transaction
            .and_then(|value| applied_value(&[(TRANSACTION, Some(value.as_str()))]).ok())
            .and_then(|value| HeaderValue::from_vec(value).ok());
        let mut response = if transaction == Some(Transaction::Persist) {
            // Those that it would stop go on if it is refused at once.
            self.patch_target(&exchange).await?;
            let applied = applied.clone();
            // A task of its own, so that what was written is accounted for
            // even if the request is dropped.
            let inner = self.clone();
            let task =
                tokio::spawn(
                    async move { inner.patch_in_place(&exchange, &mut reader, applied).await },
                );
            task.await
                .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))??
        } else {
            self.patch_copy(&exchange, patches, &mut reader).await?
        };
        if let Some(value) = applied {
            response
                .headers_mut()
                .append(HeaderName::PREFERENCE_APPLIED, value);
        }
        Ok(response)
    }

    /// The file that `path` names, if any, when `PATCH` may change it or
    /// make one.
    async fn patched(&self, path: &DavPath) -> Result<Option<Metadata>, Response<Body>> {
        let metadata = match self.find(path).await? {
            Found::Collection(_) => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => None,
            Found::File(metadata) => Some(metadata),
        };
        #[cfg(feature = "caldav-scheduling")]
        self.check_mailbox_write(path, false)?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.parent_collection(path).await?.is_some() {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        }
        Ok(metadata)
    }

    /// Checks whether the request may change the resource as it is.
    async fn patch_target(&self, exchange: &Exchange) -> Result<Target, Response<Body>> {
        let metadata = self.patched(&exchange.path).await?;
        check_preconditions(&exchange.head, metadata.as_ref())?;
        let length = metadata.as_ref().map_or(0, Metadata::len);
        let mut target = Target {
            metadata,
            conditions: self.check_if(exchange).await?,
            limits: ApplyLimits::default(),
            quota: false,
        };
        let write = target.write();
        self.check_locks(target.conditions.as_ref(), &[(&exchange.path, write)])?;
        let allowance = self.allowance_for(length, None).await?;
        target.quota = allowance.is_some_and(|allowance| allowance < self.max_put);
        target.limits.max_length = allowance.unwrap_or(u64::MAX).min(self.max_put);
        if length > target.limits.max_length {
            return Err(target.too_long());
        }
        Ok(target)
    }

    /// Applies the patch to a copy, which then replaces the file. The patch
    /// comes in first.
    async fn patch_copy(
        &self,
        exchange: &Exchange,
        patches: &Patches,
        reader: &mut Reader,
    ) -> Result<Response<Body>, Response<Body>> {
        let path = &exchange.path;
        let mut turn = patches.follow(path);
        let target = self.patch_target(exchange).await?;
        let length = target.metadata.as_ref().map_or(0, Metadata::len);
        let (spooled, file) = self.open_staged(path).await?;
        let mut spool = Spool::new(file, length, target.limits.max_length);
        byterange_patch::apply(reader, &mut spool, target.limits)
            .await
            .map_err(|error| target.refusal(error))?;
        let is_new = target.metadata.is_none();
        let steps = spool.end(is_new).await.map_err(io_error)?;
        if !self.is_as_before(&target, path, &turn).await {
            return Err(status(StatusCode::CONFLICT));
        }
        // Nothing changes the file in place from here on.
        turn.take().await;
        let staged = match steps {
            None => spooled,
            Some(steps) => {
                let copying = patches.copying.clone().lock_owned().await;
                let (staged, _) = self.open_staged(path).await?;
                let from = (!is_new).then(|| path.file(&self.root));
                let to = staged.path().to_owned();
                // Gone if the request is dropped.
                let wanted = Arc::new(());
                let request = Arc::downgrade(&wanted);
                let copied = tokio::task::spawn_blocking(move || {
                    // Until it is done, also if the request is dropped.
                    let _copying = copying;
                    let from = from.as_deref().map(|from| (from, length));
                    spool::apply(from, spooled.path(), &steps, &to, &request)
                });
                copied
                    .await
                    .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))?
                    .map_err(io_error)?;
                staged
            }
        };
        let _replacing = self.hold_replacing().await;
        if patches.goes(path) || !self.is_as_before(&target, path, &turn).await {
            staged.discard().await;
            return Err(status(StatusCode::CONFLICT));
        }
        let conditions = target.conditions.as_ref();
        self.commit(staged, path, conditions, target.write(), Place::Plain)
            .await?;
        patches.replaced(path);
        if is_new {
            // A new resource has no dead properties of an old one.
            self.dead().remove_tree(path);
        }
        self.record_changed(path);
        Ok(self.patch_stored(exchange, is_new).await)
    }

    /// Whether the resource is as the request found it.
    async fn is_as_before(&self, target: &Target, path: &DavPath, turn: &Turn<'_>) -> bool {
        let same = match (self.find(path).await, &target.metadata) {
            (Ok(Found::File(now)), Some(before)) => unchanged(before, &now),
            (Ok(Found::Missing), None) => true,
            _ => false,
        };
        same && !turn.is_changed()
    }

    /// Applies the patch to the file itself. An error after a change has
    /// the field `Preference-Applied` with `applied`, too.
    async fn patch_in_place(
        &self,
        exchange: &Exchange,
        reader: &mut Reader,
        applied: Option<HeaderValue>,
    ) -> Result<Response<Body>, Response<Body>> {
        let Some(patches) = &self.ext.patches else {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        };
        let path = &exchange.path;
        let mut turn = patches.line_up(path);
        turn.wait().await;
        // What the request before left.
        let target = self.patch_target(exchange).await?;
        let replacing = self.hold_replacing().await;
        turn.look();
        let file = match &target.metadata {
            Some(before) => {
                let file = path.file(&self.root);
                let open = tokio::fs::OpenOptions::new().write(true).open(file).await;
                let file = open.map_err(io_error)?;
                let now = file.metadata().await.map_err(io_error)?;
                if !unchanged(before, &now) {
                    return Err(status(StatusCode::CONFLICT));
                }
                Some(file)
            }
            None => None,
        };
        drop(replacing);
        let mut file = InPlace {
            inner: self,
            path,
            target: &target,
            turn: &mut turn,
            file,
            created: false,
            changed: false,
        };
        let result = file.apply(reader).await;
        let result = file.end(result).await;
        if file.changed {
            self.record_changed(path);
            // The request may be gone, which counts it otherwise.
            #[cfg(feature = "webdav-quota")]
            self.changed();
        }
        let (created, changed) = (file.created, file.changed);
        if let Err(mut response) = result {
            if let Some(value) = applied.filter(|_| changed) {
                response
                    .headers_mut()
                    .append(HeaderName::PREFERENCE_APPLIED, value);
            }
            return Err(response);
        }
        // Still in the turn, so that the entity tag is that of this patch.
        Ok(self.patch_stored(exchange, created).await)
    }

    /// The answer to a `PATCH` that succeeded.
    async fn patch_stored(&self, exchange: &Exchange, created: bool) -> Response<Body> {
        let wanted = Wanted::of(&exchange.head, None);
        self.stored(&exchange.path, created, wanted).await
    }
}

/// A file that a patch changes in place.
struct InPlace<'a, 'p> {
    inner: &'a Inner,
    path: &'a DavPath,
    target: &'a Target,
    turn: &'a mut Turn<'p>,
    /// The file, unless it is yet to be made.
    file: Option<tokio::fs::File>,
    created: bool,
    changed: bool,
}

impl InPlace<'_, '_> {
    /// Applies the patch, until a later request wants the file. Changes are
    /// not cut off, so that none comes after the turn ended.
    async fn apply(&mut self, reader: &mut Reader) -> Result<(), Response<Body>> {
        let target = self.target;
        let length = target.metadata.as_ref().map_or(0, Metadata::len);
        let mut resource = Resource::new(length, target.limits);
        loop {
            let part = tokio::select! {
                biased;
                () = self.turn.stopped() => return Err(status(StatusCode::CONFLICT)),
                part = reader.next_part() => part.map_err(|error| target.refusal(error))?,
            };
            let Some(mut part) = part else {
                return Ok(());
            };
            let step = resource.part(part.target());
            if let Step::SetLength(length) = step.map_err(|error| target.refusal(error.into()))? {
                let file = self.open().await?;
                file.set_length(length).await.map_err(io_error)?;
            }
            loop {
                let data = tokio::select! {
                    biased;
                    () = self.turn.stopped() => return Err(status(StatusCode::CONFLICT)),
                    data = part.data() => data.map_err(|error| target.refusal(error))?,
                };
                let Some(data) = data else {
                    break;
                };
                let offset = resource.position();
                resource
                    .write(data.len() as u64)
                    .map_err(|error| target.refusal(error.into()))?;
                let file = self.open().await?;
                file.write(offset, &data).await.map_err(io_error)?;
            }
        }
    }

    /// Makes the file, once there is something to write.
    async fn create(&mut self) -> Result<(), Response<Body>> {
        let _writing = self.inner.hold_writes().await;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if _writing.is_some() && self.inner.parent_collection(self.path).await?.is_some() {
            return Err(status(StatusCode::CONFLICT));
        }
        self.inner.check_locks(
            self.target.conditions.as_ref(),
            &[(self.path, Write::Create)],
        )?;
        // A new file only, so that nothing that came meanwhile is changed.
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.file(&self.inner.root))
            .await
            .map_err(io_error)?;
        self.file = Some(file);
        self.created = true;
        self.changed = true;
        // A new resource has no dead properties of an old one.
        self.inner.dead().remove_tree(self.path);
        Ok(())
    }

    /// Whether the path still names the file.
    async fn is_there(&self) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        let (Ok(open), Ok(Found::File(named))) =
            (file.metadata().await, self.inner.find(self.path).await)
        else {
            return false;
        };
        same_file(&open, &named) && !self.turn.is_replaced()
    }

    /// Checks whether the file may still be changed, and makes it.
    async fn check(&mut self) -> Result<(), Response<Body>> {
        if self.file.is_none() {
            return self.create().await;
        }
        // A lock may have come while the data arrived.
        self.inner.check_locks(
            self.target.conditions.as_ref(),
            &[(self.path, Write::Content)],
        )?;
        if self.is_there().await {
            Ok(())
        } else {
            Err(status(StatusCode::CONFLICT))
        }
    }

    /// The file, when it may be changed.
    async fn open(&mut self) -> Result<&mut tokio::fs::File, Response<Body>> {
        self.check().await?;
        self.changed = true;
        self.turn.changes();
        self.file
            .as_mut()
            .ok_or_else(|| status(StatusCode::INTERNAL_SERVER_ERROR))
    }

    /// Brings the file to the disk, whatever `result` the patch had, and
    /// returns `result`, or why that failed.
    async fn end(&mut self, mut result: Result<(), Response<Body>>) -> Result<(), Response<Body>> {
        if result.is_ok() && self.file.is_none() {
            // A patch without data.
            result = self.create().await;
        }
        if let Some(file) = &self.file {
            let synced = file.sync_all().await.map_err(io_error);
            result = result.and(synced);
        }
        if result.is_ok() {
            let _replacing = self.inner.hold_replacing().await;
            if !self.is_there().await {
                result = Err(status(StatusCode::CONFLICT));
            }
        }
        result
    }
}
