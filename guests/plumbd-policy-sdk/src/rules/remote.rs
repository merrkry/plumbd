use super::{LoadError, input_limit};
use crate::{
    Blob, BlobSlot, HttpRequest, HttpTarget, engine, http_client,
    http_types::{ErrorCode, HeaderError, Method, Response, Scheme},
    storage::StorageError,
};
use base64::prelude::*;
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use url::{Position, Url};

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("expected an absolute HTTP(S) URL without credentials")]
    InvalidUrl,
    #[error("invalid Basic authentication credentials")]
    InvalidCredentials,
    #[error("invalid request header: {0:?}")]
    Header(#[from] HeaderError),
    #[error("HTTP request failed: {0:?}")]
    Http(#[from] ErrorCode),
    #[error("HTTP {0}")]
    Status(u16),
    #[error("invalid redirect, HTTPS downgrade or too many redirects")]
    Redirect,
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("rule cache metadata: {0}")]
    Codec(#[from] postcard::Error),
}

type Result<T> = std::result::Result<T, FetchError>;

/// An HTTP GET through the policy's default HTTP outbound or an explicit one.
/// Rebuild the request for each update if credentials or routing change.
#[derive(Clone)]
pub struct Remote<'a> {
    url: Url,
    target: Option<HttpTarget<'a>>,
    headers: Vec<(String, Vec<u8>)>,
    limit: u64,
}

fn valid_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
}

impl<'a> Remote<'a> {
    pub fn new(url: &str) -> Result<Self> {
        let url = Url::parse(url).map_err(|_| FetchError::InvalidUrl)?;
        if !valid_url(&url) {
            return Err(FetchError::InvalidUrl);
        }
        Ok(Self {
            url,
            target: None,
            headers: Vec::new(),
            limit: input_limit(),
        })
    }

    pub fn via(mut self, target: impl Into<HttpTarget<'a>>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Append a form-encoded pair without rewriting the existing query.
    pub fn query(mut self, key: &str, value: &str) -> Self {
        self.url.query_pairs_mut().append_pair(key, value);
        self
    }

    /// Append a header. Credentials and other custom headers stay on the
    /// original origin when following redirects.
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.headers.push((name.into(), value.as_ref().to_vec()));
        self
    }

    pub fn basic_auth(self, username: &str, password: &str) -> Result<Self> {
        if username.contains(':')
            || username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
        {
            return Err(FetchError::InvalidCredentials);
        }
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
        Ok(self.header("authorization", format!("Basic {encoded}")))
    }

    /// Limit input bytes before decoding. The host's own limit still applies.
    pub fn size_limit(mut self, bytes: u64) -> Self {
        self.limit = bytes.min(input_limit());
        self
    }

    /// Fetch once without persistent storage or update tracking.
    pub async fn load<T>(
        &self,
        parse: impl AsyncFnOnce(&Blob) -> std::result::Result<T, LoadError>,
    ) -> Result<T> {
        let FetchResponse::Body { response, .. } = self.send(None).await? else {
            return Err(FetchError::Status(304));
        };
        let data = Blob::from_response(response, self.limit).await?;
        Ok(parse(&data).await?)
    }

    async fn send(&self, previous: Option<&Validators>) -> Result<FetchResponse> {
        let mut url = self.url.clone();
        for _ in 0..=5 {
            let scheme = if url.scheme() == "https" {
                Scheme::Https
            } else {
                Scheme::Http
            };
            let request = HttpRequest::new(
                Method::Get,
                scheme,
                url.authority(),
                &url[Position::BeforePath..Position::AfterQuery],
            );
            // Validators belong to the final request URL. Hash it since paths
            // and queries can contain credentials that must stay out of storage.
            let target = Sha256::digest(&url[..Position::AfterQuery]).into();
            let validator = previous
                .filter(|v| v.target == target)
                .and_then(Validators::validator);
            if url.origin() == self.url.origin() {
                for (name, value) in &self.headers {
                    request.headers.append(name, value)?;
                }
            }
            if let Some((name, value)) = validator {
                request.headers.set(name, &[value.to_vec()])?;
            }
            let request = request.body(None)?;
            let response = match self.target {
                Some(target) => engine::send_http(target, request).await?,
                None => http_client::send(request).await?,
            };
            match response.get_status_code() {
                200 => return Ok(FetchResponse::Body { response, target }),
                304 if validator.is_some() => {
                    return Ok(FetchResponse::NotModified { response, target });
                }
                301 | 302 | 303 | 307 | 308 => {
                    let locations = response.get_headers().get("location");
                    let next = locations
                        .first()
                        .and_then(|v| str::from_utf8(v).ok())
                        .and_then(|v| url.join(v).ok())
                        .ok_or(FetchError::Redirect)?;
                    if !valid_url(&next) || (url.scheme() == "https" && next.scheme() != "https") {
                        return Err(FetchError::Redirect);
                    }
                    url = next;
                }
                status => return Err(FetchError::Status(status)),
            }
        }
        Err(FetchError::Redirect)
    }
}

enum FetchResponse {
    NotModified {
        response: Response,
        target: [u8; 32],
    },
    Body {
        response: Response,
        target: [u8; 32],
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Version {
    checked: SystemTime,
    http: Option<Validators>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Validators {
    target: [u8; 32],
    etag: Option<Vec<u8>>,
    modified: Option<Vec<u8>>,
}

impl Validators {
    fn from_response(target: [u8; 32], response: &Response) -> Self {
        let headers = response.get_headers();
        Self {
            target,
            etag: headers.get("etag").into_iter().next(),
            modified: headers.get("last-modified").into_iter().next(),
        }
    }

    fn into_non_empty(self) -> Option<Self> {
        (self.etag.is_some() || self.modified.is_some()).then_some(self)
    }

    fn merge_previous(mut self, previous: Option<&Self>) -> Option<Self> {
        if let Some(old) = previous {
            self.etag = self.etag.or_else(|| old.etag.clone());
            self.modified = self.modified.or_else(|| old.modified.clone());
        }
        self.into_non_empty()
    }

    fn validator(&self) -> Option<(&'static str, &[u8])> {
        self.etag
            .as_deref()
            .map(|tag| ("if-none-match", tag))
            .or_else(|| {
                self.modified
                    .as_deref()
                    .map(|date| ("if-modified-since", date))
            })
    }
}

/// Tracks one logical rule set. Use a distinct slot for each source and
/// account. The cache stores rule bytes, validators and the installation time.
/// Successful 304 checks update only the in-memory state, so restarting
/// can cause an earlier recheck without rewriting the payload on each check.
/// It never needs a URL or request credentials as a storage key.
///
/// The loader runs on both downloads and cache hits. Include category selection
/// or other validation in it so only usable replacements are committed.
pub struct Subscription<F> {
    parse: F,
    cache: Option<BlobSlot>,
    version: Option<Version>,
}

impl<T, F> Subscription<F>
where
    F: AsyncFn(&Blob) -> std::result::Result<T, LoadError>,
{
    pub fn new(parse: F) -> Self {
        Self {
            parse,
            cache: None,
            version: None,
        }
    }

    /// Exclusively open a slot in host-granted storage.
    pub fn cached(name: &str, parse: F) -> Result<Self> {
        Ok(Self {
            cache: Some(BlobSlot::open(name)?),
            ..Self::new(parse)
        })
    }

    /// Last successful install or revalidation. Only installs persist.
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.version.as_ref().map(|v| v.checked)
    }

    /// Start from a usable cached copy, even if overdue. Otherwise fetch now.
    pub async fn load(&mut self, request: &Remote<'_>) -> Result<T> {
        if let Some(value) = self.try_restore(request.limit).await? {
            return Ok(value);
        }
        self.fetch(request, false)
            .await?
            .ok_or(FetchError::Status(304))
    }

    /// Try the cache before setting up networking or obtaining credentials.
    /// A missing or unusable copy yields `None`. Storage errors are reported.
    pub async fn restore(&mut self) -> Result<Option<T>> {
        self.try_restore(input_limit()).await
    }

    async fn try_restore(&mut self, limit: u64) -> Result<Option<T>> {
        let Some(slot) = &self.cache else {
            return Ok(None);
        };
        let stored = match slot.get(limit).await {
            Ok(Some(stored)) => stored,
            Ok(None) | Err(StorageError::InvalidData | StorageError::LimitExceeded) => {
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let Ok(value) = (self.parse)(&stored.data).await else {
            return Ok(None);
        };
        self.version = postcard::from_bytes(&stored.metadata).ok();
        Ok(Some(value))
    }

    /// Validate and install a local file or a response fetched by policy.
    /// This starts a new update interval and discards prior HTTP validators.
    pub async fn install(&mut self, data: &Blob) -> Result<T> {
        self.replace(data, None).await
    }

    /// Check immediately. A 304 yields `None`. On error keep serving the
    /// previous value. Cancellation may race a cache write.
    pub async fn refresh(&mut self, request: &Remote<'_>) -> Result<Option<T>> {
        self.fetch(request, true).await
    }

    async fn fetch(&mut self, request: &Remote<'_>, conditional: bool) -> Result<Option<T>> {
        let previous = conditional
            .then(|| self.version.as_ref().and_then(|v| v.http.as_ref()))
            .flatten();
        match request.send(previous).await? {
            FetchResponse::NotModified { response, target } => {
                let validators =
                    Validators::from_response(target, &response).merge_previous(previous);
                response.read_body(0).await?;
                self.version = Some(Version {
                    checked: SystemTime::now(),
                    http: validators,
                });
                Ok(None)
            }
            FetchResponse::Body { response, target } => {
                let validators = Validators::from_response(target, &response).into_non_empty();
                let data = Blob::from_response(response, request.limit).await?;
                self.replace(&data, validators).await.map(Some)
            }
        }
    }

    async fn replace(&mut self, data: &Blob, http: Option<Validators>) -> Result<T> {
        let value = (self.parse)(data).await?;
        let version = Version {
            checked: SystemTime::now(),
            http,
        };
        if let Some(slot) = &self.cache {
            let metadata = postcard::to_stdvec(&version)?;
            slot.put(data, metadata).await?;
        }
        self.version = Some(version);
        Ok(value)
    }
}
