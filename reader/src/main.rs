// SPDX-License-Identifier: AGPL-3.0-or-later
mod auth;
mod bandwidth;
#[cfg(feature = "s3")]
mod s3;
mod storage;
mod traffic;

use auth::{Access, Trust};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::{env, path::PathBuf, sync::Arc};
use storage::{Object, Pool};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};

struct App {
    pool: Pool,
    traffic: traffic::Traffic,
    backend: storage::Backend,
    trust: Trust,
    origins: Vec<String>,
    slots: Arc<Semaphore>,
}

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
enum Error {
    Invalid,
    Expired,
    Forbidden,
    NotFound,
    Unavailable,
    #[cfg(feature = "s3")]
    MissingShard,
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Unavailable
    }
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Invalid => (StatusCode::UNAUTHORIZED, "passport_invalid"),
            Self::Expired => (StatusCode::UNAUTHORIZED, "passport_expired"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "passport_forbidden"),
            Self::NotFound => return StatusCode::NOT_FOUND.into_response(),
            #[cfg(feature = "s3")]
            Self::MissingShard => return Self::Unavailable.into_response(),
            Self::Unavailable => {
                return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "2")]).into_response();
            }
        };
        (
            status,
            [
                ("kitsunebi-error", code),
                ("content-type", "application/json; charset=utf-8"),
            ],
            format!("{{\"error\":\"{code}\"}}"),
        )
            .into_response()
    }
}

#[derive(Debug, PartialEq)]
enum Range {
    Full,
    Part(u64, u64),
    Unsatisfiable,
    Unchanged,
}
use Range::*;
fn select(headers: &HeaderMap, tag: &str, size: u64) -> Range {
    if headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .any(|h| h == tag)
    {
        return Unchanged;
    }
    let mut ranges = headers.get_all(header::RANGE).iter();
    let Some(spec) = ranges
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("bytes="))
    else {
        return Full;
    };
    if ranges.next().is_some() {
        return Full;
    }
    let Some((a, b)) = spec.split_once('-') else {
        return Unsatisfiable;
    };
    if size == 0 {
        return Unsatisfiable;
    }
    if a.is_empty() {
        return match b.parse::<u64>() {
            Ok(n) if n > 0 => Part(size.saturating_sub(n), size),
            _ => Unsatisfiable,
        };
    }
    let Ok(start) = a.parse::<u64>() else {
        return Unsatisfiable;
    };
    if start >= size {
        return Unsatisfiable;
    }
    if b.is_empty() {
        return Part(start, size);
    }
    match b.parse::<u64>() {
        Ok(last) if last >= start => Part(start, last.saturating_add(1).min(size)),
        _ => Unsatisfiable,
    }
}
fn disposition(mime: &str) -> &'static str {
    if matches!(
        mime,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "video/mp4"
            | "video/webm"
            | "video/quicktime"
    ) || mime.starts_with("audio/")
        || mime.starts_with("text/plain")
    {
        "inline"
    } else {
        "attachment"
    }
}

async fn window(
    app: &App,
    obj: &Arc<Object>,
    pos: u64,
    end: u64,
    first: Option<Vec<storage::Chunk>>,
) -> Result<Vec<u8>> {
    let plan = || {
        let current = obj.clone();
        let remote = app.backend.remote();
        app.pool
            .run(move |tx, dir| storage::plan(tx, (!remote).then_some(dir), &current, pos, end))
    };
    let parts = match first {
        Some(parts) => parts,
        None => plan().await?,
    };
    let result = storage::read(parts, app.backend.clone()).await;
    // A retired generation may have been deleted after COMMIT.
    #[cfg(feature = "s3")]
    if matches!(result, Err(Error::MissingShard)) {
        return storage::read(plan().await?, app.backend.clone()).await;
    }
    result
}

async fn stream(
    app: Arc<App>,
    obj: Arc<Object>,
    mut pos: u64,
    end: u64,
    first: Vec<storage::Chunk>,
    permit: OwnedSemaphorePermit,
    issuer: String,
) -> Result<Body> {
    let data = window(&app, &obj, pos, end, Some(first)).await?;
    let meter = app.traffic.clone();
    let (tx, rx) = mpsc::channel(1);
    let key: Arc<str> = Arc::from(issuer.as_str());
    tokio::spawn(async move {
        let mut bytes = data;
        loop {
            pos += bytes.len() as u64;
            if app
                .traffic
                .bandwidth
                .send(&tx, &key, bytes.into())
                .await
                .is_err()
            {
                let _ = tx
                    .send(Err(std::io::Error::other("bandwidth unavailable")))
                    .await;
                return;
            }
            if tx.is_closed() || pos == end {
                return;
            }
            let next = window(&app, &obj, pos, end, None).await;
            match next {
                Ok(data) => bytes = data,
                Err(_) => {
                    let _ = tx
                        .send(Err(std::io::Error::other("shard read failed")))
                        .await;
                    return;
                }
            }
        }
    });
    // Retain the slot even when a slow client leaves the last buffer queued.
    Ok(Body::from_stream(ReceiverStream::new(rx).map(
        move |next| {
            let _keep_alive = &permit;
            // Count only frames pulled by HTTP, not prefetched storage windows.
            if let Ok(ref bytes) = next {
                meter.sent(&issuer, bytes.len());
            }
            next
        },
    )))
}

async fn serve(
    app: Arc<App>,
    ns: Option<String>,
    hex: String,
    head: bool,
    headers: HeaderMap,
    query: String,
) -> Result<Response> {
    let hash = auth::hash(&hex).ok_or(Error::NotFound)?;
    let permit = app
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Unavailable)?;
    let tag = format!("\"{hex}\"");
    let state = app.clone();
    // Check credentials before taking the shared directory lock.
    let ((access, issuer), headers) = tokio::task::spawn_blocking(move || {
        let issuers = state.trust.issuers()?;
        let access = auth::authorize(ns.as_deref(), &hex, head, &headers, &query, &issuers)?;
        Ok::<_, Error>((access, headers))
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    let remote = app.backend.remote();
    let (access, obj, range, parts, issuer) = app
        .pool
        .run(move |db, dir| {
            let dir = (!remote).then_some(dir);
            let obj = storage::lookup(db, &access, hash)?;
            let range = select(&headers, &tag, obj.size);
            let parts = match range {
                _ if head || obj.size == 0 => vec![],
                Full => storage::plan(db, dir, &obj, 0, obj.size)?,
                Part(a, b) => storage::plan(db, dir, &obj, a, b)?,
                _ => vec![],
            };
            let issuer = if matches!(access, Access::Public) && !parts.is_empty() {
                traffic::public(db, hash)?
            } else {
                issuer
            };
            Ok((access, obj, range, parts, issuer))
        })
        .await?;
    let cache = match access {
        Access::Public => "public, max-age=31536000, immutable",
        Access::Snapshot(..) => "private, no-store",
        Access::Download(_) => "private, max-age=31536000, immutable",
        Access::Probe(_) => return Ok(StatusCode::NO_CONTENT.into_response()),
    };
    let mut builder = Response::builder()
        .header("accept-ranges", "bytes")
        .header("etag", format!("\"{}\"", hex::encode(hash)))
        .header("cache-control", cache)
        .header("content-type", &obj.mime)
        .header("content-disposition", disposition(&obj.mime));
    let (start, end) = match range {
        Unchanged => {
            return builder
                .status(304)
                .body(Body::empty())
                .map_err(|_| Error::Unavailable);
        }
        Unsatisfiable => {
            return builder
                .status(416)
                .header("content-range", format!("bytes */{}", obj.size))
                .body(Body::empty())
                .map_err(|_| Error::Unavailable);
        }
        Full => (0, obj.size),
        Part(a, b) => {
            builder = builder
                .status(206)
                .header("content-range", format!("bytes {a}-{}/{}", b - 1, obj.size));
            (a, b)
        }
    };
    let body = if head || end == 0 {
        Body::empty()
    } else {
        stream(app, Arc::new(obj), start, end, parts, permit, issuer).await?
    };
    builder
        .header("content-length", end - start)
        .body(body)
        .map_err(|_| Error::Unavailable)
}

async fn download(
    State(app): State<Arc<App>>,
    Path(mut path): Path<std::collections::HashMap<String, String>>,
    uri: Uri,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let ns = path.remove("ns");
    let public = ns.is_none();
    let origin = headers.get("origin").cloned();
    let mut response = if method == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        serve(
            app.clone(),
            ns,
            path.remove("hex").unwrap(),
            method == Method::HEAD,
            headers,
            uri.query().unwrap_or("").into(),
        )
        .await
        .into_response()
    };
    let h = response.headers_mut();
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert(
        "content-security-policy",
        "default-src 'none'; sandbox".parse().unwrap(),
    );
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert(
        "cross-origin-resource-policy",
        "cross-origin".parse().unwrap(),
    );
    if !h.contains_key("cache-control") {
        h.insert("cache-control", "no-store".parse().unwrap());
    }
    if public {
        h.insert("access-control-allow-origin", "*".parse().unwrap());
        h.insert("access-control-allow-headers", "range".parse().unwrap());
    } else {
        h.insert("vary", "origin".parse().unwrap());
        if let Some(origin) = origin.filter(|o| app.origins.iter().any(|v| o == v.as_str())) {
            h.insert("access-control-allow-origin", origin);
            h.insert(
                "access-control-allow-headers",
                "authorization, kitsunebi-passport, range, content-type"
                    .parse()
                    .unwrap(),
            );
        }
    }
    if h.contains_key("access-control-allow-origin") {
        h.insert(
            "access-control-allow-methods",
            "GET, HEAD, OPTIONS".parse().unwrap(),
        );
        h.insert(
            "access-control-expose-headers",
            "content-length, content-range, kitsunebi-error, etag, retry-after"
                .parse()
                .unwrap(),
        );
        h.insert("access-control-max-age", "600".parse().unwrap());
    }
    response
}

async fn ready(State(app): State<Arc<App>>) -> Result<&'static str> {
    app.pool.ready().await?;
    tokio::task::spawn_blocking(move || app.trust.issuers())
        .await
        .map_err(|_| Error::Unavailable)??;
    Ok("ok")
}

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let backend = storage::Backend::from_env()?;
    let root = PathBuf::from(env::var_os("KITSUNEBI_DATA_DIR").unwrap_or_else(|| "data".into()));
    let pool = Pool::open(root.clone())?;
    let (traffic, finished) = traffic::Traffic::start(&root)?;
    let app = Arc::new(App {
        pool,
        traffic,
        backend,
        trust: Trust::from_env(),
        origins: auth::list("KITSUNEBI_CORS_ORIGINS"),
        slots: Arc::new(Semaphore::new(24)),
    });
    let router = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/ready", get(ready))
        .route("/v1/public/{hex}", get(download).options(download))
        .route("/v1/ns/{ns}/blob/{hex}", get(download).options(download))
        .with_state(app);
    let bind = env::var("KITSUNEBI_READER_LISTEN").unwrap_or_else(|_| "127.0.0.1:4201".into());
    let listener = tokio::net::TcpListener::bind(bind.parse::<std::net::SocketAddr>()?).await?;
    println!("kitsunebi-reader {}", listener.local_addr()?);
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _=term.recv()=>{},
                _=interrupt.recv()=>{},
            }
        })
        .await?;
    // The last HTTP stream releases its sender after handing off the final frame.
    finished
        .recv_timeout(std::time::Duration::from_secs(5))
        .map_err(|_| anyhow::anyhow!("traffic counters did not drain"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_are_half_open_and_clamped() {
        for (spec, expected) in [
            ("bytes=0-0", Part(0, 1)),
            ("bytes=2-", Part(2, 5)),
            ("bytes=-2", Part(3, 5)),
            ("bytes=-12", Part(0, 5)),
            ("bytes=3-99", Part(3, 5)),
            ("bytes=4-1", Unsatisfiable),
            ("bytes=-0", Unsatisfiable),
            ("bytes=1-2,3-4", Unsatisfiable),
            ("bytes=5-", Unsatisfiable),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, spec.parse().unwrap());
            assert_eq!(select(&headers, "tag", 5), expected);
            assert_eq!(select(&headers, "tag", 0), Unsatisfiable);
            headers.insert(header::IF_NONE_MATCH, "tag".parse().unwrap());
            assert_eq!(select(&headers, "tag", 0), Unchanged);
        }
    }
    #[test]
    fn no_inline_active_content() {
        for mime in [
            "text/html",
            "application/javascript",
            "image/svg+xml",
            "application/octet-stream",
        ] {
            assert_eq!(disposition(mime), "attachment");
        }
    }
}
