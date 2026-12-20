// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{
    Error::{Forbidden, NotFound, Unavailable},
    Result,
    auth::Access,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Mutex;

pub type Hash = [u8; 32];
const READERS: usize = 4;
fn supported(version: i64) -> bool {
    matches!(version, 14 | 15)
}
pub struct Pool {
    readers: Vec<Arc<Mutex<Connection>>>,
    next: AtomicUsize,
    root: PathBuf,
    index: (u64, u64),
}

fn identity(root: &Path) -> std::io::Result<(u64, u64)> {
    let m = fs::metadata(root.join("index.sqlite3"))?;
    Ok((m.dev(), m.ino()))
}

fn check(db: &Connection) -> Result<()> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if !supported(version) || journal != "wal" {
        return Err(Unavailable);
    }
    db.prepare("SELECT o.on_node, o.mime, o.size, o.refs, p.ns, s.branch, m.start, c.shard, c.offset, c.size
        FROM objects o, public_namespaces p, snapshot_objects s, object_chunks m, chunks c LIMIT 0")?;
    Ok(())
}

impl Pool {
    pub fn open(root: PathBuf) -> anyhow::Result<Self> {
        let index = identity(&root)?;
        let mut readers = Vec::new();
        for _ in 0..READERS {
            let db = Connection::open_with_flags(
                root.join("index.sqlite3"),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            db.busy_timeout(Duration::from_secs(2))?;
            db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
            check(&db)
                .map_err(|_| anyhow::anyhow!("expected Kitsunebi schema v14 or v15 in WAL mode"))?;
            readers.push(Arc::new(Mutex::new(db)));
        }
        anyhow::ensure!(
            identity(&root)? == index && root.join("shards").is_dir(),
            "data directory changed or incomplete"
        );
        Ok(Self {
            readers,
            next: AtomicUsize::new(0),
            root,
            index,
        })
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction, &Path) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % READERS;
        let mut db = self.readers[i].clone().lock_owned().await;
        let root = self.root.clone();
        let index = self.index;
        tokio::task::spawn_blocking(move || {
            if identity(&root)? != index {
                return Err(Unavailable);
            }
            let dir = root.join("shards");
            // The writer uses the exclusive lock only when unlinking retired shards.
            // Pin files before the WAL snapshot and directory lock are released.
            let guard = File::open(&dir)?;
            guard.lock_shared()?;
            let tx = db.transaction()?;
            let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if !supported(version) {
                return Err(Unavailable);
            }
            let result = f(&tx, &dir)?;
            tx.commit()?;
            Ok(result)
        })
        .await
        .map_err(|_| Unavailable)?
    }

    pub async fn ready(&self) -> Result<()> {
        self.run(|db, _| check(db)).await
    }
}

pub struct Object {
    pub ns: i64,
    pub hash: Hash,
    pub size: u64,
    pub mime: String,
}
pub fn lookup(db: &Transaction, access: &Access, hash: Hash) -> Result<Object> {
    let ns = match access {
        Access::Public => db
            .query_row(
                "SELECT o.ns FROM objects o JOIN public_namespaces p ON p.ns=o.ns
          WHERE o.hash=?1 AND o.refs>0 ORDER BY o.on_node DESC LIMIT 1",
                [hash],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(NotFound)?,
        Access::Snapshot(ns, branch) => {
            let present = if branch == "*" {
                db.prepare("SELECT 1 FROM snapshot_objects WHERE ns=?1 AND hash=?2")?
                    .exists(params![ns, hash])?
            } else {
                db.prepare("SELECT 1 FROM snapshot_objects WHERE ns=?1 AND branch=?2 AND hash=?3")?
                    .exists(params![ns, branch, hash])?
            };
            if !present {
                return Err(Forbidden);
            }
            *ns
        }
        Access::Download(ns) | Access::Probe(ns) => *ns,
    };
    let (size, mime, local): (i64, String, bool) = db
        .query_row(
            "SELECT size,mime,on_node FROM objects WHERE ns=?1 AND hash=?2",
            params![ns, hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(NotFound)?;
    if !local {
        return Err(if matches!(access, Access::Probe(_)) {
            NotFound
        } else {
            Unavailable
        });
    }
    Ok(Object {
        ns,
        hash,
        size: size.try_into().map_err(|_| Unavailable)?,
        mime,
    })
}

pub struct Chunk {
    file: Option<File>,
    offset: u64,
    len: usize,
    hash: Hash,
    from: usize,
    to: usize,
    shard: u64,
}

// Half-open [start,end). At most eight open descriptors per window.
pub fn plan(
    db: &Transaction,
    dir: Option<&Path>,
    obj: &Object,
    start: u64,
    end: u64,
) -> Result<Vec<Chunk>> {
    let mut statement = db.prepare(
        "SELECT m.start,c.hash,c.shard,c.offset,c.size FROM object_chunks m
        JOIN chunks c ON c.hash=m.chunk
        WHERE m.ns=?1 AND m.object=?2 AND m.start<?4 AND m.start >=
          (SELECT max(start) FROM object_chunks WHERE ns=?1 AND object=?2 AND start<=?3)
        ORDER BY m.start LIMIT 8",
    )?;
    let mut rows = statement.query(params![obj.ns, obj.hash, start as i64, end as i64])?;
    let mut pos = start;
    let mut parts = Vec::new();
    while let Some(row) = rows.next()? {
        let at: u64 = row.get::<_, i64>(0)?.try_into().map_err(|_| Unavailable)?;
        let hash: Hash = row.get(1)?;
        let shard: u64 = row.get::<_, i64>(2)?.try_into().map_err(|_| Unavailable)?;
        let offset: u64 = row.get::<_, i64>(3)?.try_into().map_err(|_| Unavailable)?;
        let len: u64 = row.get::<_, i64>(4)?.try_into().map_err(|_| Unavailable)?;
        if len == 0
            || len > 262144
            || at + len > obj.size
            || at > pos
            || (at != pos && !parts.is_empty())
            || at + len <= pos
        {
            return Err(Unavailable);
        }
        let file = dir
            .map(|path| File::open(path.join(format!("{shard:08}.shard"))))
            .transpose()?;
        let next = (at + len).min(end);
        parts.push(Chunk {
            file,
            offset,
            len: len as usize,
            hash,
            from: (pos - at) as usize,
            to: (next - at) as usize,
            shard,
        });
        pos = next;
    }
    if pos < end && parts.len() != 8 {
        return Err(Unavailable);
    }
    Ok(parts)
}

#[derive(Clone)]
pub enum Backend {
    Local,
    #[cfg(feature = "s3")]
    S3(Arc<crate::s3::Client>),
}

impl Backend {
    pub fn from_env() -> anyhow::Result<Self> {
        let bucket = std::env::var("KITSUNEBI_S3_BUCKET").unwrap_or_default();
        if bucket.is_empty() {
            return Ok(Self::Local);
        }
        #[cfg(feature = "s3")]
        return Ok(Self::S3(Arc::new(crate::s3::Client::from_env(&bucket)?)));
        #[cfg(not(feature = "s3"))]
        anyhow::bail!("S3 requires --features s3")
    }

    pub fn remote(&self) -> bool {
        !matches!(self, Self::Local)
    }
}

pub async fn read(parts: Vec<Chunk>, backend: Backend) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let mut rest = parts.as_slice();
        while let Some(p) = rest.first() {
            let (count, data) = match &backend {
                Backend::Local => {
                    let mut data = vec![0; p.len];
                    p.file
                        .as_ref()
                        .ok_or(Unavailable)?
                        .read_exact_at(&mut data, p.offset)?;
                    (1, data)
                }
                #[cfg(feature = "s3")]
                Backend::S3(client) => {
                    let mut len = p.len;
                    let mut count = 1;
                    for next in &rest[1..] {
                        if next.shard != p.shard || next.offset != p.offset + len as u64 {
                            break;
                        }
                        len += next.len;
                        count += 1;
                    }
                    (count, client.get(p.shard, p.offset, len)?)
                }
            };
            let mut start = 0;
            for part in &rest[..count] {
                let bytes = &data[start..start + part.len];
                if blake3::hash(bytes).as_bytes() != &part.hash {
                    eprintln!(
                        "reader: damaged shard {} at offset {}",
                        part.shard, part.offset
                    );
                    return Err(Unavailable);
                }
                out.extend_from_slice(&bytes[part.from..part.to]);
                start += part.len;
            }
            rest = &rest[count..];
        }
        Ok(out)
    })
    .await
    .map_err(|_| Unavailable)?
}
