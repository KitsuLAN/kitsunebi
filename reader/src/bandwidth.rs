// SPDX-License-Identifier: AGPL-3.0-or-later
use rusqlite::{Connection, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

const GRANT: &str = include_str!("../../lib/kitsunebi/traffic/grant.sql");

#[derive(Clone)]
pub struct Bandwidth(Arc<Mutex<Connection>>);

impl Bandwidth {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA busy_timeout=2000; PRAGMA synchronous=NORMAL")?;
        Ok(Self(Arc::new(Mutex::new(db))))
    }

    fn reserve(&self, issuer: &str, size: usize) -> anyhow::Result<usize> {
        let db = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("bandwidth lock"))?;
        let limited: bool = db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM bandwidth
              WHERE issuer IN ('*',?1) AND outgoing IS NOT NULL)",
            )?
            .query_row([issuer], |r| r.get(0))?;
        if !limited {
            return Ok(size);
        }

        let n = db.prepare_cached(GRANT)?.query_row(
            params![issuer, "out", rusqlite::types::Null, size as i64],
            |r| r.get::<_, i64>(0),
        )?;
        Ok(n.try_into()?)
    }

    pub async fn send(
        &self,
        tx: &mpsc::Sender<std::io::Result<axum::body::Bytes>>,
        issuer: &Arc<str>,
        mut bytes: axum::body::Bytes,
    ) -> anyhow::Result<()> {
        while !bytes.is_empty() {
            // Acquire channel capacity before reserving bandwidth for this frame.
            let permit = tx.reserve().await?;
            let n = loop {
                if tx.is_closed() {
                    return Ok(());
                }
                let db = self.clone();
                let key = issuer.clone();
                let size = bytes.len();
                let n = tokio::task::spawn_blocking(move || db.reserve(&key, size)).await??;
                if n > 0 {
                    break n;
                }
                let ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                tokio::time::sleep(Duration::from_millis(50 - ms % 50)).await;
            };
            permit.send(Ok(bytes.split_to(n)));
        }
        Ok(())
    }
}
