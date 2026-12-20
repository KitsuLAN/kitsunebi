// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared with BEAM. The storage index remains strictly read-only.
use rusqlite::{Connection, TransactionBehavior, params};
use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SCHEMA: &str = include_str!("../../lib/kitsunebi/traffic/schema.sql");
const ADD: &str = include_str!("../../lib/kitsunebi/traffic/add.sql");
type Totals = HashMap<(String, i64), i64>;

fn day() -> i64 {
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86400) as i64
}

pub fn public(db: &Connection, hash: [u8; 32]) -> rusqlite::Result<String> {
    let mut stmt = db.prepare_cached(include_str!("../../lib/kitsunebi/traffic/public.sql"))?;
    let mut rows = stmt.query([hash])?;
    let issuer = match rows.next()? {
        Some(row) => row.get(0)?,
        None => String::new(),
    };
    Ok(if rows.next()?.is_none() {
        issuer
    } else {
        String::new()
    })
}

#[derive(Clone)]
pub struct Traffic {
    pub bandwidth: crate::bandwidth::Bandwidth,
    pending: Arc<Mutex<Totals>>,
    wake: mpsc::SyncSender<()>,
}
impl Traffic {
    pub fn start(root: &Path) -> anyhow::Result<(Self, mpsc::Receiver<()>)> {
        let path = env::var_os("KITSUNEBI_TRAFFIC_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.to_owned());
        fs::create_dir_all(&path)?;
        let mut db = Connection::open(path.join("traffic.sqlite3"))?;
        db.execute_batch(SCHEMA)?;
        let (stopped, finished) = mpsc::channel();
        let (wake, rx) = mpsc::sync_channel(1);
        let pending = Arc::new(Mutex::new(Totals::new()));
        let shared = pending.clone();
        thread::Builder::new()
            .name("traffic".into())
            .spawn(move || {
                let mut last = None;
                let mut batch = Totals::new();
                while rx.recv().is_ok() {
                    // Merge frames without queuing a message per buffer during a SQLite lock.
                    thread::sleep(Duration::from_millis(20));
                    std::mem::swap(&mut batch, &mut *shared.lock().unwrap());
                    if batch.is_empty() {
                        continue;
                    }
                    let mut warned = false;
                    loop {
                        let today = day();
                        if save(&mut db, &batch, today, last != Some(today)).is_ok() {
                            last = Some(today);
                            batch.clear();
                            break;
                        }
                        if !warned {
                            eprintln!("reader: traffic counter write failed, retrying");
                            warned = true;
                        }
                        thread::sleep(Duration::from_secs(1));
                    }
                }
                let _ = stopped.send(());
            })?;
        let bandwidth = crate::bandwidth::Bandwidth::open(&path.join("traffic.sqlite3"))?;
        Ok((
            Self {
                pending,
                wake,
                bandwidth,
            },
            finished,
        ))
    }

    pub fn sent(&self, issuer: &str, bytes: usize) {
        if bytes == 0 {
            return;
        }
        *self
            .pending
            .lock()
            .unwrap()
            .entry((issuer.to_owned(), day()))
            .or_default() += bytes as i64;
        let _ = self.wake.try_send(());
    }
}

fn save(db: &mut Connection, batch: &Totals, today: i64, prune: bool) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut add = tx.prepare_cached(ADD)?;
        for ((issuer, date), bytes) in batch {
            add.execute(params![issuer, date, 0, bytes])?;
        }
    }
    if prune {
        tx.execute("DELETE FROM traffic WHERE day>=0 AND day<?1", [today - 89])?;
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn totals_survive_daily_cleanup() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute(ADD, params!["a", 10, 2, 4]).unwrap();
        let data = HashMap::from([(("a".into(), 11), 5), (("a".into(), 100), 7)]);
        save(&mut db, &data, 100, true).unwrap();
        let mut stmt = db
            .prepare("SELECT day,incoming,outgoing FROM traffic ORDER BY day")
            .unwrap();
        let rows: Vec<(i64, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [(-1, 2, 16), (11, 0, 5), (100, 0, 7)]);
    }
}
