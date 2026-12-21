// SPDX-License-Identifier: AGPL-3.0-or-later
#[allow(dead_code)]
mod download;
use download::{Download, Step};
use kitsunebi_http::{Access, Client};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    sync::mpsc,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let base = &args[1];
    let hash = blake3::Hash::from_hex(&args[2]).unwrap();
    let size: u64 = args[3].parse().unwrap();
    let mode = &args[4];
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file");
    let start = Instant::now();
    if mode == "sdk4" {
        let client = sdk_control::Client::new(base).unwrap();
        client
            .blob(*hash.as_bytes(), size, sdk_control::Access::Public)
            .unwrap()
            .download(&dest, |_, _| true)
            .unwrap();
    } else if mode == "sdk" {
        let client = Client::new(base).unwrap();
        client
            .blob(*hash.as_bytes(), size, Access::Public)
            .unwrap()
            .download(&dest, |_, _| true)
            .unwrap();
    } else {
        let lanes: u32 = mode.strip_prefix("lan").unwrap().parse().unwrap();
        let mut file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let mut job = Download::new(hash.as_bytes(), size, None, 0).unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        let url = format!("{base}/v1/public/{hash}/verified");
        let (tx, rx) = mpsc::sync_channel(8);
        let mut ends = vec![u64::MAX; lanes as usize];
        let cancelled: Vec<_> = (0..lanes)
            .map(|_| Arc::new(AtomicBool::new(false)))
            .collect();
        for id in 0..lanes {
            job.add_source(id, 0);
        }
        std::thread::scope(|scope| {
            'events: loop {
                for action in job.poll() {
                    match action {
                        Step::Request { source, start, end } => {
                            ends[source as usize] = u64::MAX;
                            let stop = cancelled[source as usize].clone();
                            stop.store(false, Ordering::Relaxed);
                            let (tx, agent, url) = (tx.clone(), agent.clone(), &url);
                            scope.spawn(move || {
                                let mut response = agent
                                    .get(url.as_str())
                                    .header("Range", format!("bytes={start}-{}", end - 1))
                                    .call()
                                    .unwrap();
                                assert_eq!(response.status(), 200);
                                let mut body = response.body_mut().as_reader();
                                let mut buf = [0; 65536];
                                loop {
                                    let n = if stop.load(Ordering::Relaxed) {
                                        0
                                    } else {
                                        body.read(&mut buf).unwrap()
                                    };
                                    if tx.send((source, buf[..n].to_vec())).is_err() || n == 0 {
                                        break;
                                    }
                                }
                            });
                        }
                        Step::Shorten { source, end } => ends[source as usize] = end,
                        Step::Done => break 'events,
                        Step::GiveUp => panic!("scheduler stopped"),
                    }
                }
                let (id, chunk) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
                let now = start.elapsed().as_millis() as u64;
                if chunk.is_empty() {
                    job.end(id, now);
                } else if !cancelled[id as usize].load(Ordering::Relaxed) {
                    // Like DownloadWorker, persist the entire verified batch before cutting.
                    for piece in job.receive(id, &chunk, now).unwrap() {
                        file.seek(SeekFrom::Start(piece.offset)).unwrap();
                        file.write_all(&piece.data).unwrap();
                        if piece.offset + piece.data.len() as u64 >= ends[id as usize] {
                            cancelled[id as usize].store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
            drop(rx);
        });
        assert_eq!(job.verified_bytes(), size);
        file.persist(&dest).unwrap();
    }
    let elapsed = start.elapsed().as_micros();
    assert_eq!(blake3::hash(&std::fs::read(dest).unwrap()), hash);
    println!("{elapsed}");
}
