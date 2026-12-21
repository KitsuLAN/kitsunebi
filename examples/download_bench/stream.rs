// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_http::{Access, Client, DownloadBlock};
use std::time::Instant;

fn peak_kib() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the provided rusage on success.
    let rss = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
        usage.assume_init().ru_maxrss as u64
    };
    if cfg!(target_os = "macos") {
        rss / 1024
    } else {
        rss
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let hash = blake3::Hash::from_hex(&args[2]).unwrap();
    let size: u64 = args[3].parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file");
    let mut first = None;
    let start = Instant::now();
    let progress = |done: u64, _: u64| {
        if done > 0 && first.is_none() {
            first = Some(start.elapsed().as_micros());
        }
        true
    };
    match args[4].as_str() {
        "sdk4" => sdk_control::Client::new(&args[1])
            .unwrap()
            .blob(*hash.as_bytes(), size, sdk_control::Access::Public)
            .unwrap()
            .download(&dest, progress)
            .unwrap(),
        mode => {
            let client = Client::new(&args[1]).unwrap();
            let blob = client.blob(*hash.as_bytes(), size, Access::Public).unwrap();
            match mode {
                "sdk" => blob.download(&dest, progress),
                "stream1" => blob.download_streaming(&dest, DownloadBlock::MiB1, progress),
                "stream4" => blob.download_streaming(&dest, DownloadBlock::MiB4, progress),
                _ => panic!("unknown mode"),
            }
            .unwrap();
        }
    }
    let elapsed = start.elapsed().as_micros();
    let peak = peak_kib();
    assert_eq!(blake3::hash(&std::fs::read(dest).unwrap()), hash);
    println!("{elapsed},{},{peak}", first.unwrap());
}
