// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline experiment on trusted local inputs. No production storage writes.
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{FileExt, MetadataExt},
    time::Instant,
};
use zstd::bulk::{Compressor, Decompressor};

struct Object {
    data: Vec<u8>,
    parts: Vec<(usize, usize)>,
}
struct Block {
    bytes: Vec<u8>,
    hash: blake3::Hash,
}
struct Encoded {
    bytes: Vec<u8>,
    codec: u8,
}

fn split(files: Vec<Vec<u8>>) -> (Vec<Object>, Vec<Block>) {
    let mut ids = HashMap::new();
    let mut blocks = Vec::new();
    let mut objects = Vec::new();
    for data in files {
        let mut parts = Vec::new();
        for c in fastcdc::v2020::FastCDC::new(&data, 16384, 65536, 262144) {
            let raw = &data[c.offset..c.offset + c.length];
            let hash = blake3::hash(raw);
            let id = *ids.entry(hash).or_insert_with(|| {
                blocks.push(Block {
                    bytes: raw.to_vec(),
                    hash,
                });
                blocks.len() - 1
            });
            parts.push((c.offset, id));
        }
        objects.push(Object { data, parts });
    }
    (objects, blocks)
}

fn encode(raw: &[u8], codec: u8, z: &mut Compressor) -> Encoded {
    let bytes = match codec {
        0 => Vec::new(),
        1 => z.compress(raw).unwrap(),
        2 => lz4_flex::block::compress(raw),
        _ => unreachable!(),
    };
    if codec == 0 || bytes.len() >= raw.len() {
        Encoded {
            bytes: raw.to_vec(),
            codec: 0,
        }
    } else {
        Encoded { bytes, codec }
    }
}

fn verified(bytes: Vec<u8>, codec: u8, b: &Block, z: &mut Decompressor) -> Option<Vec<u8>> {
    let n = b.bytes.len();
    let data = match codec {
        0 => bytes,
        1 => z.decompress(&bytes, n).ok()?,
        2 => lz4_flex::block::decompress(&bytes, n).ok()?,
        _ => return None,
    };
    (data.len() == n && blake3::hash(&data) == b.hash).then_some(data)
}

fn cpu_us() -> i64 {
    // SAFETY: getrusage writes a complete rusage on success.
    let mut r = std::mem::MaybeUninit::uninit();
    let r = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, r.as_mut_ptr()), 0);
        r.assume_init()
    };
    let us = |t: libc::timeval| t.tv_sec * 1_000_000 + i64::from(t.tv_usec);
    us(r.ru_utime) + us(r.ru_stime)
}

// Stream the unique chunks over one local TCP connection with experiment-only framing.
fn transfer(encoded: &[Encoded], blocks: &[Block]) -> (usize, u128) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut rx = std::io::BufReader::new(listener.accept().unwrap().0);
    let start = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut out = std::io::BufWriter::new(tx);
            for b in encoded {
                out.write_all(&[b.codec]).unwrap();
                out.write_all(&(b.bytes.len() as u32).to_le_bytes())
                    .unwrap();
                out.write_all(&b.bytes).unwrap();
            }
            out.flush().unwrap();
        });
        let mut z = Decompressor::new().unwrap();
        let mut wire = 0;
        for b in blocks {
            let mut header = [0; 5];
            rx.read_exact(&mut header).unwrap();
            let n = u32::from_le_bytes(header[1..].try_into().unwrap()) as usize;
            assert!(n <= b.bytes.len());
            let mut bytes = vec![0; n];
            rx.read_exact(&mut bytes).unwrap();
            assert!(verified(bytes, header[0], b, &mut z).is_some());
            wire += 5 + n;
        }
        (wire, start.elapsed().as_micros())
    })
}

fn layout(encoded: &[Encoded], align: u64) -> (File, Vec<u64>) {
    let f = tempfile::tempfile().unwrap();
    let mut offsets = Vec::new();
    let mut pos = 0u64;
    for b in encoded {
        pos = pos.div_ceil(align) * align;
        offsets.push(pos);
        f.write_all_at(&b.bytes, pos).unwrap();
        pos += b.bytes.len() as u64;
    }
    f.sync_all().unwrap();
    (f, offsets)
}
fn run(group: &str, objects: &[Object], blocks: &[Block], codec: u8, round: usize) {
    let mut z = Compressor::new(3).unwrap();
    let start = cpu_us();
    let encoded: Vec<_> = blocks
        .iter()
        .map(|b| encode(&b.bytes, codec, &mut z))
        .collect();
    let encode_us = cpu_us() - start;
    let mut d = Decompressor::new().unwrap();
    let start = cpu_us();
    for (b, e) in blocks.iter().zip(&encoded) {
        assert!(verified(e.bytes.clone(), e.codec, b, &mut d).is_some());
    }
    let verify_us = cpu_us() - start;
    let (wire, tcp_us) = transfer(&encoded, blocks);
    for align in [4096, 1] {
        let (file, offsets) = layout(&encoded, align);
        let mut seed = 741_u64;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((seed >> 16) as usize) % n
        };
        let mut samples = Vec::new();
        let (mut read, mut requested) = (0, 0);
        for _ in 0..2000 {
            let obj = &objects[random(objects.len())];
            let len = obj.data.len().min(16384);
            let from = random(obj.data.len() - len + 1);
            let end = from + len;
            requested += len;
            let start = Instant::now();
            let mut result = Vec::with_capacity(len);
            let first = obj.parts.partition_point(|&(pos, _)| pos <= from) - 1;
            for &(pos, id) in &obj.parts[first..] {
                if pos >= end {
                    break;
                }
                let e = &encoded[id];
                let mut buf = vec![0; e.bytes.len()];
                file.read_exact_at(&mut buf, offsets[id]).unwrap();
                read += buf.len();
                let raw = verified(buf, e.codec, &blocks[id], &mut d).unwrap();
                result.extend_from_slice(&raw[from.saturating_sub(pos)..raw.len().min(end - pos)]);
            }
            samples.push(start.elapsed().as_nanos());
            assert_eq!(result, obj.data[from..end]);
        }
        samples.sort_unstable();
        let meta = file.metadata().unwrap();
        println!(
            "{}",
            json!({"group":group,"round":round,"codec":(["raw","zstd3","lz4"][codec as usize]),
            "files":objects.len(),"chunks":blocks.len(),"compressed":encoded.iter().filter(|e|e.codec!=0).count(),
            "unique_bytes":blocks.iter().map(|b|b.bytes.len()).sum::<usize>(),
            "alignment":align,"disk_bytes":meta.blocks()*512,"length":meta.len(),
            "wire_bytes":wire,"tcp_us":tcp_us,"encode_cpu_us":encode_us,"verify_cpu_us":verify_us,
            "requested":requested,"pread_bytes":read,"p50_ns":samples[999],"p99_ns":samples[1979]})
        );
    }
}

fn main() {
    let mut input = std::io::stdin().lock();
    let mut groups = BTreeMap::<String, Vec<Vec<u8>>>::new();
    loop {
        let mut line = String::new();
        if input.read_line(&mut line).unwrap() == 0 {
            break;
        }
        let (group, len) = line.trim().split_once(' ').unwrap();
        let mut data = vec![0; len.parse().unwrap()];
        input.read_exact(&mut data).unwrap();
        groups.entry(group.into()).or_default().push(data);
    }
    assert!(!groups.is_empty());
    for (name, files) in groups {
        let (objects, blocks) = split(files);
        for round in 0..3 {
            for i in 0..3 {
                run(&name, &objects, &blocks, ((i + round) % 3) as u8, round)
            }
        }
    }
}

#[test]
fn detects_corruption_and_keeps_raw_when_smaller() {
    let mut z = Compressor::new(3).unwrap();
    let mut d = Decompressor::new().unwrap();
    let bytes = vec![42; 65536];
    let b = Block {
        hash: blake3::hash(&bytes),
        bytes,
    };
    for codec in 0..3 {
        assert_eq!(encode(b"a", codec, &mut z).codec, 0);
        let mut e = encode(&b.bytes, codec, &mut z);
        assert_eq!(e.codec, codec);
        assert_eq!(
            verified(e.bytes.clone(), codec, &b, &mut d).unwrap(),
            b.bytes
        );
        e.bytes[0] ^= 255;
        assert!(verified(e.bytes, codec, &b, &mut d).is_none());
    }
}
