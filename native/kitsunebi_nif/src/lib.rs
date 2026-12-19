// SPDX-License-Identifier: AGPL-3.0-or-later
//! Горячие пути Kitsunebi на Rust (Р207): BLAKE3 файла и кусков, нарезка FastCDC, дерево BLAKE3 для
//! проверяемой раздачи (Р301). Всё остальное — на BEAM. Долгие вызовы — на «грязных» планировщиках.

use rustler::{Binary, Env, NewBinary, ResourceArc};
use std::sync::Mutex;

#[rustler::nif]
fn core_version() -> &'static str {
    kitsunebi_core::VERSION
}

mod page;
mod torrent;

use kitsunebi_core::{size, tree};

/// Кусок хранения — FastCDC от 16 до 256 КиБ, в среднем 64 КиБ (Р208).
const CHUNK_MIN: usize = 16 * 1024;
const CHUNK_AVG: usize = 64 * 1024;
const CHUNK_MAX: usize = 256 * 1024;

/// Разбираем тот же манифест, что клиент. Подтверждаем адрес самих байтов.
#[rustler::nif(schedule = "DirtyCpu")]
fn manifest_graph<'a>(env: Env<'a>, root: Binary, data: Binary) -> rustler::Term<'a> {
    use rustler::Encoder;
    if blake3::hash(data.as_slice()).as_bytes() != root.as_slice() {
        return rustler::types::atom::error().encode(env);
    }
    let Ok(doc) = kitsunebi_core::release::Manifest::parse(data.as_slice()) else {
        return rustler::types::atom::error().encode(env);
    };
    let files: Vec<_> = doc
        .files
        .iter()
        .map(|f| (to_binary(env, &f.blake3), f.size))
        .collect();
    let children: Vec<_> = doc.includes.iter().map(|h| to_binary(env, h)).collect();
    (rustler::types::atom::ok(), files, children).encode(env)
}

/// Потоковый BLAKE3: файл хешируется по мере прихода байтов.
pub struct HasherResource(Mutex<blake3::Hasher>);

#[rustler::resource_impl]
impl rustler::Resource for HasherResource {}

fn to_binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    let mut out = NewBinary::new(env, bytes.len());
    out.as_mut_slice().copy_from_slice(bytes);
    out.into()
}

#[rustler::nif]
fn blake3_new() -> ResourceArc<HasherResource> {
    ResourceArc::new(HasherResource(Mutex::new(blake3::Hasher::new())))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn blake3_update(hasher: ResourceArc<HasherResource>, data: Binary) -> rustler::Atom {
    hasher.0.lock().expect("hasher poisoned").update(data.as_slice());
    rustler::types::atom::ok()
}

#[rustler::nif]
fn blake3_finalize<'a>(env: Env<'a>, hasher: ResourceArc<HasherResource>) -> Binary<'a> {
    let digest = hasher.0.lock().expect("hasher poisoned").finalize();
    to_binary(env, digest.as_bytes())
}

/// BLAKE3 целиком — для кусков и коротких данных.
#[rustler::nif(schedule = "DirtyCpu")]
fn blake3_hash<'a>(env: Env<'a>, data: Binary) -> Binary<'a> {
    to_binary(env, blake3::hash(data.as_slice()).as_bytes())
}

/// Границы кусков в буфере: длины кусков по порядку. Пока поток не кончился (`last == false`),
/// последний кусок не отдаётся — его конец может быть просто концом буфера; его байты придут
/// снова в начале следующего буфера. Решение о границе FastCDC зависит только от байтов до неё,
/// поэтому границы внутри буфера те же, что на целом потоке.
#[rustler::nif(schedule = "DirtyCpu")]
fn fastcdc_cut(data: Binary, last: bool) -> Vec<u32> {
    let bytes = data.as_slice();
    let chunks: Vec<u32> = fastcdc::v2020::FastCDC::new(bytes, CHUNK_MIN, CHUNK_AVG, CHUNK_MAX)
        .map(|chunk| chunk.length as u32)
        .collect();
    if last || chunks.is_empty() {
        return chunks;
    }
    let mut chunks = chunks;
    // Последний кусок кончился на конце буфера и короче предела — он неполный.
    let tail = *chunks.last().unwrap();
    let consumed: usize = chunks.iter().map(|&len| len as usize).sum();
    if consumed == bytes.len() && (tail as usize) < CHUNK_MAX {
        chunks.pop();
    }
    chunks
}

/// Заглушка картинки — ThumbHash (около 25 байтов) по RGBA не больше 100×100.
#[rustler::nif(schedule = "DirtyCpu")]
fn thumbhash<'a>(env: Env<'a>, width: usize, height: usize, rgba: Binary) -> Binary<'a> {
    to_binary(env, &thumbhash::rgba_to_thumb_hash(width, height, rgba.as_slice()))
}

rustler::atoms! {
    parent,
    leaf,
}

/// Строитель дерева BLAKE3 файла (Р301): адрес и дерево одним проходом.
pub struct TreeResource(Mutex<Option<tree::TreeBuilder>>);

#[rustler::resource_impl]
impl rustler::Resource for TreeResource {}

#[rustler::nif]
fn tree_new() -> ResourceArc<TreeResource> {
    ResourceArc::new(TreeResource(Mutex::new(Some(tree::TreeBuilder::new()))))
}

/// Подать байты; ответ — пары узлов дерева, закрывшихся за этот вызов.
#[rustler::nif(schedule = "DirtyCpu")]
fn tree_update<'a>(env: Env<'a>, builder: ResourceArc<TreeResource>, data: Binary) -> Binary<'a> {
    let pairs = builder
        .0
        .lock()
        .expect("строитель отравлен")
        .as_mut()
        .expect("строитель уже закрыт")
        .update(data.as_slice());
    to_binary(env, &pairs)
}

/// `{корень, пары}`: BLAKE3 файла и пары правого края дерева. Строитель после этого пуст.
#[rustler::nif(schedule = "DirtyCpu")]
fn tree_finish<'a>(env: Env<'a>, builder: ResourceArc<TreeResource>) -> (Binary<'a>, Binary<'a>) {
    let (root, pairs) = builder
        .0
        .lock()
        .expect("строитель отравлен")
        .take()
        .expect("строитель уже закрыт")
        .finish();
    (to_binary(env, &root), to_binary(env, &pairs))
}

/// План ответа на запрос байтов `start..end` файла размера `size`: `{первый, конец, шаги}`, где
/// шаг — `{:parent, смещение в дереве}` или `{:leaf, начало, длина}`.
#[rustler::nif]
fn tree_plan<'a>(env: Env<'a>, size: u64, start: u64, end: u64) -> (u64, u64, Vec<rustler::Term<'a>>) {
    use rustler::Encoder;
    let (first, last, steps) = tree::plan(size, start, end);
    let steps = steps
        .into_iter()
        .map(|step| match step {
            tree::Step::Parent(at) => (parent(), at).encode(env),
            tree::Step::Leaf(from, len) => (leaf(), from, len as u64).encode(env),
        })
        .collect();
    (first, last, steps)
}

/// Проверить ответ на запрос байтов `start..end` по корню: `{:ok, данные групп}` или
/// `{:error, причина}`.
#[rustler::nif(schedule = "DirtyCpu")]
fn tree_decode<'a>(
    env: Env<'a>,
    root: Binary,
    size: u64,
    start: u64,
    end: u64,
    encoded: Binary,
) -> rustler::Term<'a> {
    use rustler::Encoder;
    let Ok(root) = <[u8; 32]>::try_from(root.as_slice()) else {
        return (rustler::types::atom::error(), "корень — не 32 байта").encode(env);
    };
    match tree::decode(root, size, start, end, encoded.as_slice()) {
        Ok(data) => (rustler::types::atom::ok(), to_binary(env, &data)).encode(env),
        Err(reason) => (rustler::types::atom::error(), reason).encode(env),
    }
}

/// Доказательство размера (Р303) из ответа `…/verified` на последнюю группу файла:
/// `{:ok, доказательство}` или `{:error, причина}`.
#[rustler::nif(schedule = "DirtyCpu")]
fn size_proof<'a>(env: Env<'a>, root: Binary, size: u64, answer: Binary) -> rustler::Term<'a> {
    use rustler::Encoder;
    let Ok(root) = <[u8; 32]>::try_from(root.as_slice()) else {
        return (rustler::types::atom::error(), "корень — не 32 байта").encode(env);
    };
    match size::proof_from_answer(root, size, answer.as_slice()) {
        Ok(proof) => (rustler::types::atom::ok(), to_binary(env, &proof)).encode(env),
        Err(reason) => (rustler::types::atom::error(), reason).encode(env),
    }
}

/// Доказывает ли `proof`, что файл с адресом `root` длиной ровно `size` байтов.
#[rustler::nif]
fn size_verify(root: Binary, size: u64, proof: Binary) -> bool {
    <[u8; 32]>::try_from(root.as_slice())
        .map(|root| size::verify(root, size, proof.as_slice()))
        .unwrap_or(false)
}

/// Хеши торрента файла (Ш6б): v1, v2 и v3 одним проходом.
pub struct TorrentResource(Mutex<Option<torrent::TorrentHasher>>);

#[rustler::resource_impl]
impl rustler::Resource for TorrentResource {}

#[rustler::nif]
fn torrent_new(piece_length: usize) -> ResourceArc<TorrentResource> {
    ResourceArc::new(TorrentResource(Mutex::new(Some(torrent::TorrentHasher::new(piece_length)))))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn torrent_update(hasher: ResourceArc<TorrentResource>, data: Binary) -> rustler::Atom {
    if let Some(h) = hasher.0.lock().unwrap().as_mut() {
        h.update(data.as_slice());
    }
    rustler::types::atom::ok()
}

/// `{v1, v3, layer, root}`: SHA-1 кусков, SHA2-256 кусков, слой кусков v2 (пусто — файл в один
/// кусок) и корень дерева v2. Хешер после этого пуст.
#[rustler::nif(schedule = "DirtyCpu")]
fn torrent_finish<'a>(
    env: Env<'a>,
    hasher: ResourceArc<TorrentResource>,
) -> (Binary<'a>, Binary<'a>, Binary<'a>, Binary<'a>) {
    let hashes = hasher.0.lock().unwrap().take().expect("хешер торрента уже закрыт").finish();
    (
        to_binary(env, &hashes.v1),
        to_binary(env, &hashes.v3),
        to_binary(env, &hashes.layer),
        to_binary(env, &hashes.root),
    )
}

/// `info_pow` v3: 40 байтов — SHA3-256 и nonce.
#[rustler::nif(schedule = "DirtyCpu")]
fn torrent_info_pow<'a>(env: Env<'a>, info_with_zero_pow: Binary, difficulty: u32) -> Binary<'a> {
    to_binary(env, &torrent::info_pow(info_with_zero_pow.as_slice(), difficulty))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn torrent_info_pow_valid(info_with_zero_pow: Binary, difficulty: u32, value: Binary) -> bool {
    torrent::info_pow_valid(info_with_zero_pow.as_slice(), difficulty, value.as_slice())
}

#[rustler::nif(schedule = "DirtyCpu")]
fn sha1<'a>(env: Env<'a>, data: Binary) -> Binary<'a> {
    to_binary(env, &torrent::sha1(data.as_slice()))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn sha256<'a>(env: Env<'a>, data: Binary) -> Binary<'a> {
    to_binary(env, &torrent::sha256(data.as_slice()))
}

/// Метатеги и заголовок страницы для превью (Ш6в): `[{ключ, значение}]`.
#[rustler::nif(schedule = "DirtyCpu")]
fn page_meta(html: Binary, charset: String) -> Vec<(String, String)> {
    page::meta(html.as_slice(), &charset)
}

/// Диск с каталогом `path` (Ш6г): `{всего, свободно}` байтов; не прочитать — `nil`.
#[rustler::nif]
fn disk_space(path: String) -> Option<(u64, u64)> {
    let path = std::ffi::CString::new(path).ok()?;
    // SAFETY: `statvfs` пишет только в переданную структуру; путь — строка C с нулём в конце.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let unit = stat.f_frsize as u64;
    Some((stat.f_blocks as u64 * unit, stat.f_bavail as u64 * unit))
}

// Reader takes a shared flock on this directory until it has opened every
// file in its current window. A busy shard is retried by the next collection.
#[rustler::nif(schedule = "DirtyIo")]
fn retire_local_shard(dir: String, id: u64) -> bool {
    let path = std::path::Path::new(&dir);
    let Ok(directory) = std::fs::File::open(path) else {
        return false;
    };
    if directory.try_lock().is_err() {
        return false;
    }
    match std::fs::remove_file(path.join(format!("{id:08}.shard"))) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

rustler::init!("Elixir.Kitsunebi.Native");
