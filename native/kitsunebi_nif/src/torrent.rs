// SPDX-License-Identifier: AGPL-3.0-or-later
//! Хеши торрента файла (Ш6б, Р217): один проход по байтам даёт всё для гибрида v1+v2+v3.
//!
//! - v1 (BEP 3): SHA-1 каждого куска.
//! - v2 (BEP 52): SHA-256 блоков по 16 КиБ — листья дерева; листья за концом файла — нули. Слой
//!   кусков (`piece layers`) — корни поддеревьев кусков, корень файла (`pieces root`) — корень всего
//!   дерева. Файл не больше куска слоя не имеет, корень — по листьям, дополненным до степени двойки.
//! - v3 (черновик Tixati): SHA2-256 каждого куска — `piece_hashes`, и доказательство работы над
//!   словарём `info` — `info_pow` на SHA3-256.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

pub const BLOCK: usize = 16 * 1024;

type Hash = [u8; 32];

fn sha256_pair(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Корень поддерева из одних нулевых листьев высоты `height`.
fn zero_root(height: u32) -> Hash {
    let mut node = [0u8; 32];
    for _ in 0..height {
        node = sha256_pair(&node, &node);
    }
    node
}

/// Корень дерева над `nodes`, дополненных узлами `pad` до `width` (степень двойки).
fn merkle_root(nodes: &[Hash], width: usize, pad: Hash) -> Hash {
    let mut layer: Vec<Hash> = nodes.to_vec();
    layer.resize(width.max(1), pad);
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|pair| sha256_pair(&pair[0], &pair[1])).collect();
    }
    layer[0]
}

pub struct TorrentHasher {
    piece_length: usize,
    /// Байты текущего куска: v1 и v3 хешируют кусок целиком, v2 — его блоки.
    piece: Vec<u8>,
    v1: Vec<u8>,
    v3: Vec<u8>,
    /// Корни поддеревьев кусков — слой кусков v2.
    layer: Vec<Hash>,
    /// Листья первого куска: если файл в него уложится, корень считается по ним.
    first_leaves: Vec<Hash>,
}

pub struct TorrentHashes {
    pub v1: Vec<u8>,
    pub v3: Vec<u8>,
    /// Пусто, если файл не больше куска: слоя кусков у него нет.
    pub layer: Vec<u8>,
    pub root: Vec<u8>,
}

impl TorrentHasher {
    /// `piece_length` — степень двойки не меньше блока 16 КиБ.
    pub fn new(piece_length: usize) -> Self {
        assert!(piece_length >= BLOCK && piece_length.is_power_of_two());
        TorrentHasher {
            piece_length,
            piece: Vec::with_capacity(piece_length),
            v1: Vec::new(),
            v3: Vec::new(),
            layer: Vec::new(),
            first_leaves: Vec::new(),
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (self.piece_length - self.piece.len()).min(data.len());
            self.piece.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.piece.len() == self.piece_length {
                self.close_piece();
            }
        }
    }

    fn close_piece(&mut self) {
        let piece = std::mem::take(&mut self.piece);
        self.v1.extend_from_slice(&Sha1::digest(&piece));
        self.v3.extend_from_slice(&Sha256::digest(&piece));
        let leaves: Vec<Hash> = piece.chunks(BLOCK).map(|block| Sha256::digest(block).into()).collect();
        // Поддерево куска — всегда на все его блоки: за концом файла листья нулевые.
        self.layer.push(merkle_root(&leaves, self.piece_length / BLOCK, [0u8; 32]));
        if self.layer.len() == 1 {
            self.first_leaves = leaves;
        }
        self.piece = Vec::with_capacity(self.piece_length);
    }

    pub fn finish(mut self) -> TorrentHashes {
        if !self.piece.is_empty() {
            self.close_piece();
        }
        let (layer, root) = match self.layer.len() {
            0 => (Vec::new(), Vec::new()),
            1 => {
                let width = self.first_leaves.len().next_power_of_two();
                (Vec::new(), merkle_root(&self.first_leaves, width, [0u8; 32]).to_vec())
            }
            pieces => {
                let pad = zero_root((self.piece_length / BLOCK).trailing_zeros());
                let root = merkle_root(&self.layer, pieces.next_power_of_two(), pad);
                (self.layer.concat(), root.to_vec())
            }
        };
        TorrentHashes { v1: self.v1, v3: self.v3, layer, root }
    }
}

/// Нули с младшего бита первого байта — так считает их v3 (младший порядок битов).
fn low_zero_bits(hash: &Hash) -> u32 {
    let mut bits = 0;
    for byte in hash {
        if *byte == 0 {
            bits += 8;
        } else {
            return bits + byte.trailing_zeros();
        }
    }
    bits
}

/// `info_pow` v3: `base` — SHA3-256 словаря `info`, где значение `info_pow` занулено; ищется
/// 8-байтовый nonce (младший байт первым), чтобы SHA3-256(base ‖ nonce) начинался не меньше чем с
/// `difficulty` нулевых битов. Ответ — хеш и nonce, 40 байтов.
pub fn info_pow(info_with_zero_pow: &[u8], difficulty: u32) -> Vec<u8> {
    let base: [u8; 32] = Sha3_256::digest(info_with_zero_pow).into();
    let mut nonce: u64 = 0;
    loop {
        let bytes = nonce.to_le_bytes();
        let mut hasher = Sha3_256::new();
        hasher.update(base);
        hasher.update(bytes);
        let hash: Hash = hasher.finalize().into();
        if low_zero_bits(&hash) >= difficulty {
            let mut out = hash.to_vec();
            out.extend_from_slice(&bytes);
            return out;
        }
        nonce += 1;
    }
}

/// Проверка `info_pow` тем же способом.
pub fn info_pow_valid(info_with_zero_pow: &[u8], difficulty: u32, value: &[u8]) -> bool {
    if value.len() != 40 {
        return false;
    }
    let base: [u8; 32] = Sha3_256::digest(info_with_zero_pow).into();
    let mut hasher = Sha3_256::new();
    hasher.update(base);
    hasher.update(&value[32..]);
    let hash: Hash = hasher.finalize().into();
    hash[..] == value[..32] && low_zero_bits(&hash) >= difficulty
}

pub fn sha1(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec()
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_reference(data: &[u8]) -> Hash {
        // Прямо по BEP 52: листья — блоки, дополненные нулями до степени двойки.
        let leaves: Vec<Hash> = data.chunks(BLOCK).map(|b| Sha256::digest(b).into()).collect();
        merkle_root(&leaves, leaves.len().next_power_of_two(), [0u8; 32])
    }

    #[test]
    fn root_does_not_depend_on_feeding() {
        let data: Vec<u8> = (0..(5 * 64 * 1024 + 1234)).map(|i| (i * 7 % 251) as u8).collect();
        let mut a = TorrentHasher::new(64 * 1024);
        a.update(&data);
        let mut b = TorrentHasher::new(64 * 1024);
        for part in data.chunks(1000) {
            b.update(part);
        }
        let (a, b) = (a.finish(), b.finish());
        assert_eq!(a.root, b.root);
        assert_eq!(a.v1, b.v1);
        assert_eq!(a.root, tree_reference(&data).to_vec());
        assert_eq!(a.layer.len(), 6 * 32);
        assert_eq!(a.v1.len(), 6 * 20);
    }

    #[test]
    fn a_file_within_one_piece_has_no_layer() {
        let data = vec![1u8; 40 * 1024];
        let mut h = TorrentHasher::new(256 * 1024);
        h.update(&data);
        let out = h.finish();
        assert!(out.layer.is_empty());
        assert_eq!(out.root, tree_reference(&data).to_vec());
    }

    #[test]
    fn pow_meets_difficulty() {
        let value = info_pow(b"d4:name4:teste", 12);
        assert!(info_pow_valid(b"d4:name4:teste", 12, &value));
        assert!(!info_pow_valid(b"d4:name4:testf", 12, &value));
    }
}
