//! Pure-Rust, zero-dependency RFC 1951 raw DEFLATE encoder (dynamic Huffman + LZ77).
//!
//! Designed for deterministic Android APK packing (`classes.dex`, compressible assets):
//! - Produces identical bytes on every CPU architecture (`x86_64`, `aarch64`).
//! - Uses 32 KiB sliding-window LZ77 hash chains (greedy for `Fast`, lazy matching for `Best`).
//! - Uses canonical length-limited dynamic Huffman trees (`BTYPE = 2`).
//! - Emits compact blocks (up to 32768 tokens) so memory stays small on Termux devices.

const WINDOW_SIZE: usize = 32_768;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: usize = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_BLOCK_TOKENS: usize = 32_768;
const END_OF_BLOCK: u16 = 256;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeflateLevel {
    /// Greedy LZ77 with short hash chain (fast for debug rebuilds).
    Fast,
    /// Lazy LZ77 with deeper hash chain (smaller APKs for release builds).
    Best,
}

#[derive(Clone, Copy)]
enum Token {
    Lit(u8),
    Match { len: u16, dist: u16 },
}

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_count: u32,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, value: u32, count: u32) {
        self.bit_buf |= (value as u64) << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.out.push(self.bit_buf as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    #[inline]
    fn write_huff(&mut self, code_rev: u16, len: u8) {
        self.write_bits(code_rev as u32, len as u32);
    }

    fn flush_byte(&mut self) {
        if self.bit_count > 0 {
            self.out.push(self.bit_buf as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.flush_byte();
        self.out
    }
}

#[inline]
fn hash3(data: &[u8], pos: usize) -> usize {
    let v = (data[pos] as u32) | ((data[pos + 1] as u32) << 8) | ((data[pos + 2] as u32) << 16);
    ((v.wrapping_mul(0x9E37_79B1)) >> (32 - HASH_BITS)) as usize & HASH_MASK
}

#[inline]
fn len_code(len: u16) -> (usize, u16, u8) {
    if len == 258 {
        return (28, 0, 0);
    }
    let mut lo = 0usize;
    let mut hi = LEN_BASE.len() - 2;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if LEN_BASE[mid] <= len {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo, len - LEN_BASE[lo], LEN_EXTRA[lo])
}

#[inline]
fn dist_code(dist: u16) -> (usize, u16, u8) {
    let mut lo = 0usize;
    let mut hi = DIST_BASE.len() - 1;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if DIST_BASE[mid] <= dist {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    (lo, dist - DIST_BASE[lo], DIST_EXTRA[lo])
}

fn find_match(
    data: &[u8],
    pos: usize,
    head: &[i64],
    prev: &[i64],
    max_chain: usize,
    nice_len: usize,
) -> (usize, usize) {
    let remaining = data.len() - pos;
    if remaining < MIN_MATCH {
        return (0, 0);
    }
    let max_len = remaining.min(MAX_MATCH);
    let h = hash3(data, pos);
    let mut candidate = head[h];
    // Positions are i64 (not i32) so inputs beyond 2 GiB cannot overflow the chain.
    let min_pos = pos as i64 - WINDOW_SIZE as i64;
    let mut best_len = MIN_MATCH - 1;
    let mut best_dist = 0usize;
    let mut chain = max_chain;

    while candidate >= 0 && candidate >= min_pos && chain > 0 {
        chain -= 1;
        let cand_pos = candidate as usize;
        if data[cand_pos + best_len] == data[pos + best_len] && data[cand_pos] == data[pos] {
            let mut l = 1usize;
            while l < max_len && data[cand_pos + l] == data[pos + l] {
                l += 1;
            }
            if l > best_len {
                best_len = l;
                best_dist = pos - cand_pos;
                if best_len >= nice_len || best_len == max_len {
                    break;
                }
            }
        }
        let next = prev[cand_pos & WINDOW_MASK];
        if next >= candidate {
            break;
        }
        candidate = next;
    }

    if best_len >= MIN_MATCH {
        (best_len, best_dist)
    } else {
        (0, 0)
    }
}

#[inline]
fn insert_hash(data: &[u8], pos: usize, head: &mut [i64], prev: &mut [i64]) {
    if pos + MIN_MATCH <= data.len() {
        let h = hash3(data, pos);
        prev[pos & WINDOW_MASK] = head[h];
        head[h] = pos as i64;
    }
}

/// Builds canonical, length-limited Huffman bit lengths (`<= max_bits`) from symbol frequencies.
fn build_bit_lengths(freqs: &[u64], max_bits: u8) -> Vec<u8> {
    let n = freqs.len();
    let mut active: Vec<(u64, usize)> = freqs
        .iter()
        .enumerate()
        .filter_map(|(i, &f)| (f > 0).then_some((f, i)))
        .collect();
    let mut lengths = vec![0u8; n];
    if active.is_empty() {
        return lengths;
    }
    if active.len() == 1 {
        lengths[active[0].1] = 1;
        return lengths;
    }

    // Build Huffman tree using sorted-node merge (max n = 286, so O(n^2) is negligible).
    #[derive(Clone)]
    struct Node {
        freq: u64,
        sym: Option<usize>,
        left: Option<usize>,
        right: Option<usize>,
    }
    let mut nodes: Vec<Node> = active
        .drain(..)
        .map(|(freq, sym)| Node {
            freq,
            sym: Some(sym),
            left: None,
            right: None,
        })
        .collect();
    let mut pool: Vec<usize> = (0..nodes.len()).collect();
    while pool.len() > 1 {
        pool.sort_by_key(|&id| (nodes[id].freq, id));
        let a = pool.remove(0);
        let b = pool.remove(0);
        let id = nodes.len();
        nodes.push(Node {
            freq: nodes[a].freq + nodes[b].freq,
            sym: None,
            left: Some(a),
            right: Some(b),
        });
        pool.push(id);
    }

    let mut stack = vec![(pool[0], 0u8)];
    let mut overflow = false;
    while let Some((id, depth)) = stack.pop() {
        let node = &nodes[id];
        if let Some(sym) = node.sym {
            if depth > max_bits {
                lengths[sym] = max_bits;
                overflow = true;
            } else {
                lengths[sym] = depth.max(1);
            }
        } else {
            if let Some(l) = node.left {
                stack.push((l, depth + 1));
            }
            if let Some(r) = node.right {
                stack.push((r, depth + 1));
            }
        }
    }

    if overflow {
        // Enforce Kraft inequality sum(2^(max_bits - len)) <= 2^max_bits cleanly.
        let limit = 1u64 << max_bits;
        let kraft = |lens: &[u8]| -> u64 {
            lens.iter()
                .filter(|&&l| l > 0)
                .map(|&l| 1u64 << (max_bits - l))
                .sum()
        };
        let mut cur = kraft(&lengths);
        while cur > limit {
            let mut max_sym = None;
            let mut best_freq = u64::MAX;
            for (i, &l) in lengths.iter().enumerate() {
                if l > 0 && l < max_bits && freqs[i] < best_freq {
                    best_freq = freqs[i];
                    max_sym = Some(i);
                }
            }
            let Some(sym) = max_sym else {
                // Fallback: bump the longest symbol < max_bits.
                if let Some((sym, _)) = lengths
                    .iter()
                    .enumerate()
                    .filter(|(_, &l)| l > 0 && l < max_bits)
                    .max_by_key(|(_, &l)| l)
                {
                    let old = lengths[sym];
                    lengths[sym] = old + 1;
                    cur -= 1u64 << (max_bits - (old + 1));
                } else {
                    break;
                }
                continue;
            };
            let old = lengths[sym];
            lengths[sym] = old + 1;
            cur -= 1u64 << (max_bits - (old + 1));
        }
        // Reclaim unused Kraft slack by shortening the highest-frequency clamped symbols.
        while cur < limit {
            let mut best = None;
            let mut best_freq = 0u64;
            for (i, &l) in lengths.iter().enumerate() {
                if l > 1 {
                    let cost = 1u64 << (max_bits - l);
                    if cur + cost <= limit && freqs[i] > best_freq {
                        best_freq = freqs[i];
                        best = Some((i, cost));
                    }
                }
            }
            let Some((sym, cost)) = best else {
                break;
            };
            lengths[sym] -= 1;
            cur += cost;
        }
    }

    lengths
}

/// Converts canonical bit lengths to bit-reversed LSB-first DEFLATE codes.
fn build_huff_codes(lengths: &[u8], max_bits: u8) -> Vec<u16> {
    let mut bl_count = vec![0u32; max_bits as usize + 1];
    for &l in lengths {
        if l > 0 {
            bl_count[l as usize] += 1;
        }
    }
    let mut next_code = vec![0u32; max_bits as usize + 1];
    let mut code = 0u32;
    for bits in 1..=max_bits as usize {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    let mut out = vec![0u16; lengths.len()];
    for (sym, &len) in lengths.iter().enumerate() {
        if len > 0 {
            let c = next_code[len as usize];
            next_code[len as usize] += 1;
            // Reverse bit order for DEFLATE LSB-first bit stream.
            let mut rev = 0u16;
            for b in 0..len {
                if (c >> b) & 1 != 0 {
                    rev |= 1u16 << (len - 1 - b);
                }
            }
            out[sym] = rev;
        }
    }
    out
}

fn rle_code_lengths(lens: &[u8]) -> Vec<(u8, u8, u8)> {
    // Returns tuples of (symbol, extra_val, extra_bits)
    let mut out = Vec::with_capacity(lens.len());
    let mut i = 0usize;
    while i < lens.len() {
        let v = lens[i];
        let mut run = 1usize;
        while i + run < lens.len() && lens[i + run] == v {
            run += 1;
        }
        if v == 0 {
            let mut left = run;
            while left >= 11 {
                let take = left.min(138);
                out.push((18, (take - 11) as u8, 7));
                left -= take;
            }
            if left >= 3 {
                out.push((17, (left - 3) as u8, 3));
                left = 0;
            }
            for _ in 0..left {
                out.push((0, 0, 0));
            }
        } else {
            out.push((v, 0, 0));
            let mut left = run - 1;
            while left >= 3 {
                let take = left.min(6);
                out.push((16, (take - 3) as u8, 2));
                left -= take;
            }
            for _ in 0..left {
                out.push((v, 0, 0));
            }
        }
        i += run;
    }
    out
}

fn emit_dynamic_block(bw: &mut BitWriter, tokens: &[Token], is_final: bool) {
    let mut ll_freq = [0u64; 286];
    let mut d_freq = [0u64; 30];
    for &t in tokens {
        match t {
            Token::Lit(b) => ll_freq[b as usize] += 1,
            Token::Match { len, dist } => {
                let (lc, _, _) = len_code(len);
                let (dc, _, _) = dist_code(dist);
                ll_freq[257 + lc] += 1;
                d_freq[dc] += 1;
            }
        }
    }
    ll_freq[END_OF_BLOCK as usize] = 1;
    // RFC 1951 requires at least 1 distance code entry.
    if d_freq.iter().all(|&f| f == 0) {
        d_freq[0] = 1;
    }

    let ll_lens = build_bit_lengths(&ll_freq, 15);
    let d_lens = build_bit_lengths(&d_freq, 15);
    let ll_codes = build_huff_codes(&ll_lens, 15);
    let d_codes = build_huff_codes(&d_lens, 15);

    let mut hlit = 286usize;
    while hlit > 257 && ll_lens[hlit - 1] == 0 {
        hlit -= 1;
    }
    let mut hdist = 30usize;
    while hdist > 1 && d_lens[hdist - 1] == 0 {
        hdist -= 1;
    }

    let mut combined = Vec::with_capacity(hlit + hdist);
    combined.extend_from_slice(&ll_lens[..hlit]);
    combined.extend_from_slice(&d_lens[..hdist]);
    let rle = rle_code_lengths(&combined);

    let mut cl_freq = [0u64; 19];
    for &(sym, _, _) in &rle {
        cl_freq[sym as usize] += 1;
    }
    let cl_lens = build_bit_lengths(&cl_freq, 7);
    let cl_codes = build_huff_codes(&cl_lens, 7);

    let mut hclen = 19usize;
    while hclen > 4 && cl_lens[CL_ORDER[hclen - 1]] == 0 {
        hclen -= 1;
    }

    bw.write_bits(u32::from(is_final), 1); // BFINAL
    bw.write_bits(2, 2); // BTYPE = dynamic Huffman
    bw.write_bits((hlit - 257) as u32, 5);
    bw.write_bits((hdist - 1) as u32, 5);
    bw.write_bits((hclen - 4) as u32, 4);
    for &idx in &CL_ORDER[..hclen] {
        bw.write_bits(cl_lens[idx] as u32, 3);
    }
    for &(sym, extra, extra_bits) in &rle {
        bw.write_huff(cl_codes[sym as usize], cl_lens[sym as usize]);
        if extra_bits > 0 {
            bw.write_bits(extra as u32, extra_bits as u32);
        }
    }

    for &t in tokens {
        match t {
            Token::Lit(b) => {
                let s = b as usize;
                bw.write_huff(ll_codes[s], ll_lens[s]);
            }
            Token::Match { len, dist } => {
                let (lc, le, leb) = len_code(len);
                let lsym = 257 + lc;
                bw.write_huff(ll_codes[lsym], ll_lens[lsym]);
                if leb > 0 {
                    bw.write_bits(le as u32, leb as u32);
                }
                let (dc, de, deb) = dist_code(dist);
                bw.write_huff(d_codes[dc], d_lens[dc]);
                if deb > 0 {
                    bw.write_bits(de as u32, deb as u32);
                }
            }
        }
    }
    bw.write_huff(
        ll_codes[END_OF_BLOCK as usize],
        ll_lens[END_OF_BLOCK as usize],
    );
}

/// Compresses `data` into raw RFC 1951 DEFLATE bytes.
pub fn deflate_raw(data: &[u8], level: DeflateLevel) -> Vec<u8> {
    if data.is_empty() {
        return vec![0x03, 0x00]; // empty final fixed-Huffman block
    }
    let (max_chain, nice_len, use_lazy) = match level {
        DeflateLevel::Fast => (16, 32, false),
        DeflateLevel::Best => (96, 128, true),
    };

    let mut head = vec![-1i64; HASH_SIZE];
    let mut prev = vec![-1i64; WINDOW_SIZE];
    let mut tokens: Vec<Token> = Vec::with_capacity(MAX_BLOCK_TOKENS);
    let mut bw = BitWriter::with_capacity(data.len() / 2 + 64);

    let mut pos = 0usize;
    while pos < data.len() {
        let (mut mlen, mut mdist) = find_match(data, pos, &head, &prev, max_chain, nice_len);
        // The lazy lookahead inserts `pos` into the hash chains so that
        // find_match(pos + 1) can see it. Remember that so the match-emission
        // loop below does not insert `pos` a second time — a double insert
        // sets prev[pos & WINDOW_MASK] = pos (a self-loop) and corrupts the chain.
        let mut pos_inserted = false;
        if use_lazy && mlen >= MIN_MATCH && mlen < nice_len && pos + 1 + MIN_MATCH <= data.len() {
            insert_hash(data, pos, &mut head, &mut prev);
            pos_inserted = true;
            let (nlen, ndist) = find_match(data, pos + 1, &head, &prev, max_chain / 2, nice_len);
            if nlen > mlen + 1 {
                tokens.push(Token::Lit(data[pos]));
                pos += 1;
                pos_inserted = false; // the new `pos` has not been inserted yet
                mlen = nlen;
                mdist = ndist;
            }
        }

        if mlen >= MIN_MATCH {
            tokens.push(Token::Match {
                len: mlen as u16,
                dist: mdist as u16,
            });
            let end = (pos + mlen).min(data.len());
            let mut p = if pos_inserted { pos + 1 } else { pos };
            while p < end {
                insert_hash(data, p, &mut head, &mut prev);
                p += 1;
            }
            pos = end;
        } else {
            tokens.push(Token::Lit(data[pos]));
            insert_hash(data, pos, &mut head, &mut prev);
            pos += 1;
        }

        if tokens.len() >= MAX_BLOCK_TOKENS {
            emit_dynamic_block(&mut bw, &tokens, pos >= data.len());
            tokens.clear();
        }
    }

    if !tokens.is_empty() {
        emit_dynamic_block(&mut bw, &tokens, true);
    }

    bw.finish()
}

/// Returns `true` if `zip_name` should be kept uncompressed (`STORE`) in Android APKs
/// (for direct mmap, 16 KB ELF alignment, or because it is already compressed).
pub fn should_store_uncompressed(zip_name: &str) -> bool {
    let lower = zip_name.to_ascii_lowercase();
    if lower == "resources.arsc" {
        return true;
    }
    const STORE_EXTS: &[&str] = &[
        ".so", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".mp3", ".mp4", ".m4a", ".aac",
        ".ogg", ".opus", ".flac", ".zip", ".jar", ".apk", ".gz", ".xz", ".bz2", ".zst", ".woff2",
        ".br",
    ];
    STORE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_native_libs_and_media_uncompressed_and_deflates_dex() {
        assert!(!should_store_uncompressed("classes.dex"));
        assert!(!should_store_uncompressed("classes2.dex"));
        assert!(!should_store_uncompressed("assets/config.json"));
        assert!(should_store_uncompressed("resources.arsc"));
        assert!(should_store_uncompressed("lib/arm64-v8a/libwearsic.so"));
        assert!(should_store_uncompressed("assets/audio.mp3"));
        assert!(should_store_uncompressed("res/raw/track.ogg"));
    }

    #[test]
    fn deflate_shrinks_repetitive_payload_deterministically() {
        let mut sample = Vec::new();
        for i in 0..2000 {
            sample.extend_from_slice(format!("Lcom/wearsic/app/Track_{};", i % 40).as_bytes());
        }
        let fast = deflate_raw(&sample, DeflateLevel::Fast);
        let best1 = deflate_raw(&sample, DeflateLevel::Best);
        let best2 = deflate_raw(&sample, DeflateLevel::Best);
        assert_eq!(best1, best2);
        assert!(fast.len() < sample.len() / 5);
        assert!(best1.len() <= fast.len());
    }
}
