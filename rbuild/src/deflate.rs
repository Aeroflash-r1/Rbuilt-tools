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

/// Decodes a raw RFC 1951 DEFLATE stream (no zlib/gzip wrapper), failing if
/// the output would exceed `max_output` bytes. Used for in-process ZIP/AAR
/// extraction without external `unzip`/`jar` tools or crates.
pub fn inflate_raw(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    const MAX_BITS: usize = 15;
    const CODE_LENGTH_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
        bit_buf: u32,
        bit_count: u8,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                bit_buf: 0,
                bit_count: 0,
            }
        }

        fn read_bits(&mut self, n: u8) -> Result<u32, String> {
            if n == 0 {
                return Ok(0);
            }
            while self.bit_count < n {
                let Some(&byte) = self.data.get(self.pos) else {
                    return Err("DEFLATE stream truncated".to_string());
                };
                self.pos += 1;
                self.bit_buf |= (byte as u32) << self.bit_count;
                self.bit_count += 8;
            }
            let mask = (1u32 << n) - 1;
            let val = self.bit_buf & mask;
            self.bit_buf >>= n;
            self.bit_count -= n;
            Ok(val)
        }

        /// Discards buffered bits up to the next byte boundary.
        fn align_byte(&mut self) {
            self.bit_buf = 0;
            self.bit_count = 0;
        }

        fn read_aligned_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
            debug_assert_eq!(self.bit_count, 0);
            let end = self
                .pos
                .checked_add(n)
                .ok_or_else(|| "DEFLATE byte range overflow".to_string())?;
            let bytes = self
                .data
                .get(self.pos..end)
                .ok_or_else(|| "DEFLATE stored block truncated".to_string())?;
            self.pos = end;
            Ok(bytes)
        }
    }

    struct Huffman {
        counts: [u16; MAX_BITS + 1],
        symbols: Vec<u16>,
    }

    impl Huffman {
        fn new(lengths: &[u8]) -> Result<Self, String> {
            let mut counts = [0u16; MAX_BITS + 1];
            for &len in lengths {
                if len as usize > MAX_BITS {
                    return Err(format!("invalid Huffman code length {len}"));
                }
                if len > 0 {
                    counts[len as usize] += 1;
                }
            }
            // Reject over-subscribed trees (canonical prefix code with > 100% space).
            let mut left: i32 = 1;
            for &c in counts.iter().skip(1) {
                left <<= 1;
                left -= c as i32;
                if left < 0 {
                    return Err("over-subscribed Huffman tree".to_string());
                }
            }
            let mut offsets = [0u16; MAX_BITS + 2];
            let mut total = 0u16;
            for bits in 1..=MAX_BITS {
                offsets[bits] = total;
                total = total
                    .checked_add(counts[bits])
                    .ok_or_else(|| "Huffman symbol table overflow".to_string())?;
            }
            let mut symbols = vec![0u16; total as usize];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let idx = offsets[len as usize] as usize;
                    symbols[idx] = sym as u16;
                    offsets[len as usize] += 1;
                }
            }
            Ok(Self { counts, symbols })
        }

        /// Canonical Huffman decode (puff-style, one bit at a time).
        fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
            let mut code: i32 = 0;
            let mut first: i32 = 0;
            let mut index: i32 = 0;
            for len in 1..=MAX_BITS {
                code |= br.read_bits(1)? as i32;
                let count = self.counts[len] as i32;
                if code - count < first {
                    let sym_idx = (index + (code - first)) as usize;
                    return self
                        .symbols
                        .get(sym_idx)
                        .copied()
                        .ok_or_else(|| "invalid Huffman symbol index".to_string());
                }
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            Err("invalid Huffman code in DEFLATE stream".to_string())
        }
    }

    fn decode_block(
        br: &mut BitReader<'_>,
        lit: &Huffman,
        dist: &Huffman,
        out: &mut Vec<u8>,
        max_output: usize,
    ) -> Result<(), String> {
        loop {
            let sym = lit.decode(br)?;
            if sym < 256 {
                if out.len() >= max_output {
                    return Err("DEFLATE output exceeds size limit".to_string());
                }
                out.push(sym as u8);
            } else if sym == 256 {
                return Ok(());
            } else if sym <= 285 {
                let li = (sym - 257) as usize;
                let len = LEN_BASE[li] as usize + br.read_bits(LEN_EXTRA[li])? as usize;
                let dsym = dist.decode(br)?;
                if dsym > 29 {
                    return Err("invalid DEFLATE distance symbol".to_string());
                }
                let di = dsym as usize;
                let distance = DIST_BASE[di] as usize + br.read_bits(DIST_EXTRA[di])? as usize;
                if distance == 0 || distance > out.len() {
                    return Err(format!(
                        "invalid DEFLATE distance {distance} at output length {}",
                        out.len()
                    ));
                }
                if out.len().saturating_add(len) > max_output {
                    return Err("DEFLATE output exceeds size limit".to_string());
                }
                let start = out.len() - distance;
                for i in 0..len {
                    // Overlapping copies are intentional (run-length encoding).
                    let b = out[start + i];
                    out.push(b);
                }
            } else {
                return Err(format!("invalid DEFLATE literal/length symbol {sym}"));
            }
        }
    }

    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_bits(16)? as usize;
                let nlen = br.read_bits(16)? as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err("invalid DEFLATE stored block length".to_string());
                }
                if out.len().saturating_add(len) > max_output {
                    return Err("DEFLATE output exceeds size limit".to_string());
                }
                let bytes = br.read_aligned_bytes(len)?;
                out.extend_from_slice(bytes);
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                for (i, slot) in lit_lengths.iter_mut().enumerate() {
                    *slot = if i < 144 {
                        8
                    } else if i < 256 {
                        9
                    } else if i < 280 {
                        7
                    } else {
                        8
                    };
                }
                let dist_lengths = [5u8; 32];
                let lit = Huffman::new(&lit_lengths)?;
                let dist = Huffman::new(&dist_lengths)?;
                decode_block(&mut br, &lit, &dist, &mut out, max_output)?;
            }
            2 => {
                let hlit = br.read_bits(5)? as usize + 257;
                let hdist = br.read_bits(5)? as usize + 1;
                let hclen = br.read_bits(4)? as usize + 4;
                if hlit > 286 {
                    return Err(format!("invalid DEFLATE HLIT value ({} symbols)", hlit));
                }
                if hdist > 32 {
                    return Err(format!("invalid DEFLATE HDIST value ({} symbols)", hdist));
                }
                let mut code_lengths = [0u8; 19];
                for &idx in CODE_LENGTH_ORDER.iter().take(hclen) {
                    code_lengths[idx] = br.read_bits(3)? as u8;
                }
                let code_tree = Huffman::new(&code_lengths)?;
                let total = hlit + hdist;
                let mut lengths: Vec<u8> = Vec::with_capacity(total);
                while lengths.len() < total {
                    let sym = code_tree.decode(&mut br)?;
                    match sym {
                        0..=15 => lengths.push(sym as u8),
                        16 => {
                            let Some(&prev) = lengths.last() else {
                                return Err(
                                    "DEFLATE repeat code with no previous length".to_string()
                                );
                            };
                            let repeat = br.read_bits(2)? as usize + 3;
                            if lengths.len() + repeat > total {
                                return Err("DEFLATE code lengths overflow".to_string());
                            }
                            lengths.extend(std::iter::repeat_n(prev, repeat));
                        }
                        17 => {
                            let repeat = br.read_bits(3)? as usize + 3;
                            if lengths.len() + repeat > total {
                                return Err("DEFLATE code lengths overflow".to_string());
                            }
                            lengths.extend(std::iter::repeat_n(0u8, repeat));
                        }
                        18 => {
                            let repeat = br.read_bits(7)? as usize + 11;
                            if lengths.len() + repeat > total {
                                return Err("DEFLATE code lengths overflow".to_string());
                            }
                            lengths.extend(std::iter::repeat_n(0u8, repeat));
                        }
                        _ => return Err(format!("invalid DEFLATE code-length symbol {sym}")),
                    }
                }
                if lengths.get(256).copied().unwrap_or(0) == 0 {
                    return Err("DEFLATE block is missing the end-of-block symbol".to_string());
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new(&lengths[hlit..])?;
                decode_block(&mut br, &lit, &dist, &mut out, max_output)?;
            }
            _ => return Err("reserved DEFLATE block type".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }
    // Reject trailing garbage? Some encoders pad to byte boundary with zero bits;
    // any remaining full bytes are suspicious but harmless. Accept.
    Ok(out)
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

    fn decode_hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn reference_vectors() -> Vec<(Vec<u8>, Vec<u8>)> {
        // Raw DEFLATE streams produced by CPython zlib (independent reference
        // implementation): stored, fixed-Huffman, and dynamic-Huffman blocks.
        let v1 = decode_hex("01c60039ff726275696c642073746f72656420626c6f636b20766563746f723a2030313233343536373839206162636465666768696a6b6c6d6e6f707172737475767778797a0a726275696c642073746f72656420626c6f636b20766563746f723a2030313233343536373839206162636465666768696a6b6c6d6e6f707172737475767778797a0a726275696c642073746f72656420626c6f636b20766563746f723a2030313233343536373839206162636465666768696a6b6c6d6e6f707172737475767778797a0a");
        let p1 = b"rbuild stored block vector: 0123456789 abcdefghijklmnopqrstuvwxyz\n".repeat(3);
        let v2 = decode_hex(
            "737472c480baba699915a929ba19a56969b98979ba65a9c925f945baba4549a5993929a81400",
        );
        let p2 = b"ABABABABABABABABABAB--fixed-huffman-vector--rbuild-rbuild-rbuild".to_vec();
        let v3 = decode_hex("f349cecfd54fad48cc2dc849d5774fcd4b2d4a2c494d8937b72e4bcc294db53531b22e48acccc94f4cb1ada8acc283b87c460d1a3568d4a05183460d1a3568d4a05183460d1a3568d4a05183460d1a3568d4a05183460d1a35684819c4c0c8c4ccc2cac6cec1c9c5cdc3cbc72f2028242c222a262e2129252d232b27afa0a8a4aca2aaa6aea1a9a5ada3aba76f6068646c626a666e6169656d636b67efe0e8e4ece2eae6eee1e9e5ede3ebe71f1018141c121a161e1119151d131b179f9098949c929a969e9199959d939b975f5058545c525a560eb4bbbaa6b6aebea1b1a9b9a5b5adbda3b3abbba7b7af7fc2c44993a74c9d367dc6cc59b3e7cc9d377fc1c2458b972c5db67cc5ca55abd7ac5db77ec3c64d9bb76cddb67dc7ce5dbbf7ecddb7ffc0c143878f1c3d76fcc4c953a7cf9c3d77fec2c54b97af5cbd76fdc6cd5bb7efdcbd77ffc1c3478f9f3c7df6fcc5cb57afdfbc7df7fec3c74f9fbf7cfdf6fdc7cf5fbffffcfdf77fd4ff23dbff00");
        let mut p3 = Vec::new();
        let line = b"Lcom/example/Generated_7;value=42;payload=xyzxyzxyzxyzxyzxyzxyzxyzxyzxyz\n";
        for _ in 0..67 {
            p3.extend_from_slice(line);
        }
        for _ in 0..3 {
            p3.extend(0u8..=255u8);
        }
        let v4 = decode_hex("edd1b11180200000b195101564153a05dd7f0457b0f08e827c97fac312d76d4ff928e7d5fafd046666666666666666666666666666666666666666666666666666666666669ed2559f1bfd8a9999999999999999999999f96fbf");
        let unit = b"0123456789abcdef";
        let mut p4 = Vec::new();
        for _ in 0..1000 {
            p4.extend_from_slice(unit);
        }
        p4.extend(std::iter::repeat_n(b'Z', 300));
        for _ in 0..400 {
            p4.extend_from_slice(unit);
        }
        vec![(v1, p1), (v2, p2), (v3, p3), (v4, p4)]
    }

    #[test]
    fn inflate_decodes_independent_reference_vectors() {
        for (idx, (compressed, expected)) in reference_vectors().into_iter().enumerate() {
            let decoded = inflate_raw(&compressed, expected.len() + 16)
                .unwrap_or_else(|e| panic!("vector {} failed: {e}", idx + 1));
            assert_eq!(decoded, expected, "vector {} mismatch", idx + 1);
            // A tight limit must reject streams that expand past it.
            let err = inflate_raw(&compressed, expected.len().saturating_sub(1)).unwrap_err();
            assert!(err.contains("limit") || err.contains("distance"), "{err}");
        }
    }

    #[test]
    fn deflate_raw_roundtrips_through_inflate_raw() {
        let mut pseudo_random = Vec::new();
        let mut state = 0x1234_5678u32;
        for _ in 0..20_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            pseudo_random.push((state >> 24) as u8);
        }
        let repetitive = b"Lcom/example/Class_42; method()V\n".repeat(2_000);
        let empty: Vec<u8> = Vec::new();
        let samples: Vec<(&str, &[u8])> = vec![
            ("empty", &empty),
            ("short", b"hello"),
            ("pseudo_random", &pseudo_random),
            ("repetitive", &repetitive),
        ];
        for (name, sample) in samples {
            for level in [DeflateLevel::Fast, DeflateLevel::Best] {
                let compressed = deflate_raw(sample, level);
                let decoded = inflate_raw(&compressed, sample.len() + 1)
                    .unwrap_or_else(|e| panic!("{name} {level:?} inflate failed: {e}"));
                assert_eq!(decoded, sample, "{name} {level:?} roundtrip mismatch");
            }
        }
    }

    #[test]
    fn inflate_rejects_truncated_and_malformed_streams() {
        let (compressed, expected) = reference_vectors().remove(2);
        assert!(inflate_raw(&compressed[..compressed.len() / 2], expected.len() + 1).is_err());
        assert!(inflate_raw(&compressed, expected.len() - 1).is_err());
        // Reserved block type 3 (BFINAL=1, BTYPE=3 -> bits 0b111).
        assert!(inflate_raw(&[0x07], 64).is_err());
    }
}
