use blake2::{Blake2b, Digest, digest::consts::U32};

const GOLDEN_GAMMA: u64 = 0x9e3779b97f4a7c15;
const SALT_LEN: usize = 16;

const LABEL_PADDING: u32 = 0;
const LABEL_BIT_PERCENT: u32 = 1;
const LABEL_MOTIF: u32 = 2;
const LABEL_MIX_OFFSET: u32 = 3;
const LABEL_SALT: u32 = 3;
const LABEL_PROFILE_ID: u32 = 5;
const LABEL_GENERATOR: u32 = 6;
const LABEL_PAD_MIN: u32 = 7;
const LABEL_PAD_MAX: u32 = 8;
const LABEL_PAD_COUNT: u32 = 9;
const LABEL_PAD_INTERVAL: u32 = 10;
const LABEL_SMALL_LIMIT: u32 = 11;
const LABEL_BIT_MIN: u32 = 12;
const LABEL_BIT_MAX: u32 = 13;
const LABEL_PREFIX_MIN: u32 = 14;
const LABEL_PREFIX_MAX: u32 = 15;
const LABEL_MIX_MODE: u32 = 16;
const LABEL_MIX_ROUNDS: u32 = 17;
const LABEL_MIX_STRIDE: u32 = 18;
const LABEL_MIX_OFFSET_BASE: u32 = 19;
const LABEL_MIX_BLOCK: u32 = 20;
const LABEL_CHUNK_POLICY: u32 = 21;
const LABEL_CHUNK_INITIAL: u32 = 22;
const LABEL_CHUNK_FIRST_CAP: u32 = 22;
const LABEL_CHUNK_MAX: u32 = 23;
const LABEL_CHUNK_STEP: u32 = 24;
const LABEL_CHUNK_JITTER: u32 = 25;
const LABEL_CHUNK_BUCKET: u32 = 26;
const LABEL_IDLE_RESET: u32 = 27;
const LABEL_WRITE_POLICY: u32 = 28;
const LABEL_WRITE_FIRST: u32 = 29;
const LABEL_WRITE_BUCKET: u32 = 30;
const LABEL_WRITE_SEQ: u32 = 31;
const LABEL_WRITE_JITTER: u32 = 32;
const LABEL_RECORD_PREFIX: u32 = 33;
const LABEL_PAYLOAD_PAD: u32 = 34;
const LABEL_WRITE_TARGET: u32 = 35;
const LABEL_WRITE_JITTER_V: u32 = 36;
const LABEL_WRITE_NEXT: u32 = 37;
const LABEL_CHUNK_SIZE: u32 = 38;
const LABEL_CHUNK_JITTER_V: u32 = 39;

const HANDSHAKE_DOMAIN: u32 = 0x7053;
const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

const NS_SEED_PROFILE: u64 = 0xb46c2e7d9a1538f1;
const NS_SEED_PREFIX: u64 = 0x5d9217c083e64ab9;
const NS_SEED_MOTIF: u64 = 0xa71f0c54d8396e2b;
const NS_SEED_SALT: u64 = 0x3e8a91b52740f6cd;
const NS_SEED_MIX: u64 = 0xc9f4260b7d1e835a;
const NS_SEED_CHUNK: u64 = 0x62d0b5e19c4a783f;
const NS_SEED_WRITE: u64 = 0x917b3c48e6a205d4;

const DOMAIN_MUL: u64 = 0xd6e8feb86659fd93;
const NAMESPACE_ADD: u64 = 0xa0761d6478bd642f;
const COEF_B: u64 = 0x589965cc75374cc3;
const ADD_B: u64 = 0x33a213ec50ffe2e9;
const COEF_A: u64 = 0xe7037ed1a0b428db;
const ADD_A: u64 = 0x8f3907f7b2b80c35;
const MAX_EXTRA_PADDING: usize = 0x02da;

const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

const BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

fn splitmix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d049bb133111eb);
    value ^ (value >> 31)
}

fn prf32_fold(namespace: u64, label: u32, a: u64, b: u64) -> u32 {
    let value = namespace
        ^ b.wrapping_mul(COEF_B).wrapping_add(ADD_B)
        ^ u64::from(label).wrapping_mul(GOLDEN_GAMMA)
        ^ a.wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let mixed = splitmix64(value);
    (mixed ^ (mixed >> 32)) as u32
}

fn pick(raw: u32, low: usize, high: usize) -> usize {
    low + raw as usize % (high - low + 1)
}

fn pick_u32(raw: u32, low: u32, high: u32) -> u32 {
    low + raw % (high - low + 1)
}

#[derive(Clone, Debug)]
struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix_ns: u64,
    chunk: u64,
    write: u64,
}

fn derive_namespace(secret: &[u8; 32], label: u32, seed: u64) -> u64 {
    let word = |offset| u64::from_le_bytes(secret[offset..offset + 8].try_into().unwrap());
    let mixed = u64::from(label).wrapping_mul(DOMAIN_MUL)
        ^ seed.wrapping_add(NAMESPACE_ADD)
        ^ word(0)
        ^ word(8).wrapping_add(GOLDEN_GAMMA)
        ^ word(16).rotate_left(17)
        ^ word(24).rotate_right(11);
    splitmix64(mixed)
}

impl Namespaces {
    fn new(secret: &[u8; 32]) -> Self {
        Self {
            profile: derive_namespace(secret, LABEL_PROFILE_ID, NS_SEED_PROFILE),
            prefix: derive_namespace(secret, LABEL_PADDING, NS_SEED_PREFIX),
            motif: derive_namespace(secret, LABEL_MOTIF, NS_SEED_MOTIF),
            salt: derive_namespace(secret, LABEL_SALT, NS_SEED_SALT),
            mix_ns: derive_namespace(secret, LABEL_MIX_MODE, NS_SEED_MIX),
            chunk: derive_namespace(secret, LABEL_CHUNK_POLICY, NS_SEED_CHUNK),
            write: derive_namespace(secret, LABEL_WRITE_POLICY, NS_SEED_WRITE),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            LABEL_PADDING | LABEL_BIT_PERCENT | LABEL_PREFIX_MIN | LABEL_PREFIX_MAX
            | LABEL_RECORD_PREFIX | LABEL_PAYLOAD_PAD => self.prefix,
            LABEL_MOTIF => self.motif,
            LABEL_MIX_OFFSET
            | LABEL_MIX_MODE
            | LABEL_MIX_ROUNDS
            | LABEL_MIX_STRIDE
            | LABEL_MIX_OFFSET_BASE
            | LABEL_MIX_BLOCK => self.mix_ns,
            LABEL_CHUNK_POLICY | LABEL_CHUNK_INITIAL | LABEL_CHUNK_MAX | LABEL_CHUNK_STEP
            | LABEL_CHUNK_JITTER | LABEL_CHUNK_BUCKET | LABEL_CHUNK_SIZE | LABEL_CHUNK_JITTER_V => {
                self.chunk
            }
            LABEL_WRITE_POLICY | LABEL_WRITE_FIRST | LABEL_WRITE_BUCKET | LABEL_WRITE_SEQ
            | LABEL_WRITE_JITTER | LABEL_WRITE_TARGET | LABEL_WRITE_JITTER_V | LABEL_WRITE_NEXT => {
                self.write
            }
            _ => self.profile,
        }
    }

    fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        prf32_fold(self.for_label(label), label, u64::from(a), u64::from(b))
    }

    fn prf_static(&self, label: u32, domain: u32) -> u32 {
        prf32_fold(self.for_label(label), label, 0, u64::from(domain))
    }

    fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ u64::from(a)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57de1f3f82cb33f)
            ^ u64::from(label).wrapping_mul(0xa24baed4963ee407)
            ^ (output.len() as u64)
                .wrapping_mul(0x165667b19e3779f9)
                .wrapping_add(0x0d4cd3e7b14a36d7);
        let mut offset = 0;
        while offset < output.len() {
            seed = seed.wrapping_add(GOLDEN_GAMMA);
            let block = splitmix64(seed);
            for shift in (0..64).step_by(8) {
                if offset == output.len() {
                    break;
                }
                output[offset] = (block >> shift) as u8;
                offset += 1;
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Profile {
    namespaces: Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: u32,
    bit_max: u32,
    prefix_min_record: usize,
    prefix_max_record: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset_base: usize,
    mix_block: usize,
    chunk_policy: u32,
    pub(crate) chunk_initial: usize,
    pub(crate) first_record_cap: usize,
    pub(crate) chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    pub(crate) idle_reset_sec: usize,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_seq: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    g1: usize,
    g2: usize,
    g3: usize,
    g4: usize,
    g5: usize,
    g6: usize,
    pub(crate) salt_block_len: usize,
    mix_stride_handshake: usize,
    mix_rounds_handshake: u32,
}

impl Profile {
    pub(crate) fn new(psk: &[u8]) -> Self {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(PROFILE_SEED);
        hasher.update(psk);
        let secret: [u8; 32] = hasher.finalize().into();
        let namespaces = Namespaces::new(&secret);

        let pad_min = pick(namespaces.prf_static(LABEL_PAD_MIN, 0), 0x18, 0xa0);
        let pad_max = (pad_min + pick(namespaces.prf_static(LABEL_PAD_MAX, 0), 0xa0, 0x3c0))
            .min(MAX_EXTRA_PADDING);
        let prefix_min_hs = pick(
            namespaces.prf_static(LABEL_PREFIX_MIN, HANDSHAKE_DOMAIN),
            0x10,
            0x60,
        );
        let prefix_max_hs = (prefix_min_hs
            + pick(
                namespaces.prf_static(LABEL_PREFIX_MAX, HANDSHAKE_DOMAIN),
                0x10,
                0xa0,
            ))
        .min(0x80);
        let prefix_min_hs = prefix_min_hs.min(prefix_max_hs);
        let salt_prefix_len = pick(
            namespaces.prf_static(LABEL_RECORD_PREFIX, HANDSHAKE_DOMAIN),
            prefix_min_hs,
            prefix_max_hs,
        );
        let prefix_min_record = pick(namespaces.prf_static(LABEL_PREFIX_MIN, 0), 0x08, 0x50);
        let prefix_max_record = (prefix_min_record
            + pick(namespaces.prf_static(LABEL_PREFIX_MAX, 0), 0x10, 0xa0))
        .min(0x80);
        let prefix_min_record = prefix_min_record.min(prefix_max_record);
        let chunk_initial =
            pick(namespaces.prf_static(LABEL_CHUNK_INITIAL, 0), 0x200, 0x05b4).clamp(0x60, 0x05b4);
        let first_record_cap = pick(
            namespaces.prf_static(LABEL_CHUNK_FIRST_CAP, CHUNK_INITIAL_DOMAIN),
            0x100,
            0x300,
        )
        .min(chunk_initial.min(0x300))
        .max(0x100);
        let chunk_max =
            pick(namespaces.prf_static(LABEL_CHUNK_MAX, 0), 0x2000, 0x3fff).max(chunk_initial);

        let mut profile = Self {
            generator: namespaces.prf_static(LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick_u32(namespaces.prf_static(LABEL_PAD_COUNT, 0), 2, 8),
            pad_interval: pick_u32(namespaces.prf_static(LABEL_PAD_INTERVAL, 0), 2, 0x0b),
            small_limit: pick(namespaces.prf_static(LABEL_SMALL_LIMIT, 0), 0x60, 0x300),
            bit_min: pick_u32(namespaces.prf_static(LABEL_BIT_MIN, 0), 0x18, 0x29),
            bit_max: pick_u32(namespaces.prf_static(LABEL_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min_record,
            prefix_max_record,
            mix_mode: namespaces.prf_static(LABEL_MIX_MODE, 0) % 3,
            mix_rounds: pick_u32(namespaces.prf_static(LABEL_MIX_ROUNDS, 0), 1, 3),
            mix_stride: pick(namespaces.prf_static(LABEL_MIX_STRIDE, 0), 2, 13),
            mix_offset_base: pick(namespaces.prf_static(LABEL_MIX_OFFSET_BASE, 0), 0, 15),
            mix_block: pick(namespaces.prf_static(LABEL_MIX_BLOCK, 0), 8, 0x40),
            chunk_policy: namespaces.prf_static(LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: pick(namespaces.prf_static(LABEL_CHUNK_STEP, 0), 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(namespaces.prf_static(LABEL_CHUNK_JITTER, 0), 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(namespaces.prf_static(LABEL_IDLE_RESET, 0), 0x0c, 0x5a),
            write_policy: namespaces.prf_static(LABEL_WRITE_POLICY, 0) % 3,
            write_first: pick_u32(namespaces.prf_static(LABEL_WRITE_FIRST, 0), 4, 8),
            chunk_buckets: [0; 8],
            write_buckets: [0; 8],
            write_seq: [0; 8],
            write_jitter: pick(namespaces.prf_static(LABEL_WRITE_JITTER, 0), 0x08, 0x60),
            write_jitter_pct: pick(namespaces.prf_static(LABEL_WRITE_POLICY, 0x504c), 8, 0x30),
            g1: pick(namespaces.prf_static(LABEL_GENERATOR, 1), 0x18, 0x80),
            g2: pick(namespaces.prf_static(LABEL_GENERATOR, 2), 0x10, 0x60),
            g3: pick(namespaces.prf_static(LABEL_GENERATOR, 3), 0x10, 0x60),
            g4: pick(namespaces.prf_static(LABEL_GENERATOR, 4), 0, 9),
            g5: pick(namespaces.prf_static(LABEL_GENERATOR, 5), 1, 8),
            g6: pick(namespaces.prf_static(LABEL_GENERATOR, 6), 7, 0x17),
            salt_block_len: SALT_LEN + salt_prefix_len,
            mix_stride_handshake: pick(
                namespaces.prf_static(LABEL_MIX_STRIDE, MIX_HANDSHAKE_DOMAIN),
                0x11,
                0xfb,
            ),
            mix_rounds_handshake: pick_u32(
                namespaces.prf_static(LABEL_MIX_ROUNDS, MIX_HANDSHAKE_DOMAIN),
                1,
                4,
            ),
            namespaces,
        };
        for index in 0..8 {
            profile.chunk_buckets[index] = pick(
                profile
                    .namespaces
                    .prf_static(LABEL_CHUNK_BUCKET, index as u32),
                0x1000,
                chunk_max,
            );
            profile.write_buckets[index] = pick(
                profile
                    .namespaces
                    .prf_static(LABEL_WRITE_BUCKET, index as u32),
                0x140,
                0x05b4,
            );
            profile.write_seq[index] = pick(
                profile.namespaces.prf_static(LABEL_WRITE_SEQ, index as u32),
                0x168,
                0x05b4,
            );
        }
        profile
    }

    pub(crate) fn record_prefix_len(&self, sequence: u32) -> usize {
        pick(
            self.namespaces.prf32(LABEL_RECORD_PREFIX, sequence, 0),
            self.prefix_min_record,
            self.prefix_max_record,
        )
    }

    pub(crate) fn chunk_payload_limit(&self, sequence: u32, mut chunk_size: usize) -> usize {
        if chunk_size == 0 {
            chunk_size = self.chunk_initial;
        }
        match self.chunk_policy {
            1 => {
                let index = self
                    .namespaces
                    .prf32(LABEL_CHUNK_SIZE, sequence, chunk_size as u32)
                    as usize
                    % self.chunk_buckets.len();
                chunk_size = self.chunk_buckets[index];
            }
            2 => {
                let raw = self
                    .namespaces
                    .prf32(LABEL_CHUNK_JITTER_V, sequence, chunk_size as u32);
                let jitter = raw as isize % (self.chunk_jitter * 2 + 1) as isize
                    - self.chunk_jitter as isize;
                chunk_size = chunk_size.saturating_add_signed(jitter);
            }
            _ => {}
        }
        chunk_size.clamp(0x40, self.chunk_max)
    }

    pub(crate) fn next_chunk_size(&self, chunk_size: usize) -> usize {
        if chunk_size == 0 {
            self.chunk_initial
        } else {
            (chunk_size + self.chunk_step).min(self.chunk_max)
        }
    }

    pub(crate) fn padding_len(
        &self,
        sequence: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        total_len: usize,
    ) -> usize {
        let mut padding_len = 0;
        if sequence < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || sequence.is_multiple_of(self.pad_interval)
        {
            padding_len = pick(
                self.namespaces
                    .prf32(LABEL_PAYLOAD_PAD, sequence, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let tag_len = if payload_len > 0 { 16 } else { 0 };
        let frame_len = total_len + prefix_len + 23 + padding_len + payload_len + tag_len;
        let target = self.write_target(sequence, frame_len);
        if target > frame_len {
            padding_len += (target - frame_len).min(MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            padding_len = self.first_record_padding_len(
                padding_len,
                prefix_len,
                salt_prefix_len,
                payload_len,
            );
        }
        padding_len.min(u16::MAX as usize)
    }

    fn write_target(&self, sequence: u32, frame_len: usize) -> usize {
        if frame_len > 0x05b3 {
            return frame_len.min(u16::MAX as usize);
        }
        let mut target = if sequence < self.write_first {
            self.write_seq[sequence as usize]
        } else {
            let index =
                self.namespaces
                    .prf32(LABEL_WRITE_TARGET, sequence, frame_len as u32) as usize
                    % self.write_buckets.len();
            self.write_buckets[index]
        };
        if self.write_policy == 2 {
            let raw = self.namespaces.prf32(LABEL_WRITE_JITTER_V, sequence, 0);
            let jitter =
                raw as isize % (self.write_jitter * 2 + 1) as isize - self.write_jitter as isize;
            target = target.saturating_add_signed(jitter).max(1);
        }
        let spread = MAX_EXTRA_PADDING.min(frame_len * self.write_jitter_pct / 100);
        if self
            .namespaces
            .prf32(LABEL_WRITE_TARGET, sequence, spread as u32)
            & 1
            == 0
        {
            target = target.saturating_add(spread).min(u16::MAX as usize);
        } else {
            target = target.saturating_sub(spread >> 1);
        }
        while frame_len > target {
            let index = self
                .namespaces
                .prf32(LABEL_WRITE_NEXT, sequence, target as u32) as usize
                % self.write_buckets.len();
            let mut next = self.write_buckets[index];
            if next <= target {
                next = target + self.pad_max;
                if next > u16::MAX as usize {
                    return u16::MAX as usize;
                }
            }
            target = next;
        }
        target
    }

    fn first_record_padding_len(
        &self,
        padding_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        payload_len: usize,
    ) -> usize {
        let overhead = salt_prefix_len + prefix_len + padding_len;
        let threshold_input = payload_len + if payload_len == 0 { 0x27 } else { 0x37 };
        let threshold = (threshold_input * 25).div_ceil(75).max(0xc0);
        if overhead >= threshold {
            return padding_len;
        }
        let target = threshold
            .saturating_sub(salt_prefix_len + prefix_len)
            .min(self.pad_max + MAX_EXTRA_PADDING);
        if target > 0xfffe { padding_len } else { target }
    }

    pub(crate) fn fill_padding(&self, sequence: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.namespaces.prf_bytes(LABEL_PADDING, sequence, output);
        match self.generator {
            0 => {
                let bit_count = pick_u32(
                    self.namespaces.prf32(LABEL_BIT_PERCENT, sequence, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let scaled = bit_count as usize * 8;
                let rotate = if scaled <= 0x31 {
                    1
                } else if scaled <= 0x02ed {
                    (scaled + 0x32) / 100
                } else {
                    7
                };
                for (index, value) in output.iter_mut().enumerate() {
                    let original = *value;
                    let raw = original.wrapping_add(index as u8);
                    let table =
                        BIT_ROTATE_TABLE[rotate.max(1) * 16 + usize::from((raw ^ original) & 0x0f)];
                    *value = table.rotate_left(u32::from((raw ^ (original >> 4)) & 7));
                }
            }
            1 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let original = *value;
                    let bucket = original as usize % (self.g1 + self.g2 + self.g3);
                    *value = if bucket < self.g1 {
                        pick(u32::from(original.wrapping_add(index as u8)), 0x20, 0x7e) as u8
                    } else if bucket < self.g1 + self.g2 {
                        pick(u32::from(original ^ index as u8), 0x80, 0xbf) as u8
                    } else {
                        pick(
                            u32::from(original.wrapping_add((index * 7) as u8)),
                            0xc0,
                            0xff,
                        ) as u8
                    };
                }
            }
            2 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let low = (usize::from(*value & 0x0f) + self.g4 + (index & 1)) % 10;
                    let high = (usize::from(*value) + ((index & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            3 => {
                let mut motif = [0u8; 32];
                self.namespaces.prf_bytes(LABEL_MOTIF, sequence, &mut motif);
                let motif_len = (self.g5 * 4).max(4);
                let period = self.g6.max(5);
                let (mut block_offset, mut motif_offset) = (0, 0);
                for (index, value) in output.iter_mut().enumerate() {
                    if block_offset < period - 3 {
                        *value = ((self.g5 + 3) * index) as u8 ^ motif[motif_offset % motif.len()];
                    } else if block_offset < period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                    block_offset = (block_offset + 1) % period;
                    motif_offset = (motif_offset + 1) % motif_len;
                }
            }
            _ => unreachable!(),
        }
    }

    pub(crate) fn mix_padding_payload(
        &self,
        sequence: u32,
        padding: &mut [u8],
        payload: &mut [u8],
    ) {
        let length = padding.len().min(payload.len());
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => {
                    let stride = (self.mix_stride + round as usize % 3).max(1);
                    for offset in (self.mix_offset_base % stride..length).step_by(stride) {
                        std::mem::swap(&mut padding[offset], &mut payload[offset]);
                    }
                }
                1 => {
                    let block = self.mix_block;
                    let mut offset = (round as usize & 1) * block;
                    while offset + block <= length {
                        for index in offset..offset + block {
                            std::mem::swap(&mut padding[index], &mut payload[index]);
                        }
                        offset += block * 2;
                    }
                }
                2 => {
                    let stride = (self.mix_stride + round as usize % 3).max(1);
                    let mut offset = (self.namespaces.prf32(LABEL_MIX_OFFSET, sequence, round)
                        as usize
                        + self.mix_offset_base)
                        % stride;
                    while offset < length {
                        std::mem::swap(&mut padding[offset], &mut payload[offset]);
                        offset += stride;
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    fn shuffle_permutation(&self, rounds: u8, length: usize) -> Vec<usize> {
        let mut output: Vec<_> = (0..length).collect();
        for round in 0..u32::from(rounds.max(1)) {
            let domain = MIX_HANDSHAKE_DOMAIN + round;
            for index in 0..length {
                let raw = salt_shuffle_prf(self.namespaces.salt, domain, index as u32) as usize;
                let other = index + raw % (length - index);
                output.swap(index, other);
            }
        }
        output
    }

    pub(crate) fn write_salt_block(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        let permutation = self.shuffle_permutation(self.mix_rounds_handshake as u8, block.len());
        for index in 0..SALT_LEN {
            block[permutation[index]] = salt_mask(
                self.namespaces.salt,
                self.mix_stride_handshake as u8,
                index as u32,
            ) ^ salt[index];
        }
    }

    pub(crate) fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        let permutation = self.shuffle_permutation(self.mix_rounds_handshake as u8, block.len());
        let mut salt = [0u8; SALT_LEN];
        for index in 0..SALT_LEN {
            salt[index] = salt_mask(
                self.namespaces.salt,
                self.mix_stride_handshake as u8,
                index as u32,
            ) ^ block[permutation[index]];
        }
        salt
    }
}

fn salt_shuffle_prf(namespace: u64, domain: u32, index: u32) -> u32 {
    let rdx = u64::from(index).wrapping_mul(COEF_B).wrapping_add(ADD_B);
    let rdi = namespace ^ 0xdaa66d2c7ddf743f;
    let rsi = u64::from(domain).wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let mixed = splitmix64(rdx ^ rdi ^ rsi);
    (mixed ^ (mixed >> 32)) as u32
}

fn salt_mask(namespace: u64, stride: u8, index: u32) -> u8 {
    let raw = prf32_fold(
        namespace,
        LABEL_MOTIF,
        u64::from(MIX_HANDSHAKE_DOMAIN),
        u64::from(index),
    );
    (index as u8).wrapping_mul(stride) ^ raw as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_block_round_trip() {
        let profile = Profile::new(b"correct horse battery staple");
        let salt = [0x5a; SALT_LEN];
        let mut block = vec![0u8; profile.salt_block_len];
        profile.fill_padding(u32::MAX, &mut block);
        profile.write_salt_block(&salt, &mut block);
        assert_eq!(profile.extract_salt(&block), salt);
    }

    #[test]
    fn mixing_is_its_own_inverse() {
        let profile = Profile::new(b"correct horse battery staple");
        let mut padding = vec![1u8; 128];
        let mut payload = vec![2u8; 192];
        let original_padding = padding.clone();
        let original_payload = payload.clone();
        profile.mix_padding_payload(7, &mut padding, &mut payload);
        profile.mix_padding_payload(7, &mut padding, &mut payload);
        assert_eq!(padding, original_padding);
        assert_eq!(payload, original_payload);
    }

    #[test]
    fn matches_upstream_profile_vector() {
        let profile = Profile::new(b"correct horse battery staple");
        assert_eq!(profile.salt_block_len, 117);
        assert_eq!(profile.record_prefix_len(0), 65);
        assert_eq!(profile.record_prefix_len(7), 52);
        assert_eq!(profile.chunk_payload_limit(0, profile.chunk_initial), 1133);
        assert_eq!(profile.chunk_payload_limit(7, profile.chunk_initial), 1156);
        assert_eq!(
            profile.padding_len(
                0,
                123,
                profile.record_prefix_len(0),
                profile.salt_block_len - SALT_LEN,
                profile.salt_block_len,
            ),
            914
        );
        assert_eq!(
            profile.padding_len(7, 123, profile.record_prefix_len(7), 0, 0),
            372
        );

        let mut padding = [0u8; 64];
        profile.fill_padding(7, &mut padding);
        assert_eq!(
            to_hex(&padding),
            "6d9dae766d39305c45b5964e453432d03dcdfe261d35331715e526fef53336cbcd3d0ed6cd313069a55576aea53734f69d6d5e867d39326c7585865e55383655"
        );
        let salt: [u8; SALT_LEN] = std::array::from_fn(|index| index as u8);
        let mut block = vec![0u8; profile.salt_block_len];
        profile.fill_padding(u32::MAX, &mut block);
        profile.write_salt_block(&salt, &mut block);
        assert_eq!(
            to_hex(&block),
            "a6a3db24ac3637558e8be31c84363306f61c8b74dc38374fdedb5301343738d5068124840c37314c6e6b3bfc6468398056532bd4bc39358b173ef30c94313601e6e39b64ecd9394ececba35cc43439e536a64bb41c3034981e1b13ec7438354d6e433bc44c303529aed6c33ca43230ed9693eb14fc"
        );
    }

    fn to_hex(input: &[u8]) -> String {
        input.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
