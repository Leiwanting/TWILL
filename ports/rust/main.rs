// TWILL v0.13.0.0 reference port to Rust (single file, std only).
use std::convert::TryInto;
// 128-bit block, 256-bit key, 16-round SPN over GF(2^8) (poly 0x11D).
// Dynamic per-round S-boxes (HMAC-SHA256/SHA256 derived), dynamic byte
// permutation from 576 Latin squares + post-permutation, 16x16 Cauchy MDS.
// AEAD: SIV (HMAC-SHA256 tag) + CTR.
//
// Build: rustc -O main.rs -o twill_rs && ./twill_rs kat

const ROUNDS: usize = 16;
const STIR: usize = 6;

const S0_HEX: &str = "5A53F299AA9431D89AF4FFB9C1611DF3B289B350647EAD740140A5B86F0756837A9185E1861A71B63F0AA05F7FBF8BCCE909C5C72B0C51A2E83BF0DE68A6AE6DC6AB6547B71B9D1E34008AA9117D1CBE8C323E44B1EDC08F5CBAB439FA10CF58C913BDEF67F718A45E4D27698D98CE823503EABBD5DA048E0DC4A8D1FC469721E4AC6616C34F20D6E03D76785737EC905B491512062A19145DF6234593EB48D91F0E42417005A317F933AFC8FDE29C2D43292E81636B952CFEC2A1384C0F252455592279CB6ED04BBC2630E6F5CAD73A3C360B2F6CEEF1F8E380CD87B0545208A77796DD4ADFD2D4D37B629273846088DB9F9B6AE5FBB502E74EDC727C9E7528";
const S1_HEX: &str = "02B9BA9F0F348C7A28DCCD79C0F06043BB5A0B7157B5D5FF7DBCED6949CF9505AAFD09A0674F1590235335656E25D7EF9AAF509E3EF72C4D4538471F5C99F84BF662C78F770326DDB33C1A97012AB6CCCEE76C9C6822A363D68B91CB7E042E0066FB1C3DD95B29441DF3179BF4410A8ECAD242E3DA5ED1BF5652D3B02DF155BDB27359A4877475E94AA9A7A624B1AE8A6AE60DB83B064C1BB776AB8D80B4F272E284EED4C66D399D89A56BC59336FC88DBC83A70134E085F2F195DECE4D812FA16FE980E64DEA83FE17FAC921E966F14C18358611182C378A2F9857BC20CD0E8AD0794203037A1EB54E04632217CE52B86BEC9EA3127DF81511848C43310F540";
const PBOX: [u8; 16] = [15, 7, 1, 8, 9, 12, 2, 5, 4, 13, 11, 0, 10, 14, 6, 3];
const Y16: [u8; 16] = [116, 163, 91, 84, 58, 28, 148, 86, 195, 55, 183, 95, 173, 154, 73, 147];

fn hex_to_vec(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&b[2 * i..2 * i + 2]).unwrap(), 16).unwrap())
        .collect()
}
fn hx<const N: usize>(s: &str) -> [u8; N] {
    hex_to_vec(s).try_into().unwrap()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02X}", x)).collect()
}

// ------------------------------------------------------------------ GF(2^8)
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r: u8 = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    r
}
fn gf_pow(mut x: u8, mut e: u32) -> u8 {
    let mut r: u8 = 1;
    while e > 0 {
        if e & 1 != 0 {
            r = gf_mul(r, x);
        }
        x = gf_mul(x, x);
        e >>= 1;
    }
    r
}
fn gf_inv(x: u8) -> u8 {
    if x == 0 {
        0
    } else {
        gf_pow(x, 254)
    }
}

/// 常数时间 GF(2^8) 乘法（无秘密分支）。
fn gf_mul_ct(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= 0u8.wrapping_sub(b & 1) & a;
        let hi = 0u8.wrapping_sub(a >> 7) & 0x1D;
        a = (a << 1) ^ hi;
        b >>= 1;
    }
    r
}

/// 常数时间 8-bit 查表：全表扫描 + 掩码选择。
fn ct_lookup(tab: &[u8; 256], x: u8) -> u8 {
    let mut r = 0u8;
    for i in 0..256 {
        let d = (i as u8) ^ x;
        let m = ((d as i32 - 1) >> 31) as u8;   // 0xFF if d==0 else 0
        r ^= m & tab[i];
    }
    r
}

fn mask_eq(a: u8, b: u8) -> u8 { ((((a ^ b) as i32) - 1) >> 31) as u8 }

struct Tables {
    mds_fwd: [[u8; 16]; 16],
    mds_bwd: [[u8; 16]; 16],
}

fn invert_matrix(m: &[[u8; 16]; 16]) -> [[u8; 16]; 16] {
    let mut a = [[0u8; 32]; 16];
    for i in 0..16 {
        for j in 0..16 {
            a[i][j] = m[i][j];
        }
        a[i][16 + i] = 1;
    }
    for col in 0..16 {
        let mut p = col;
        while a[p][col] == 0 {
            p += 1;
        }
        a.swap(col, p);
        let inv = gf_inv(a[col][col]);
        for j in 0..32 {
            a[col][j] = gf_mul(a[col][j], inv);
        }
        for r in 0..16 {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                for j in 0..32 {
                    a[r][j] ^= gf_mul(f, a[col][j]);
                }
            }
        }
    }
    let mut out = [[0u8; 16]; 16];
    for i in 0..16 {
        for j in 0..16 {
            out[i][j] = a[i][16 + j];
        }
    }
    out
}

fn build_tables() -> Tables {
    let mut mds = [[0u8; 16]; 16];
    for i in 0..16 {
        for j in 0..16 {
            mds[i][j] = gf_inv((i as u8) ^ Y16[j]);
        }
    }
    let mut mds_fwd = [[0u8; 16]; 16];
    for i in 0..16 {
        for j in 0..16 {
            mds_fwd[i][j] = mds[i][PBOX[j] as usize];
        }
    }
    let inv = invert_matrix(&mds);
    let mut mds_bwd = [[0u8; 16]; 16];
    for i in 0..16 {
        for j in 0..16 {
            mds_bwd[i][j] = inv[PBOX[i] as usize][j];
        }
    }
    Tables { mds_fwd, mds_bwd }
}

// ------------------------------------------------------------------ SHA-256
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = sha256(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = sha256_parts(&[&ipad, msg]);
    sha256_parts(&[&opad, &inner])
}

// ------------------------------------------------------------------ key schedule
fn rotl32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

fn sub_word32(x: u32, s0: &[u8; 256], s1: &[u8; 256]) -> u32 {
    let b0 = ((x >> 24) & 255) as u8;
    let b1 = ((x >> 16) & 255) as u8;
    let b2 = ((x >> 8) & 255) as u8;
    let b3 = (x & 255) as u8;
    ((ct_lookup(s0, b0) as u32) << 24) | ((ct_lookup(s1, b1) as u32) << 16)
        | ((ct_lookup(s0, b2) as u32) << 8) | (ct_lookup(s1, b3) as u32)
}

fn rc_word(r: u32, i: u32, s0: &[u8; 256], s1: &[u8; 256]) -> u32 {
    let c = (r + 1).wrapping_mul(0x9E3779B9) ^ i.wrapping_mul(0x85EBCA6B) ^ 0x243F6A88;
    let c = sub_word32(c, s0, s1) ^ rotl32(c, 13);
    c ^ ((r << 16) | (i << 8))
}

fn f_mix(x: u32, rc: u32, s0: &[u8; 256], s1: &[u8; 256]) -> u32 {
    rotl32(sub_word32(x, s0, s1), 11) ^ rc
}

fn key_schedule(master: &[u8; 32], s0: &[u8; 256], s1: &[u8; 256]) -> Vec<[u8; 16]> {
    let mut w = [0u32; 8];
    for i in 0..8 {
        w[i] = u32::from_be_bytes([master[4 * i], master[4 * i + 1], master[4 * i + 2], master[4 * i + 3]]);
    }
    let mut rk = vec![[0u8; 16]; ROUNDS + 1];
    for r in 0..=ROUNDS {
        for t in 0..STIR {
            for i in 0..8 {
                let rc = rc_word(r as u32, ((i + t) % 8) as u32, s0, s1);
                w[i] ^= f_mix(w[(i + 1) % 8], rc, s0, s1);
            }
        }
        for k in 0..16 {
            let sh = 24 - 8 * (k % 4);
            let a = ((w[k / 4] >> sh) & 255) as u8;
            let b = ((w[4 + k / 4] >> sh) & 255) as u8;
            rk[r][k] = a ^ b;
        }
    }
    rk
}

// ------------------------------------------------------------------ Latin squares
fn perms4() -> Vec<[u8; 4]> {
    let mut out = Vec::new();
    let mut a = [0u8, 1, 2, 3];
    fn rec(a: &mut [u8; 4], k: usize, out: &mut Vec<[u8; 4]>) {
        if k == 4 {
            out.push(*a);
            return;
        }
        for i in k..4 {
            a.swap(k, i);
            rec(a, k + 1, out);
            a.swap(k, i);
        }
    }
    rec(&mut a, 0, &mut out);
    out.sort();        // lexicographic (matches itertools.permutations order)
    out
}

fn latin4_squares() -> Vec<[[u8; 4]; 4]> {
    let perms = perms4();
    let ident = [0u8, 1, 2, 3];
    let mut base: Vec<[[u8; 4]; 4]> = Vec::new();
    for r2 in &perms {
        if (0..4).any(|i| r2[i] == i as u8) {
            continue;
        }
        for r3 in &perms {
            let mut ok = true;
            for i in 0..4 {
                let a = i as u8;
                let b = r2[i];
                let c = r3[i];
                if a == b || a == c || b == c {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            let mut r4 = [0u8; 4];
            for i in 0..4 {
                r4[i] = 6 - (i as u8) - r2[i] - r3[i];
            }
            let mut seen = [false; 4];
            let mut ok4 = true;
            for &v in &r4 {
                if v > 3 || seen[v as usize] {
                    ok4 = false;
                    break;
                }
                seen[v as usize] = true;
            }
            if !ok4 {
                continue;
            }
            for i in 0..4 {
                let mut s = [false; 4];
                s[i] = true;
                s[r2[i] as usize] = true;
                s[r3[i] as usize] = true;
                s[r4[i] as usize] = true;
                if !s.iter().all(|&x| x) {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            base.push([ident, *r2, *r3, r4]);
        }
    }
    let mut out: Vec<[[u8; 4]; 4]> = Vec::new();
    let mut seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    for sig in &perms {
        for l in &base {
            let mut ls = [[0u8; 4]; 4];
            for c in 0..4 {
                for j in 0..4 {
                    ls[c][j] = sig[l[c][j] as usize];
                }
            }
            let mut key = [0u8; 16];
            for c in 0..4 {
                for j in 0..4 {
                    key[4 * c + j] = ls[c][j];
                }
            }
            if seen.insert(key) {
                out.push(ls);
            }
        }
    }
    out
}

// ------------------------------------------------------------------ dynamic ctx
struct ByteStream<'a> {
    buf: Vec<u8>,
    prk: &'a [u8; 32],
    r: u8,
    tag: &'a [u8],
}
impl<'a> ByteStream<'a> {
    fn new(prk: &'a [u8; 32], r: u8, tag: &'a [u8]) -> Self {
        ByteStream { buf: Vec::new(), prk, r, tag }
    }
    fn sb(&mut self, i: usize) -> u8 {
        while self.buf.len() <= i {
            let ctr = (self.buf.len() / 32) as u8;
            let blk = sha256_parts(&[self.prk.as_slice(), self.tag, &[self.r], &[ctr]]);
            self.buf.extend_from_slice(&blk);
        }
        self.buf[i]
    }
}

fn cycle_ok(pb: &[u8; 16]) -> bool {
    let mut seen = [false; 16];
    let mut cur = 0usize;
    let mut n = 0;
    while !seen[cur] {
        seen[cur] = true;
        cur = pb[cur] as usize;
        n += 1;
    }
    n == 16 && cur == 0 && seen.iter().all(|&x| x)
}
fn complete_ok(pb: &[u8; 16]) -> bool {
    for c in 0..4 {
        let mut s = std::collections::HashSet::new();
        for j in 0..4 {
            s.insert(pb[4 * c + j] >> 2);
        }
        if s.len() != 4 {
            return false;
        }
    }
    true
}

fn derive_pbox(prk: &[u8; 32], r: u8, used: &mut std::collections::HashSet<[u8; 16]>, latin: &[[[u8; 4]; 4]]) -> ([u8; 16], [u8; 16]) {
    let mut bs = ByteStream::new(prk, r, b"TWILL-P2");
    let idx = (((bs.sb(0) as usize) << 8) | bs.sb(1) as usize) % latin.len();
    let l = &latin[idx];
    for attempt in 0..512usize {
        let mut off = 2 + attempt * 12;
        let mut pb = [0u8; 16];
        let mut n = 0;
        for c in 0..4 {
            let mut cols = [0u8, 1, 2, 3];
            for i in (1..=3).rev() {
                let j = bs.sb(off) as usize % (i + 1);
                off += 1;
                cols.swap(i, j);
            }
            for &col in cols.iter() {
                pb[n] = 4 * col + l[c][col as usize];
                n += 1;
            }
        }
        if !cycle_ok(&pb) || !complete_ok(&pb) {
            continue;
        }
        if used.contains(&pb) {
            continue;
        }
        used.insert(pb);
        let mut pi = [0u8; 16];
        for j in 0..16 {
            pi[pb[j] as usize] = j as u8;
        }
        return (pb, pi);
    }
    panic!("TWILL-P derivation failed");
}

fn derive_postperm(prk: &[u8; 32], r: u8, used: &mut std::collections::HashSet<[u8; 16]>) -> ([u8; 16], [u8; 16]) {
    let mut bs = ByteStream::new(prk, r, b"TWILL-P2-R");
    for attempt in 0..64usize {
        let mut off = attempt * 15;
        let mut rp = [0u8; 16];
        for i in 0..16 {
            rp[i] = i as u8;
        }
        for i in (1..=15).rev() {
            let j = bs.sb(off) as usize % (i + 1);
            off += 1;
            rp.swap(i, j);
        }
        if rp == [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            continue;
        }
        if used.contains(&rp) {
            continue;
        }
        used.insert(rp);
        let mut rpi = [0u8; 16];
        for i in 0..16 {
            rpi[rp[i] as usize] = i as u8;
        }
        return (rp, rpi);
    }
    panic!("TWILL-P2-R derivation failed");
}

fn gbit(z: &[u8], k: usize) -> u8 {
    (z[k / 8] >> (7 - (k % 8))) & 1
}

fn aff_from_bits(z: &[u8], off: usize) -> [u8; 8] {
    let mut l = [[0u8; 8]; 8];
    let mut u = [[0u8; 8]; 8];
    for i in 0..8 {
        l[i][i] = 1;
        u[i][i] = 1;
    }
    let mut k = 0;
    for i in 0..8 {
        for j in 0..i {
            l[i][j] = gbit(z, off + k);
            k += 1;
        }
    }
    for i in 0..8 {
        for j in i + 1..8 {
            u[i][j] = gbit(z, off + k);
            k += 1;
        }
    }
    let mut a = [[0u8; 8]; 8];
    for i in 0..8 {
        for j in 0..8 {
            let mut s = 0u8;
            for t in 0..8 {
                s ^= l[i][t] & u[t][j];
            }
            a[i][j] = s;
        }
    }
    let mut cols = [0u8; 8];
    for c in 0..8 {
        let mut v = 0u8;
        for r in 0..8 {
            v |= a[r][c] << r;
        }
        cols[c] = v;
    }
    cols
}

fn affine_tab(cols: &[u8; 8]) -> [u8; 256] {
    let mut tab = [0u8; 256];
    for x in 0..256 {
        let mut v = 0u8;
        for i in 0..8 {
            if (x >> i) & 1 != 0 {
                v ^= cols[i];
            }
        }
        tab[x] = v;
    }
    tab
}

#[allow(dead_code)]
struct Ctx {
    rk: Vec<[u8; 16]>,
    sbox: Vec<[[u8; 256]; 2]>,
    sbox_inv: Vec<[[u8; 256]; 2]>,
    pb: Vec<[u8; 16]>,
    pbi: Vec<[u8; 16]>,
    rp: Vec<[u8; 16]>,
    rpi: Vec<[u8; 16]>,
}

fn dyn_ctx(rk: Vec<[u8; 16]>, latin: &[[[u8; 4]; 4]]) -> Ctx {
    let mut pb = vec![[0u8; 16]; ROUNDS + 1];
    let mut pbi = vec![[0u8; 16]; ROUNDS + 1];
    let mut rp = vec![[0u8; 16]; ROUNDS + 1];
    let mut rpi = vec![[0u8; 16]; ROUNDS + 1];
    let mut used_pb = std::collections::HashSet::new();
    let mut used_rp = std::collections::HashSet::new();
    let mut prks: Vec<[u8; 32]> = Vec::with_capacity(ROUNDS + 1);
    for r in 0..=ROUNDS {
        let mut head = [0u8; 32];
        if r == 0 {
            head[..16].copy_from_slice(&rk[0]);
            head[16..].copy_from_slice(&rk[0]);
        } else {
            head[..16].copy_from_slice(&rk[r - 1]);
            head[16..].copy_from_slice(&rk[r]);
        }
        let prk = hmac_sha256(b"TWILL-DYN-v1", &head);
        prks.push(prk);
        let (p, pi) = derive_pbox(&prk, r as u8, &mut used_pb, latin);
        pb[r] = p;
        pbi[r] = pi;
        let (q, qi) = derive_postperm(&prk, r as u8, &mut used_rp);
        rp[r] = q;
        rpi[r] = qi;
    }
    let mut sbox = vec![[[0u8; 256]; 2]; ROUNDS + 1];
    let mut sbox_inv = vec![[[0u8; 256]; 2]; ROUNDS + 1];
    for r in 1..=ROUNDS {
        let prk = &prks[r];
        let z0 = sha256_parts(&[prk.as_slice(), b"TWILL-DYN", &[r as u8], &[0]]);
        let z1 = sha256_parts(&[prk.as_slice(), b"TWILL-DYN", &[r as u8], &[1]]);
        let mut z = [0u8; 64];
        z[..32].copy_from_slice(&z0);
        z[32..].copy_from_slice(&z1);
        for t in 0..2 {
            let base = 20 * t;
            let k1 = z[base];
            let beta = z[base + 2];
            let c1 = aff_from_bits(&z, (base + 3) * 8);
            let a1 = affine_tab(&c1);
            let mut tab = [0u8; 256];
            for v in 0..256 {
                let p = gf_pow((v as u8) ^ k1, 254);
                tab[v] = a1[p as usize] ^ beta;
            }
            sbox[r][t] = tab;
            let mut inv = [0u8; 256];
            for i in 0..256 {
                inv[tab[i] as usize] = i as u8;
            }
            sbox_inv[r][t] = inv;
        }
    }
    Ctx { rk, sbox, sbox_inv, pb, pbi, rp, rpi }
}

// ------------------------------------------------------------------ round layer
fn sub_bytes(st: &mut [u8; 16], r: usize, ctx: &Ctx, inv: bool) {
    for i in 0..16 {
        let t = ((i + 4 * (r % 4)) % 16) as usize;
        let tt = ctx_weave(t);
        let tab = if inv { &ctx.sbox_inv[r][tt] } else { &ctx.sbox[r][tt] };
        st[i] = ct_lookup(tab, st[i]);
    }
}
fn ctx_weave(i: usize) -> usize {
    let t = ((i % 4) + (i / 4)) % 4;
    if t == 1 || t == 2 { 1 } else { 0 }
}

fn permute_fwd(x: &[u8; 16], r: usize, ctx: &Ctx, tb: &Tables) -> [u8; 16] {
    let mut y = [0u8; 16];
    for i in 0..16 {
        let mut acc = 0u8;
        for p in 0..16 {
            acc ^= gf_mul_ct(tb.mds_fwd[ctx.rp[r][i] as usize][ctx.pbi[r][p] as usize], x[p]);
        }
        y[i] = acc;
    }
    y
}
fn permute_inv(y: &[u8; 16], r: usize, ctx: &Ctx, tb: &Tables) -> [u8; 16] {
    let mut x = [0u8; 16];
    for i in 0..16 {
        let mut acc = 0u8;
        for q in 0..16 {
            acc ^= gf_mul_ct(tb.mds_bwd[ctx.pbi[r][i] as usize][ctx.rp[r][q] as usize], y[q]);
        }
        x[i] = acc;
    }
    x
}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = a[i] ^ b[i];
    }
    o
}

fn encrypt_ctx(pt: &[u8; 16], ctx: &Ctx, tb: &Tables) -> [u8; 16] {
    let mut st = xor16(pt, &ctx.rk[0]);
    st = permute_fwd(&st, 0, ctx, tb);
    for r in 1..=ROUNDS {
        sub_bytes(&mut st, r, ctx, false);
        if r < ROUNDS {
            st = permute_fwd(&st, r, ctx, tb);
        }
        st = xor16(&st, &ctx.rk[r]);
    }
    st
}

fn decrypt_ctx(ct: &[u8; 16], ctx: &Ctx, tb: &Tables) -> [u8; 16] {
    let mut st = xor16(ct, &ctx.rk[ROUNDS]);
    sub_bytes(&mut st, ROUNDS, ctx, true);
    for r in (1..ROUNDS).rev() {
        st = xor16(&st, &ctx.rk[r]);
        st = permute_inv(&st, r, ctx, tb);
        sub_bytes(&mut st, r, ctx, true);
    }
    st = permute_inv(&st, 0, ctx, tb);
    st = xor16(&st, &ctx.rk[0]);
    st
}

fn encrypt_block(pt: &[u8; 16], key: &[u8; 32], s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> [u8; 16] {
    let rk = key_schedule(key, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    encrypt_ctx(pt, &ctx, tb)
}

fn decrypt_block(ct: &[u8; 16], key: &[u8; 32], s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> [u8; 16] {
    let rk = key_schedule(key, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    decrypt_ctx(ct, &ctx, tb)
}

// ------------------------------------------------------------------ AEAD
fn siv_msg(nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(&(pt.len() as u64).to_be_bytes());
    out.extend_from_slice(pt);
    out
}

fn add_counter(tag: &[u8; 16], i: u64) -> [u8; 16] {
    let mut b = *tag;
    let mut carry = i;
    for j in (0..16).rev() {
        if carry == 0 {
            break;
        }
        let v = (b[j] as u64) + (carry & 0xFF);
        b[j] = v as u8;
        carry = (carry >> 8) + (v >> 8);
    }
    b
}

fn seal(key: &[u8; 32], nonce: &[u8], pt: &[u8], aad: &[u8], s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> Vec<u8> {
    let prk = hmac_sha256(b"TWILL-SIV-DOMAIN", key);
    let mk = sha256_parts(&[&prk, b"mac"]);
    let ekv = sha256_parts(&[&prk, b"enc"]);
    let mut ek = [0u8; 32];
    ek.copy_from_slice(&ekv);
    let msg = siv_msg(nonce, aad, pt);
    let h = hmac_sha256(&mk, &msg);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h[..16]);
    let nb = (pt.len() + 15) / 16;
    let rk = key_schedule(&ek, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    let mut ks = Vec::with_capacity(nb * 16);
    for i in 0..nb {
        let blk = add_counter(&tag, i as u64);
        let ksb = encrypt_ctx(&blk, &ctx, tb);
        ks.extend_from_slice(&ksb);
    }
    let mut out = vec![0u8; pt.len() + 16];
    for i in 0..pt.len() {
        out[i] = pt[i] ^ ks[i];
    }
    out[pt.len()..].copy_from_slice(&tag);
    out
}

fn open(key: &[u8; 32], nonce: &[u8], sealed: &[u8], aad: &[u8], s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> Result<Vec<u8>, &'static str> {
    if sealed.len() < 16 {
        return Err("short");
    }
    let ct = &sealed[..sealed.len() - 16];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sealed[sealed.len() - 16..]);
    let prk = hmac_sha256(b"TWILL-SIV-DOMAIN", key);
    let mk = sha256_parts(&[&prk, b"mac"]);
    let ekv = sha256_parts(&[&prk, b"enc"]);
    let mut ek = [0u8; 32];
    ek.copy_from_slice(&ekv);
    let nb = (ct.len() + 15) / 16;
    let rk = key_schedule(&ek, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    let mut pt = vec![0u8; ct.len()];
    for i in 0..nb {
        let blk = add_counter(&tag, i as u64);
        let ksb = encrypt_ctx(&blk, &ctx, tb);
        for j in 0..16 {
            if i * 16 + j < ct.len() {
                pt[i * 16 + j] = ct[i * 16 + j] ^ ksb[j];
            }
        }
    }
    let msg = siv_msg(nonce, aad, &pt);
    let h = hmac_sha256(&mk, &msg);
    if &h[..16] != &tag[..] {
        return Err("auth failed");
    }
    Ok(pt)
}

fn ctr_stream(key: &[u8; 32], nonce: &[u8; 12], nblocks: usize, s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> Vec<u8> {
    let rk = key_schedule(key, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    let mut out = Vec::with_capacity(nblocks * 16);
    for i in 0..nblocks {
        let mut blk = [0u8; 16];
        blk[..12].copy_from_slice(nonce);
        blk[12..].copy_from_slice(&(i as u32).to_be_bytes());
        out.extend_from_slice(&encrypt_ctx(&blk, &ctx, tb));
    }
    out
}


// ------------------------------------------------------------------ masked (ISW)
enum Rng { Os(std::fs::File), Xor(u64) }
impl Rng {
    /// 默认：OS 随机源（/dev/urandom），与 Python secrets.SystemRandom 同口径。
    fn os() -> Self {
        Rng::Os(std::fs::File::open("/dev/urandom").expect("open /dev/urandom"))
    }
    /// 可复现测试用的 xorshift64（**不是** CSPRNG）。
    fn xorshift(seed: u64) -> Self { Rng::Xor(seed | 1) }
    fn next_u64(&mut self) -> u64 {
        match self {
            Rng::Os(f) => {
                use std::io::Read;
                let mut b = [0u8; 8];
                f.read_exact(&mut b).expect("read /dev/urandom");
                u64::from_le_bytes(b)
            }
            Rng::Xor(s) => {
                let mut x = *s;
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                *s = x; x
            }
        }
    }
    fn byte(&mut self) -> u8 { (self.next_u64() >> 32) as u8 }
    fn bit(&mut self) -> u8 { ((self.next_u64() >> 32) as u8) & 1 }
}

fn isw_share(rng: &mut Rng, d: usize, v: u8) -> Vec<u8> {
    let mut s = vec![0u8; d + 1];
    let mut x = 0u8;
    for i in 0..d { s[i] = rng.byte(); x ^= s[i]; }
    s[d] = v ^ x;
    s
}
fn isw_unshare(s: &[u8]) -> u8 { let mut x = 0u8; for v in s { x ^= *v; } x }

fn isw_and(rng: &mut Rng, a: &[u8], b: &[u8]) -> Vec<u8> {
    let n = a.len();
    let mut c = vec![0u8; n];
    for i in 0..n { c[i] = a[i] & b[i]; }
    for i in 0..n {
        for j in i + 1..n {
            let r = rng.bit();
            c[i] ^= r ^ (a[i] & b[j]);
            c[j] ^= r ^ (a[j] & b[i]);
        }
    }
    c
}

/// ANF of an S-box (Möbius): for each output bit, a list of monomials (bit indices).
fn anf_circuit(sbox: &[u8; 256]) -> Vec<Vec<Vec<usize>>> {
    let mut out = Vec::with_capacity(8);
    for k in 0..8 {
        let mut c = [0u8; 256];
        for x in 0..256 { c[x] = (sbox[x] >> k) & 1; }
        for i in 0..8 {
            for m in 0..256 {
                if (m >> i) & 1 != 0 { c[m] ^= c[m ^ (1 << i)]; }
            }
        }
        let mut monos = Vec::new();
        for m in 0..256 {
            if c[m] != 0 {
                let mut mm = Vec::new();
                for j in 0..8 { if (m >> j) & 1 != 0 { mm.push(j); } }
                monos.push(mm);
            }
        }
        out.push(monos);
    }
    out
}

fn eval_anf(rng: &mut Rng, anf: &Vec<Vec<Vec<usize>>>, x: &Vec<Vec<u8>>, n: usize) -> Vec<Vec<u8>> {
    let mut y = vec![vec![0u8; n]; 8];
    for k in 0..8 {
        for mono in &anf[k] {
            if mono.is_empty() { y[k][0] ^= 1; continue; }
            let mut v = x[mono[0]].clone();
            for t in 1..mono.len() { v = isw_and(rng, &v, &x[mono[t]]); }
            for q in 0..n { y[k][q] ^= v[q]; }
        }
    }
    y
}

fn permute_masked(st: &Vec<Vec<u8>>, r: usize, ctx: &Ctx, tb: &Tables, n: usize) -> Vec<Vec<u8>> {
    let pb = &ctx.pb[r];
    let rp = &ctx.rp[r];
    let mut src = vec![vec![0u8; n]; 16];
    for j in 0..16 {
        for p in 0..16 {
            let m = mask_eq(pb[j], p as u8);
            for q in 0..n { src[j][q] ^= m & st[p][q]; }
        }
    }
    let mut o = vec![vec![0u8; n]; 16];
    for i in 0..16 {
        for j in 0..16 {
            let coef = tb.mds_fwd[i][j];
            for q in 0..n { o[i][q] ^= gf_mul_ct(coef, src[j][q]); }
        }
    }
    let mut out = vec![vec![0u8; n]; 16];
    for i in 0..16 {
        for p in 0..16 {
            let m = mask_eq(rp[i], p as u8);
            for q in 0..n { out[i][q] ^= m & o[p][q]; }
        }
    }
    out
}

fn encrypt_block_masked(pt: &[u8; 16], key: &[u8; 32], d: usize, rng: &mut Rng, s0: &[u8; 256], s1: &[u8; 256], latin: &[[[u8; 4]; 4]], tb: &Tables) -> [u8; 16] {
    let rk = key_schedule(key, s0, s1);
    let ctx = dyn_ctx(rk, latin);
    let n = d + 1;
    let mut st: Vec<Vec<u8>> = (0..16).map(|i| isw_share(rng, d, pt[i])).collect();
    for i in 0..16 { st[i][0] ^= ctx.rk[0][i]; }
    st = permute_masked(&st, 0, &ctx, tb, n);
    let mut anfs = Vec::new();
    for r in 1..=ROUNDS {
        anfs.push([anf_circuit(&ctx.sbox[r][0]), anf_circuit(&ctx.sbox[r][1])]);
    }
    for r in 1..=ROUNDS {
        let mut o: Vec<Vec<u8>> = vec![vec![0u8; n]; 16];
        for i in 0..16 {
            let t = ctx_weave((i + 4 * (r % 4)) % 16);
            let mut x = vec![vec![0u8; n]; 8];
            for k in 0..8 {
                for q in 0..n { x[k][q] = (st[i][q] >> k) & 1; }
            }
            let y = eval_anf(rng, &anfs[r - 1][t], &x, n);
            let mut sh = vec![0u8; n];
            for q in 0..n {
                let mut v = 0u8;
                for k in 0..8 { v |= y[k][q] << k; }
                sh[q] = v;
            }
            o[i] = sh;
        }
        st = o;
        if r < ROUNDS { st = permute_masked(&st, r, &ctx, tb, n); }
        for i in 0..16 { st[i][0] ^= ctx.rk[r][i]; }
    }
    let mut out = [0u8; 16];
    for i in 0..16 { out[i] = isw_unshare(&st[i]); }
    out
}

fn main() {
    let s0v = hex_to_vec(S0_HEX);
    let s1v = hex_to_vec(S1_HEX);
    let mut s0 = [0u8; 256];
    let mut s1 = [0u8; 256];
    s0.copy_from_slice(&s0v);
    s1.copy_from_slice(&s1v);
    let latin = latin4_squares();
    assert_eq!(latin.len(), 576);
    let tb = build_tables();

    let k0: [u8; 32] = hx("0000000000000000000000000000000000000000000000000000000000000000");
    let k1: [u8; 32] = hx("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
    let k2: [u8; 32] = hx("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    let k3: [u8; 32] = hx("CAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF");
    let pt0: [u8; 16] = hx("00000000000000000000000000000000");
    let pt1: [u8; 16] = hx("00112233445566778899AABBCCDDEEFF");
    let pt2: [u8; 16] = hx("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    let pt3: [u8; 16] = hx("13579BDF2468ACE013579BDF2468ACE0");
    println!("KAT {}", to_hex(&encrypt_block(&pt0, &k0, &s0, &s1, &latin, &tb)));
    println!("KAT {}", to_hex(&encrypt_block(&pt1, &k1, &s0, &s1, &latin, &tb)));
    println!("KAT {}", to_hex(&encrypt_block(&pt2, &k2, &s0, &s1, &latin, &tb)));
    println!("KAT {}", to_hex(&encrypt_block(&pt3, &k3, &s0, &s1, &latin, &tb)));
    let c1 = encrypt_block(&pt1, &k1, &s0, &s1, &latin, &tb);
    println!("DEC {}", if decrypt_block(&c1, &k1, &s0, &s1, &latin, &tb) == pt1 { "OK" } else { "FAIL" });
    let mut rng1 = Rng::xorshift(1);
    println!("MASKED1 {}", if encrypt_block_masked(&pt1, &k1, 1, &mut rng1, &s0, &s1, &latin, &tb) == c1 { "OK" } else { "FAIL" });
    let mut rng2 = Rng::xorshift(2);
    println!("MASKED2 {}", if encrypt_block_masked(&pt1, &k1, 2, &mut rng2, &s0, &s1, &latin, &tb) == c1 { "OK" } else { "FAIL" });
    let mut rngos = Rng::os();
    println!("MASKED_CSPRNG {}", if encrypt_block_masked(&pt1, &k1, 1, &mut rngos, &s0, &s1, &latin, &tb) == c1 { "OK" } else { "FAIL" });
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hex_to_vec("00112233445566778899AABB"));
    println!("CTR {}", to_hex(&ctr_stream(&k1, &nonce, 2, &s0, &s1, &latin, &tb)));
    let pt32v = hex_to_vec("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    let sealed = seal(&k1, &nonce, &pt32v, b"TWILL-128-aad", &s0, &s1, &latin, &tb);
    println!("SEAL {}", to_hex(&sealed));
    match open(&k1, &nonce, &sealed, b"TWILL-128-aad", &s0, &s1, &latin, &tb) {
        Ok(pt) => println!("OPEN {}", to_hex(&pt)),
        Err(e) => println!("OPEN ERR {}", e),
    }
}
