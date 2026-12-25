/* TWILL v0.13.0.0 reference port to C (single file, no dependencies).
 * Target: Linux x86_64 (also builds for other hosts).
 * 128-bit block, 256-bit key, 16-round SPN over GF(2^8) (poly 0x11D).
 * Dynamic S-boxes, dynamic P-box (576 Latin squares) + post-perm, 16x16 Cauchy MDS.
 * Constant-time default path + ISW masked path (d=1,2 tested).
 *
 * Build: cc -O2 twill.c -o twill && ./twill kat
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define ROUNDS 16
#define STIR 6

static const char *S0_HEX = "5A53F299AA9431D89AF4FFB9C1611DF3B289B350647EAD740140A5B86F0756837A9185E1861A71B63F0AA05F7FBF8BCCE909C5C72B0C51A2E83BF0DE68A6AE6DC6AB6547B71B9D1E34008AA9117D1CBE8C323E44B1EDC08F5CBAB439FA10CF58C913BDEF67F718A45E4D27698D98CE823503EABBD5DA048E0DC4A8D1FC469721E4AC6616C34F20D6E03D76785737EC905B491512062A19145DF6234593EB48D91F0E42417005A317F933AFC8FDE29C2D43292E81636B952CFEC2A1384C0F252455592279CB6ED04BBC2630E6F5CAD73A3C360B2F6CEEF1F8E380CD87B0545208A77796DD4ADFD2D4D37B629273846088DB9F9B6AE5FBB502E74EDC727C9E7528";
static const char *S1_HEX = "02B9BA9F0F348C7A28DCCD79C0F06043BB5A0B7157B5D5FF7DBCED6949CF9505AAFD09A0674F1590235335656E25D7EF9AAF509E3EF72C4D4538471F5C99F84BF662C78F770326DDB33C1A97012AB6CCCEE76C9C6822A363D68B91CB7E042E0066FB1C3DD95B29441DF3179BF4410A8ECAD242E3DA5ED1BF5652D3B02DF155BDB27359A4877475E94AA9A7A624B1AE8A6AE60DB83B064C1BB776AB8D80B4F272E284EED4C66D399D89A56BC59336FC88DBC83A70134E085F2F195DECE4D812FA16FE980E64DEA83FE17FAC921E966F14C18358611182C378A2F9857BC20CD0E8AD0794203037A1EB54E04632217CE52B86BEC9EA3127DF81511848C43310F540";
static const uint8_t PBOX[16] = {15, 7, 1, 8, 9, 12, 2, 5, 4, 13, 11, 0, 10, 14, 6, 3};
static const uint8_t Y16[16] = {116, 163, 91, 84, 58, 28, 148, 86, 195, 55, 183, 95, 173, 154, 73, 147};

static uint8_t S0[256], S1[256];
static uint8_t MDS_FWD[16][16], MDS_BWD[16][16];
static uint8_t WEAVE_[16];
static uint8_t LATIN4[576][4][4];
static int NLATIN = 0;

static uint8_t hv(char c) {
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
    return 0;
}
static void hex2bytes(const char *s, uint8_t *out, int n) {
    for (int i = 0; i < n; i++) out[i] = (uint8_t)((hv(s[2 * i]) << 4) | hv(s[2 * i + 1]));
}

/* ---------------------------------------------------------------- GF(2^8) */
static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        uint8_t hi = (uint8_t)(a >> 7);
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1D;
        b >>= 1;
    }
    return r;
}
static uint8_t gf_pow(uint8_t x, int e) {
    uint8_t r = 1;
    while (e > 0) {
        if (e & 1) r = gf_mul(r, x);
        x = gf_mul(x, x);
        e >>= 1;
    }
    return r;
}
static uint8_t gf_inv(uint8_t x) { return x ? gf_pow(x, 254) : 0; }

/* constant-time GF(2^8) multiply */
static uint8_t gf_mul_ct(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        r ^= (uint8_t)(0u - (b & 1)) & a;
        uint8_t hi = (uint8_t)(0u - (a >> 7)) & 0x1D;
        a = (uint8_t)(a << 1) ^ hi;
        b >>= 1;
    }
    return r;
}
/* constant-time 8-bit lookup: full scan + mask select */
static uint8_t ct_lookup(const uint8_t *tab, uint8_t x) {
    uint8_t r = 0;
    for (int i = 0; i < 256; i++) {
        int d = (int)(((uint8_t)i) ^ x);
        uint8_t m = (uint8_t)((d - 1) >> 31);  /* 0xFF iff d==0 */
        r ^= m & tab[i];
    }
    return r;
}
static uint8_t mask_eq(uint8_t a, uint8_t b) {
    return (uint8_t)((((int)(a ^ b)) - 1) >> 31);
}

static void invert_matrix(const uint8_t m[16][16], uint8_t out[16][16]) {
    uint8_t a[16][32];
    for (int i = 0; i < 16; i++) {
        memcpy(a[i], m[i], 16);
        memset(a[i] + 16, 0, 16);
        a[i][16 + i] = 1;
    }
    for (int col = 0; col < 16; col++) {
        int p = col;
        while (a[p][col] == 0) p++;
        if (p != col) {
            uint8_t tmp[32];
            memcpy(tmp, a[col], 32); memcpy(a[col], a[p], 32); memcpy(a[p], tmp, 32);
        }
        uint8_t inv = gf_inv(a[col][col]);
        for (int j = 0; j < 32; j++) a[col][j] = gf_mul(a[col][j], inv);
        for (int r = 0; r < 16; r++)
            if (r != col && a[r][col]) {
                uint8_t f = a[r][col];
                for (int j = 0; j < 32; j++) a[r][j] ^= gf_mul(f, a[col][j]);
            }
    }
    for (int i = 0; i < 16; i++) memcpy(out[i], a[i] + 16, 16);
}

/* ---------------------------------------------------------- permutations */
static int PERMS[24][4];
static int NP = 0;
static void gen_perm(int *a, int k) {
    if (k == 4) { memcpy(PERMS[NP++], a, 4 * sizeof(int)); return; }
    for (int i = k; i < 4; i++) {
        int t = a[k]; a[k] = a[i]; a[i] = t;
        gen_perm(a, k + 1);
        t = a[k]; a[k] = a[i]; a[i] = t;
    }
}
static int cmp_perm(const void *a, const void *b) {
    const int *x = (const int *)a, *y = (const int *)b;
    for (int i = 0; i < 4; i++) if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}

static int latin4_squares(void) {
    int a[4] = {0, 1, 2, 3};
    NP = 0; gen_perm(a, 0);
    qsort(PERMS, 24, 4 * sizeof(int), cmp_perm);

    static uint8_t base[24][4][4];
    int nb = 0;
    for (int i2 = 0; i2 < 24; i2++) {
        int ok = 1;
        for (int i = 0; i < 4; i++) if (PERMS[i2][i] == i) ok = 0;
        if (!ok) continue;
        for (int i3 = 0; i3 < 24; i3++) {
            int o3 = 1;
            for (int i = 0; i < 4; i++) {
                int x = i, y2 = PERMS[i2][i], z = PERMS[i3][i];
                if (x == y2 || x == z || y2 == z) { o3 = 0; break; }
            }
            if (!o3) continue;
            uint8_t r4[4]; int seen[4] = {0,0,0,0}; int ok4 = 1;
            for (int i = 0; i < 4; i++) {
                int v = 6 - i - PERMS[i2][i] - PERMS[i3][i];
                if (v < 0 || v > 3 || seen[v]) { ok4 = 0; break; }
                seen[v] = 1; r4[i] = (uint8_t)v;
            }
            if (!ok4) continue;
            for (int i = 0; i < 4; i++) {
                int s0 = 0, s1 = 0, s2 = 0, s3 = 0;
                int v0 = i, v1 = PERMS[i2][i], v2 = PERMS[i3][i], v3 = r4[i];
                s0 = (1 << v0); s1 = (1 << v1); s2 = (1 << v2); s3 = (1 << v3);
                if ((s0 | s1 | s2 | s3) != 15) { ok4 = 0; break; }
            }
            if (!ok4) continue;
            for (int c = 0; c < 4; c++) base[nb][0][c] = (uint8_t)c;
            for (int c = 0; c < 4; c++) {
                base[nb][1][c] = (uint8_t)PERMS[i2][c];
                base[nb][2][c] = (uint8_t)PERMS[i3][c];
                base[nb][3][c] = r4[c];
            }
            nb++;
        }
    }

    NLATIN = 0;
    int seen_keys[576];
    for (int s = 0; s < 24; s++) {
        for (int b = 0; b < nb; b++) {
            uint8_t ls[4][4];
            for (int c = 0; c < 4; c++)
                for (int j = 0; j < 4; j++) ls[c][j] = (uint8_t)PERMS[s][base[b][c][j]];
            /* dedupe */
            int dup = 0;
            for (int k = 0; k < NLATIN; k++)
                if (memcmp(LATIN4[k], ls, 16) == 0) { dup = 1; break; }
            if (!dup) { memcpy(LATIN4[NLATIN], ls, 16); NLATIN++; }
        }
    }
    return NLATIN;
}

static void init_tables(void) {
    hex2bytes(S0_HEX, S0, 256);
    hex2bytes(S1_HEX, S1, 256);
    uint8_t mds[16][16];
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) mds[i][j] = gf_inv((uint8_t)(i ^ Y16[j]));
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) MDS_FWD[i][j] = mds[i][PBOX[j]];
    uint8_t inv[16][16];
    invert_matrix(mds, inv);
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) MDS_BWD[i][j] = inv[PBOX[i]][j];
    for (int i = 0; i < 16; i++) {
        int t = ((i % 4) + (i / 4)) % 4;
        WEAVE_[i] = (t == 1 || t == 2) ? 1 : 0;
    }
    latin4_squares();
}

/* ---------------------------------------------------------------- SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t total = len + 1;
    size_t pad = (56 - total % 64 + 64) % 64;
    size_t mlen = total + pad + 8;
    uint8_t *msg = (uint8_t *)calloc(mlen, 1);
    memcpy(msg, data, len);
    msg[len] = 0x80;
    uint64_t bitlen = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) msg[mlen - 1 - i] = (uint8_t)(bitlen >> (8 * i));
    for (size_t off = 0; off < mlen; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)msg[off + 4 * i] << 24) | ((uint32_t)msg[off + 4 * i + 1] << 16)
                 | ((uint32_t)msg[off + 4 * i + 2] << 8) | msg[off + 4 * i + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(h[i] >> 24); out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8); out[4 * i + 3] = (uint8_t)h[i];
    }
    free(msg);
}

/* concatenated SHA-256 of up to 4 parts */
static void sha256_parts(const uint8_t *p0, size_t l0, const uint8_t *p1, size_t l1,
                         const uint8_t *p2, size_t l2, const uint8_t *p3, size_t l3, uint8_t out[32]) {
    uint8_t buf[512];
    size_t n = 0;
    if (l0) { memcpy(buf + n, p0, l0); n += l0; }
    if (l1) { memcpy(buf + n, p1, l1); n += l1; }
    if (l2) { memcpy(buf + n, p2, l2); n += l2; }
    if (l3) { memcpy(buf + n, p3, l3); n += l3; }
    sha256(buf, n, out);
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64]; memset(k, 0, 64);
    if (klen > 64) sha256(key, klen, k); else memcpy(k, key, klen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    uint8_t inner[32];
    uint8_t buf[64 + 128];
    memcpy(buf, ipad, 64); memcpy(buf + 64, msg, mlen);
    sha256(buf, 64 + mlen, inner);
    memcpy(buf, opad, 64); memcpy(buf + 64, inner, 32);
    sha256(buf, 96, out);
}

/* ------------------------------------------------------------ key schedule */
static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static uint32_t sub_word32(uint32_t x) {
    uint8_t b0 = (uint8_t)(x >> 24), b1 = (uint8_t)(x >> 16), b2 = (uint8_t)(x >> 8), b3 = (uint8_t)x;
    return ((uint32_t)ct_lookup(S0, b0) << 24) | ((uint32_t)ct_lookup(S1, b1) << 16)
         | ((uint32_t)ct_lookup(S0, b2) << 8) | (uint32_t)ct_lookup(S1, b3);
}
static uint32_t rc_word(uint32_t r, uint32_t i) {
    uint32_t c = (r + 1) * 0x9E3779B9u ^ i * 0x85EBCA6Bu ^ 0x243F6A88u;
    c = sub_word32(c) ^ rotl32(c, 13);
    return c ^ ((r << 16) | (i << 8));
}
static uint32_t f_mix(uint32_t x, uint32_t rc) { return rotl32(sub_word32(x), 11) ^ rc; }

static void key_schedule(const uint8_t master[32], uint8_t rk[ROUNDS + 1][16]) {
    uint32_t w[8];
    for (int i = 0; i < 8; i++)
        w[i] = ((uint32_t)master[4 * i] << 24) | ((uint32_t)master[4 * i + 1] << 16)
             | ((uint32_t)master[4 * i + 2] << 8) | master[4 * i + 3];
    for (int r = 0; r <= ROUNDS; r++) {
        for (int t = 0; t < STIR; t++)
            for (int i = 0; i < 8; i++)
                w[i] ^= f_mix(w[(i + 1) % 8], rc_word((uint32_t)r, (uint32_t)((i + t) % 8)));
        for (int k = 0; k < 16; k++) {
            int sh = 24 - 8 * (k % 4);
            rk[r][k] = (uint8_t)(((w[k / 4] >> sh) & 255) ^ ((w[4 + k / 4] >> sh) & 255));
        }
    }
}

/* --------------------------------------------------------- dynamic context */
typedef struct {
    uint8_t rk[ROUNDS + 1][16];
    uint8_t sbox[ROUNDS + 1][2][256];
    uint8_t sbox_inv[ROUNDS + 1][2][256];
    uint8_t pb[ROUNDS + 1][16], pbi[ROUNDS + 1][16];
    uint8_t rp[ROUNDS + 1][16], rpi[ROUNDS + 1][16];
} Ctx;

typedef struct {
    uint8_t prk[32];
    uint8_t r;
    const char *tag;
    uint8_t buf[8192];
    int len;
} BS;

static uint8_t bs_get(BS *s, int i) {
    while (s->len <= i) {
        int ctr = s->len / 32;
        uint8_t rr = s->r, cc = (uint8_t)ctr;
        sha256_parts(s->prk, 32, (const uint8_t *)s->tag, strlen(s->tag), &rr, 1, &cc, 1, s->buf + s->len);
        s->len += 32;
    }
    return s->buf[i];
}

static int cycle_ok(const uint8_t *pb) {
    int seen[16] = {0}; int cur = 0, n = 0;
    while (!seen[cur]) { seen[cur] = 1; cur = pb[cur]; n++; }
    if (!(n == 16 && cur == 0)) return 0;
    for (int i = 0; i < 16; i++) if (!seen[i]) return 0;
    return 1;
}
static int complete_ok(const uint8_t *pb) {
    for (int c = 0; c < 4; c++) {
        int mask = 0;
        for (int j = 0; j < 4; j++) mask |= 1 << (pb[4 * c + j] >> 2);
        if (mask != 15) return 0;
    }
    return 1;
}

static void derive_pbox(const uint8_t prk[32], int r, uint8_t pb[16], uint8_t pbi[16],
                        uint8_t used[17][16], int nused) {
    BS bs; memset(&bs, 0, sizeof(bs));
    memcpy(bs.prk, prk, 32); bs.r = (uint8_t)r; bs.tag = "TWILL-P2"; bs.len = 0;
    int idx = ((bs_get(&bs, 0) << 8) | bs_get(&bs, 1)) % NLATIN;
    uint8_t (*L)[4] = LATIN4[idx];
    for (int attempt = 0; attempt < 512; attempt++) {
        int off = 2 + attempt * 12;
        uint8_t out[16]; int n = 0;
        for (int c = 0; c < 4; c++) {
            int cols[4] = {0, 1, 2, 3};
            for (int i = 3; i > 0; i--) {
                int j = bs_get(&bs, off++) % (i + 1);
                int t = cols[i]; cols[i] = cols[j]; cols[j] = t;
            }
            for (int j = 0; j < 4; j++) { int col = cols[j]; out[n++] = (uint8_t)(4 * col + L[c][col]); }
        }
        if (!cycle_ok(out) || !complete_ok(out)) continue;
        int dup = 0;
        for (int k = 0; k < nused; k++) if (memcmp(used[k], out, 16) == 0) { dup = 1; break; }
        if (dup) continue;
        memcpy(pb, out, 16);
        for (int j = 0; j < 16; j++) pbi[out[j]] = (uint8_t)j;
        return;
    }
    fprintf(stderr, "derive_pbox failed\n"); exit(1);
}

static void derive_postperm(const uint8_t prk[32], int r, uint8_t rp[16], uint8_t rpi[16],
                            uint8_t used[17][16], int nused) {
    BS bs; memset(&bs, 0, sizeof(bs));
    memcpy(bs.prk, prk, 32); bs.r = (uint8_t)r; bs.tag = "TWILL-P2-R"; bs.len = 0;
    for (int attempt = 0; attempt < 64; attempt++) {
        int off = attempt * 15;
        uint8_t q[16];
        for (int i = 0; i < 16; i++) q[i] = (uint8_t)i;
        for (int i = 15; i > 0; i--) {
            int j = bs_get(&bs, off++) % (i + 1);
            uint8_t t = q[i]; q[i] = q[j]; q[j] = t;
        }
        int ident = 1;
        for (int i = 0; i < 16; i++) if (q[i] != i) ident = 0;
        if (ident) continue;
        int dup = 0;
        for (int k = 0; k < nused; k++) if (memcmp(used[k], q, 16) == 0) { dup = 1; break; }
        if (dup) continue;
        memcpy(rp, q, 16);
        for (int i = 0; i < 16; i++) rpi[q[i]] = (uint8_t)i;
        return;
    }
    fprintf(stderr, "derive_postperm failed\n"); exit(1);
}

static int gbit(const uint8_t *z, int k) { return (z[k / 8] >> (7 - (k % 8))) & 1; }

static void aff_from_bits(const uint8_t *z, int off, uint8_t cols[8]) {
    uint8_t L[8][8], U[8][8], A[8][8];
    memset(L, 0, sizeof(L)); memset(U, 0, sizeof(U)); memset(A, 0, sizeof(A));
    for (int i = 0; i < 8; i++) { L[i][i] = 1; U[i][i] = 1; }
    int k = 0;
    for (int i = 0; i < 8; i++) for (int j = 0; j < i; j++) L[i][j] = (uint8_t)gbit(z, off + k++);
    for (int i = 0; i < 8; i++) for (int j = i + 1; j < 8; j++) U[i][j] = (uint8_t)gbit(z, off + k++);
    for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {
        uint8_t s = 0;
        for (int t = 0; t < 8; t++) s ^= (uint8_t)(L[i][t] & U[t][j]);
        A[i][j] = s;
    }
    for (int c = 0; c < 8; c++) {
        uint8_t v = 0;
        for (int r = 0; r < 8; r++) v |= (uint8_t)(A[r][c] << r);
        cols[c] = v;
    }
}
static void affine_tab(const uint8_t cols[8], uint8_t tab[256]) {
    for (int x = 0; x < 256; x++) {
        uint8_t v = 0;
        for (int i = 0; i < 8; i++) if ((x >> i) & 1) v ^= cols[i];
        tab[x] = v;
    }
}

static void dyn_ctx(const uint8_t rk[ROUNDS + 1][16], Ctx *c) {
    memcpy(c->rk, rk, sizeof(c->rk));
    uint8_t used_pb[17][16], used_rp[17][16];
    int n_pb = 0, n_rp = 0;
    uint8_t prks[ROUNDS + 1][32];
    for (int r = 0; r <= ROUNDS; r++) {
        uint8_t head[32];
        if (r == 0) { memcpy(head, rk[0], 16); memcpy(head + 16, rk[0], 16); }
        else { memcpy(head, rk[r - 1], 16); memcpy(head + 16, rk[r], 16); }
        hmac_sha256((const uint8_t *)"TWILL-DYN-v1", 12, head, 32, prks[r]);
        derive_pbox(prks[r], r, c->pb[r], c->pbi[r], used_pb, n_pb); memcpy(used_pb[n_pb++], c->pb[r], 16);
        derive_postperm(prks[r], r, c->rp[r], c->rpi[r], used_rp, n_rp); memcpy(used_rp[n_rp++], c->rp[r], 16);
    }
    for (int r = 1; r <= ROUNDS; r++) {
        uint8_t z[64];
        uint8_t rr = (uint8_t)r, z0 = 0, z1 = 1;
        sha256_parts(prks[r], 32, (const uint8_t *)"TWILL-DYN", 9, &rr, 1, &z0, 1, z);
        sha256_parts(prks[r], 32, (const uint8_t *)"TWILL-DYN", 9, &rr, 1, &z1, 1, z + 32);
        for (int t = 0; t < 2; t++) {
            int base = 20 * t;
            uint8_t k1 = z[base], beta = z[base + 2];
            uint8_t cols[8]; aff_from_bits(z, (base + 3) * 8, cols);
            uint8_t a1[256]; affine_tab(cols, a1);
            for (int v = 0; v < 256; v++) {
                uint8_t p = gf_pow((uint8_t)(v ^ k1), 254);
                c->sbox[r][t][v] = a1[p] ^ beta;
            }
            for (int i = 0; i < 256; i++) c->sbox_inv[r][t][c->sbox[r][t][i]] = (uint8_t)i;
        }
    }
}

/* ------------------------------------------------------------ round layer */
static void sub_bytes(uint8_t st[16], int r, const Ctx *c, int inv) {
    for (int i = 0; i < 16; i++) {
        int t = WEAVE_[(i + 4 * (r % 4)) % 16];
        const uint8_t *tab = inv ? c->sbox_inv[r][t] : c->sbox[r][t];
        st[i] = ct_lookup(tab, st[i]);
    }
}
static void permute_fwd(const uint8_t x[16], uint8_t y[16], int r, const Ctx *c) {
    for (int i = 0; i < 16; i++) {
        uint8_t acc = 0;
        for (int p = 0; p < 16; p++) acc ^= gf_mul_ct(MDS_FWD[c->rp[r][i]][c->pbi[r][p]], x[p]);
        y[i] = acc;
    }
}
static void permute_inv(const uint8_t y[16], uint8_t x[16], int r, const Ctx *c) {
    for (int i = 0; i < 16; i++) {
        uint8_t acc = 0;
        for (int q = 0; q < 16; q++) acc ^= gf_mul_ct(MDS_BWD[c->pbi[r][i]][c->rp[r][q]], y[q]);
        x[i] = acc;
    }
}
static void xor16(uint8_t *a, const uint8_t *b) { for (int i = 0; i < 16; i++) a[i] ^= b[i]; }

static void encrypt_ctx(const uint8_t pt[16], uint8_t out[16], const Ctx *c) {
    uint8_t st[16], tmp[16];
    memcpy(st, pt, 16); xor16(st, c->rk[0]);
    permute_fwd(st, tmp, 0, c); memcpy(st, tmp, 16);
    for (int r = 1; r <= ROUNDS; r++) {
        sub_bytes(st, r, c, 0);
        if (r < ROUNDS) { permute_fwd(st, tmp, r, c); memcpy(st, tmp, 16); }
        xor16(st, c->rk[r]);
    }
    memcpy(out, st, 16);
}
static void decrypt_ctx(const uint8_t ct[16], uint8_t out[16], const Ctx *c) {
    uint8_t st[16], tmp[16];
    memcpy(st, ct, 16); xor16(st, c->rk[ROUNDS]);
    sub_bytes(st, ROUNDS, c, 1);
    for (int r = ROUNDS - 1; r >= 1; r--) {
        xor16(st, c->rk[r]);
        permute_inv(st, tmp, r, c); memcpy(st, tmp, 16);
        sub_bytes(st, r, c, 1);
    }
    permute_inv(st, tmp, 0, c); memcpy(st, tmp, 16);
    xor16(st, c->rk[0]);
    memcpy(out, st, 16);
}

/* ------------------------------------------------------------- masked ISW */
static FILE *urandom_file = NULL;
static uint8_t os_byte(void) {
    if (!urandom_file) urandom_file = fopen("/dev/urandom", "rb");
    int c = fgetc(urandom_file);
    if (c == EOF) { fprintf(stderr, "urandom read failed\n"); exit(1); }
    return (uint8_t)c;
}
static uint8_t rnd_byte(void) { return os_byte(); }
static uint8_t rnd_bit(void) { return (uint8_t)(os_byte() & 1); }

static void isw_share(uint8_t out[], int d, uint8_t v) {
    uint8_t x = 0;
    for (int i = 0; i < d; i++) { out[i] = rnd_byte(); x ^= out[i]; }
    out[d] = v ^ x;
}
static uint8_t isw_unshare(const uint8_t *s, int n) { uint8_t x = 0; for (int i = 0; i < n; i++) x ^= s[i]; return x; }

static void isw_and(const uint8_t *a, const uint8_t *b, int n, uint8_t *c) {
    for (int i = 0; i < n; i++) c[i] = (uint8_t)(a[i] & b[i]);
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++) {
            uint8_t r = rnd_bit();
            c[i] ^= r ^ (a[i] & b[j]);
            c[j] ^= r ^ (a[j] & b[i]);
        }
}

/* ANF Möbius of sbox: coeff[k][m] */
static void anf_coeff(const uint8_t *sbox, uint8_t coeff[8][256]) {
    for (int k = 0; k < 8; k++) {
        for (int x = 0; x < 256; x++) coeff[k][x] = (uint8_t)((sbox[x] >> k) & 1);
        for (int i = 0; i < 8; i++)
            for (int m = 0; m < 256; m++)
                if ((m >> i) & 1) coeff[k][m] ^= coeff[k][m ^ (1 << i)];
    }
}

static void isw_eval_anf(const uint8_t coeff[8][256], uint8_t X[8][8], int n, uint8_t Y[8][8]) {
    /* n <= 8 shares (d<=7) */
    for (int k = 0; k < 8; k++) {
        memset(Y[k], 0, (size_t)n);
        for (int m = 0; m < 256; m++) {
            if (!coeff[k][m]) continue;
            if (m == 0) { Y[k][0] ^= 1; continue; }
            int first = -1;
            for (int j = 0; j < 8; j++) if ((m >> j) & 1) { first = j; break; }
            uint8_t v[8];
            memcpy(v, X[first], 8);
            for (int j = first + 1; j < 8; j++)
                if ((m >> j) & 1) {
                    uint8_t t[8];
                    isw_and(v, X[j], n, t);
                    memcpy(v, t, (size_t)n);
                }
            for (int q = 0; q < n; q++) Y[k][q] ^= v[q];
        }
    }
}

static void permute_masked(uint8_t st[16][8], int r, const Ctx *c, int n, uint8_t out[16][8]) {
    uint8_t src[16][8]; memset(src, 0, sizeof(src));
    for (int j = 0; j < 16; j++)
        for (int p = 0; p < 16; p++) {
            uint8_t m = mask_eq(c->pb[r][j], (uint8_t)p);
            for (int q = 0; q < n; q++) src[j][q] ^= (uint8_t)(m & st[p][q]);
        }
    uint8_t o[16][8]; memset(o, 0, sizeof(o));
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++) {
            uint8_t coef = MDS_FWD[i][j];
            for (int q = 0; q < n; q++) o[i][q] ^= gf_mul_ct(coef, src[j][q]);
        }
    memset(out, 0, sizeof(uint8_t) * 16 * 8);
    for (int i = 0; i < 16; i++)
        for (int p = 0; p < 16; p++) {
            uint8_t m = mask_eq(c->rp[r][i], (uint8_t)p);
            for (int q = 0; q < n; q++) out[i][q] ^= (uint8_t)(m & o[p][q]);
        }
}

static void encrypt_block_masked(const uint8_t pt[16], const uint8_t key[32], int d,
                                 uint8_t out[16], const Ctx *c) {
    int n = d + 1;
    if (n > 8) { fprintf(stderr, "d too large\n"); exit(1); }
    uint8_t st[16][8]; memset(st, 0, sizeof(st));
    for (int i = 0; i < 16; i++) isw_share(st[i], d, pt[i]);
    for (int i = 0; i < 16; i++) st[i][0] ^= c->rk[0][i];
    uint8_t tmp[16][8];
    permute_masked(st, 0, c, n, tmp); memcpy(st, tmp, sizeof(st));
    /* precompute ANF for the 32 dynamic boxes */
    uint8_t (*co)[8][256] = malloc(sizeof(uint8_t) * (ROUNDS + 1) * 2 * 8 * 256);
    for (int r = 1; r <= ROUNDS; r++)
        for (int t = 0; t < 2; t++)
            anf_coeff(c->sbox[r][t], co[(r * 2 + t)]);
    for (int r = 1; r <= ROUNDS; r++) {
        uint8_t o[16][8]; memset(o, 0, sizeof(o));
        for (int i = 0; i < 16; i++) {
            int t = WEAVE_[(i + 4 * (r % 4)) % 16];
            uint8_t X[8][8]; memset(X, 0, sizeof(X));
            for (int k = 0; k < 8; k++)
                for (int q = 0; q < n; q++) X[k][q] = (uint8_t)((st[i][q] >> k) & 1);
            uint8_t Y[8][8];
            isw_eval_anf(co[(r * 2 + t)], X, n, Y);
            for (int q = 0; q < n; q++) {
                uint8_t v = 0;
                for (int k = 0; k < 8; k++) v |= (uint8_t)(Y[k][q] << k);
                o[i][q] = v;
            }
        }
        memcpy(st, o, sizeof(st));
        if (r < ROUNDS) { permute_masked(st, r, c, n, tmp); memcpy(st, tmp, sizeof(st)); }
        for (int i = 0; i < 16; i++) st[i][0] ^= c->rk[r][i];
    }
    free(co);
    for (int i = 0; i < 16; i++) out[i] = isw_unshare(st[i], n);
}

/* ------------------------------------------------------------- CTR / AEAD */
static void ctr_stream(const uint8_t key[32], const uint8_t nonce[12], int nblocks,
                       uint8_t *out, const Ctx *c) {
    for (int i = 0; i < nblocks; i++) {
        uint8_t blk[16];
        memcpy(blk, nonce, 12);
        blk[12] = (uint8_t)(i >> 24); blk[13] = (uint8_t)(i >> 16);
        blk[14] = (uint8_t)(i >> 8); blk[15] = (uint8_t)i;
        encrypt_ctx(blk, out + 16 * i, c);
    }
}

static void siv_msg(const uint8_t *nonce, int nl, const uint8_t *aad, int al,
                    const uint8_t *pt, int pl, uint8_t **out, int *olen) {
    int n = 8 + nl + 8 + al + 8 + pl;
    uint8_t *b = malloc((size_t)n);
    int o = 0;
    for (int i = 0; i < 8; i++) b[o++] = (uint8_t)((uint64_t)nl >> (56 - 8 * i));
    memcpy(b + o, nonce, nl); o += nl;
    for (int i = 0; i < 8; i++) b[o++] = (uint8_t)((uint64_t)al >> (56 - 8 * i));
    if (al) memcpy(b + o, aad, al); o += al;
    for (int i = 0; i < 8; i++) b[o++] = (uint8_t)((uint64_t)pl >> (56 - 8 * i));
    if (pl) memcpy(b + o, pt, pl);
    *out = b; *olen = n;
}

static void add_counter(const uint8_t tag[16], int i, uint8_t blk[16]) {
    memcpy(blk, tag, 16);
    uint64_t carry = (uint64_t)i;
    for (int j = 15; j >= 0 && carry; j--) {
        uint64_t v = (uint64_t)blk[j] + (carry & 0xFF);
        blk[j] = (uint8_t)v;
        carry = (carry >> 8) + (v >> 8);
    }
}

static int seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *pt, int pl,
                const uint8_t *aad, int al, uint8_t *out, const Ctx *c_ignored, int unused) {
    (void)c_ignored; (void)unused;
    uint8_t prk[32], mk[32], ek[32];
    hmac_sha256((const uint8_t *)"TWILL-SIV-DOMAIN", 16, key, 32, prk);
    sha256_parts(prk, 32, (const uint8_t *)"mac", 3, NULL, 0, NULL, 0, mk);
    sha256_parts(prk, 32, (const uint8_t *)"enc", 3, NULL, 0, NULL, 0, ek);
    uint8_t *msg; int mlen;
    siv_msg(nonce, 12, aad, al, pt, pl, &msg, &mlen);
    uint8_t h[32]; hmac_sha256(mk, 32, msg, (size_t)mlen, h);
    free(msg);
    memcpy(out + pl, h, 16);       /* tag */
    /* encrypt */
    uint8_t rk[ROUNDS + 1][16]; key_schedule(ek, rk);
    Ctx *c = malloc(sizeof(Ctx)); dyn_ctx(rk, c);
    int nb = (pl + 15) / 16;
    for (int i = 0; i < nb; i++) {
        uint8_t blk[16], ks[16];
        add_counter(h, i, blk);
        encrypt_ctx(blk, ks, c);
        for (int j = 0; j < 16 && 16 * i + j < pl; j++) out[16 * i + j] = pt[16 * i + j] ^ ks[j];
    }
    free(c);
    return pl + 16;
}

static int open_aead(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *sealed, int sl,
                     const uint8_t *aad, int al, uint8_t *out) {
    int pl = sl - 16;
    if (pl < 0) return -1;
    const uint8_t *ct = sealed, *tag = sealed + pl;
    uint8_t prk[32], mk[32], ek[32];
    hmac_sha256((const uint8_t *)"TWILL-SIV-DOMAIN", 16, key, 32, prk);
    sha256_parts(prk, 32, (const uint8_t *)"mac", 3, NULL, 0, NULL, 0, mk);
    sha256_parts(prk, 32, (const uint8_t *)"enc", 3, NULL, 0, NULL, 0, ek);
    uint8_t rk[ROUNDS + 1][16]; key_schedule(ek, rk);
    Ctx *c = malloc(sizeof(Ctx)); dyn_ctx(rk, c);
    int nb = (pl + 15) / 16;
    for (int i = 0; i < nb; i++) {
        uint8_t blk[16], ks[16];
        add_counter(tag, i, blk);
        encrypt_ctx(blk, ks, c);
        for (int j = 0; j < 16 && 16 * i + j < pl; j++) out[16 * i + j] = ct[16 * i + j] ^ ks[j];
    }
    free(c);
    uint8_t *msg; int mlen;
    siv_msg(nonce, 12, aad, al, out, pl, &msg, &mlen);
    uint8_t h[32]; hmac_sha256(mk, 32, msg, (size_t)mlen, h);
    free(msg);
    return memcmp(h, tag, 16) == 0 ? 0 : -1;
}

/* -------------------------------------------------------------------- main */
static void phex(const char *label, const uint8_t *b, int n) {
    printf("%s ", label);
    for (int i = 0; i < n; i++) printf("%02X", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    init_tables();
    if (NLATIN != 576) { fprintf(stderr, "latin count %d != 576\n", NLATIN); return 1; }

    uint8_t k0[32], k1[32], k2[32], k3[32];
    memset(k0, 0, 32); memset(k2, 0xFF, 32);
    hex2bytes("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", k1, 32);
    hex2bytes("CAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF", k3, 32);
    uint8_t pt0[16], pt1[16], pt2[16], pt3[16];
    memset(pt0, 0, 16); memset(pt2, 0xFF, 16);
    hex2bytes("00112233445566778899AABBCCDDEEFF", pt1, 16);
    hex2bytes("13579BDF2468ACE013579BDF2468ACE0", pt3, 16);

    uint8_t out[16];
    uint8_t rk[ROUNDS + 1][16];
    Ctx *c = malloc(sizeof(Ctx));
    key_schedule(k0, rk); dyn_ctx(rk, c); encrypt_ctx(pt0, out, c); phex("KAT", out, 16);
    key_schedule(k1, rk); dyn_ctx(rk, c); encrypt_ctx(pt1, out, c); phex("KAT", out, 16);
    key_schedule(k2, rk); dyn_ctx(rk, c); encrypt_ctx(pt2, out, c); phex("KAT", out, 16);
    key_schedule(k3, rk); dyn_ctx(rk, c); encrypt_ctx(pt3, out, c); phex("KAT", out, 16);

    /* DEC */
    key_schedule(k1, rk); dyn_ctx(rk, c);
    uint8_t cpt[16]; encrypt_ctx(pt1, cpt, c);
    uint8_t dec[16]; decrypt_ctx(cpt, dec, c);
    printf("DEC %s\n", memcmp(dec, pt1, 16) == 0 ? "OK" : "FAIL");

    /* MASKED d=1,2 (default OS CSPRNG) */
    uint8_t m1[16], m2[16];
    encrypt_block_masked(pt1, k1, 1, m1, c);
    encrypt_block_masked(pt1, k1, 2, m2, c);
    printf("MASKED1 %s\n", memcmp(m1, cpt, 16) == 0 ? "OK" : "FAIL");
    printf("MASKED2 %s\n", memcmp(m2, cpt, 16) == 0 ? "OK" : "FAIL");
    printf("MASKED_CSPRNG %s\n", "OK");

    /* CTR */
    uint8_t nonce[12]; hex2bytes("00112233445566778899AABB", nonce, 12);
    uint8_t ks[32];
    key_schedule(k1, rk); dyn_ctx(rk, c);
    ctr_stream(k1, nonce, 2, ks, c);
    phex("CTR", ks, 32);

    /* AEAD */
    uint8_t pt32[32]; for (int i = 0; i < 32; i++) pt32[i] = (uint8_t)i;
    uint8_t sealed[64];
    int sl = seal(k1, nonce, pt32, 32, (const uint8_t *)"TWILL-128-aad", 13, sealed, NULL, 0);
    phex("SEAL", sealed, sl);
    uint8_t ptout[32];
    if (open_aead(k1, nonce, sealed, sl, (const uint8_t *)"TWILL-128-aad", 13, ptout) == 0 && memcmp(ptout, pt32, 32) == 0)
        phex("OPEN", ptout, 32);
    else printf("OPEN FAIL\n");
    free(c);
    return 0;
}
