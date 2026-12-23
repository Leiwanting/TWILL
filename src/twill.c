/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * [FROZEN v0.11.2 / LEGACY] v0.11.3 起 Step B 轮相关动态 PBox 仅 Python 实现，
 * C 端不跟进。本文件、twill_ref.h、twill_kat.h 冻结于 v0.11.2 口径，
 * 自检仍独立全绿，但 KAT 已与 Python 端分叉，禁止跨语言对拍结论。
 * TWILL C 参考实现（跨语言第二实现）
 *
 * 与 twill.py 完全同构：大端、16 字节状态、动态 SBox（逐轮派生）、
 * 16×16 Cauchy MDS（Step A 折叠 PBox 进系数，Step D 轻量 Y 参数，分支数 17）、
 * 非线性编排、CTR+HKDF+HMAC AEAD。
 * 依赖自动生成的 twill_ref.h（表/轮常数）与 twill_kat.h（互操作期望值）。
 *
 * 编译: make（默认 -O3 -march=native -funroll-loops）；或 gcc -O3 -march=native -funroll-loops -Wall -Wextra -o twill twill.c
 * 运行: ./twill            # KAT 互操作 + 失败向量 + 吞吐
 * --batch 支持单字段 hex 最长 8192 B（v9 扩容以覆盖 4096 B 明文对拍）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "twill_ref.h"
#include "twill_kat.h"

/* ---------------- GF(2^8), 模 0x11D ---------------- */
static uint8_t gf_mul(uint8_t aa, uint8_t b) {
    uint16_t r = 0, a = aa;      /* a 必须 16 位：a<<1 的第 8 位用于模约简 */
    while (b) {
        if (b & 1) r ^= a;
        b >>= 1; a <<= 1;
        if (a & 0x100) a ^= 0x11D;
    }
    return (uint8_t)r;
}
/* ================= v11 动态混淆层 =================
   每轮 SBox / PBox 由轮密钥派生（密钥相关 + 轮相关），但：
     SBox = 幂函数 + 仿射 ⇒ 与基础盒仿射等价，DDT/LAT 极值不变；
     PBox 保持列完备 + 单 16-循环 ⇒ 分支数 5、2 轮全扩散不变。
   编排的 sub_word32 仍用基础 S0/S1 作锚，避免循环依赖。 */
typedef struct {
    uint8_t S[ROUNDS+1][2][256];
    uint8_t SI[ROUNDS+1][2][256];
} dyn_ctx;

/* Step A/D：折叠后的 16×16 系数，正 256 + 逆 256 张乘表，共 128 KiB（静态）。
   运行时无 PBOX_INV 索引层，与 Python 端 MDS_FWD / MDS_BWD 逐位一致。 */
static uint8_t mul_tab[512][256];
static void mul_tab_init(void) {
    for (int k = 0; k < 256; k++)
        for (int v = 0; v < 256; v++) {
            mul_tab[k][v]     = gf_mul(MDS_FWD[k], (uint8_t)v);
            mul_tab[256+k][v] = gf_mul(MDS_BWD[k], (uint8_t)v);
        }
}

static uint8_t gf_pow(uint8_t x, int e) {
    uint8_t r = 1;
    while (e) { if (e & 1) r = gf_mul(r, x); x = gf_mul(x, x); e >>= 1; }
    return r;
}
static int gbit(const uint8_t z[32], int k) { return (z[k>>3] >> (7-(k&7))) & 1; }
/* 单位下三角 L × 单位上三角 U（GF(2) 必可逆），56 bit 取自 z[off*8:] */
static void aff_from_bits(const uint8_t z[32], int off, uint8_t cols[8]) {
    uint8_t L[8][8] = {{0}}, U[8][8] = {{0}};
    int k = 0;
    for (int i = 0; i < 8; i++) {
        L[i][i] = U[i][i] = 1;
        for (int j = 0; j < i; j++) L[i][j] = (uint8_t)gbit(z, off*8 + k++);
    }
    for (int i = 0; i < 8; i++)
        for (int j = i+1; j < 8; j++) U[i][j] = (uint8_t)gbit(z, off*8 + k++);
    for (int c = 0; c < 8; c++) {
        uint8_t v = 0;
        for (int row = 0; row < 8; row++) {
            int s = 0;
            for (int t = 0; t < 8; t++) s ^= L[row][t] & U[t][c];
            if (s) v |= (uint8_t)(1 << row);
        }
        cols[c] = v;
    }
}
static uint8_t affine8(uint8_t x, const uint8_t cols[8]) {
    uint8_t z = 0; int i = 0;
    while (x) { if (x & 1) z ^= cols[i]; x >>= 1; i++; }
    return z;
}
/* 复合双幂动态盒：S = A2( pow( A1( pow(x^k1,e1) ) ^ k2, e2 ) ) ^ beta
   z = rk[r-1] || rk[r] || sha256(rk[r-1]||rk[r])（64 B），与 Python 端逐位一致。 */
static void sha256(const uint8_t *p, size_t n, uint8_t out[32]);
#ifndef DYN_MODE
#define DYN_MODE 0                    /* 0=optimal(默认) 1=composite(v0.11.0 对照) */
#endif
static const int DYN_E[2][2] = {{254,127},{7,31}};

static void dyn_init(const uint8_t rk[][16], dyn_ctx *d) {
    for (int r = 1; r <= ROUNDS; r++) {
        uint8_t head[32], z[64];
        memcpy(head, rk[r-1], 16); memcpy(head+16, rk[r], 16);
        sha256(head, 32, z+32);          /* z[0..31] 由调用处填 */
        memcpy(z, head, 32);
        for (int t = 0; t < 2; t++) {
            int base = t*20, e1 = DYN_E[t][0], e2 = DYN_E[t][1];
            uint8_t k1 = z[base], k2 = z[base+1], beta = z[base+2];
            uint8_t c1[8], c2[8];
            aff_from_bits(z, base+3, c1);
            aff_from_bits(z, base+10, c2);
            int used[256] = {0};
            for (int v = 0; v < 256; v++) {
                uint8_t y;
                if (DYN_MODE == 0) {
                    /* A((v^k1)^254) ^ beta：谱恒 DDT4/LAT16 */
                    y = (uint8_t)(affine8(gf_pow((uint8_t)(v ^ k1), 254), c1) ^ beta);
                } else {
                    uint8_t u = affine8(gf_pow((uint8_t)(v ^ k1), e1), c1);
                    y = (uint8_t)(affine8(gf_pow((uint8_t)(u ^ k2), e2), c2) ^ beta);
                }
                d->S[r][t][v] = y;
                if (!used[y]) { d->SI[r][t][y] = (uint8_t)v; used[y] = 1; }
            }
        }
    }
}

/* Step A 折叠融合：out[i] = XOR_j MDS_FWD[i][j] · in[j]，无中间索引层 */
static void lin_fwd(const uint8_t in[16], uint8_t out[16]) {
    uint8_t tmp[16];
    for (int i = 0; i < 16; i++) {
        uint8_t v = 0;
        for (int j = 0; j < 16; j++)
            v ^= mul_tab[i*16+j][in[j]];
        tmp[i] = v;
    }
    memcpy(out, tmp, 16);
}
/* 逆：out[i] = XOR_j MDS_BWD[i][j] · in[j]（逆系数已含 PBox 折叠） */
static void lin_inv(const uint8_t in[16], uint8_t out[16]) {
    uint8_t tmp[16];
    for (int i = 0; i < 16; i++) {
        uint8_t v = 0;
        for (int j = 0; j < 16; j++)
            v ^= mul_tab[256+i*16+j][in[j]];
        tmp[i] = v;
    }
    memcpy(out, tmp, 16);
}

/* ---------------- 状态工具 ---------------- */
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

/* S 层: 织纹指派决定用哪类动态盒 */
static int assign(int i, int r) { return WEAVE[(i + 4 * (r % 4)) % 16]; }
static void sub_bytes(uint8_t b[16], int inv, int r, const dyn_ctx *d) {
    for (int i = 0; i < 16; i++) {
        int t = assign(i, r); uint8_t v = b[i];
        b[i] = inv ? d->SI[r][t][v] : d->S[r][t][v];
    }
}

/* 密钥编排 F: 4 字节过基础 S0/S1 后旋转 11 再异或轮常数（编排锚，非动态盒） */
static uint32_t sub_word32(uint32_t x) {
    uint32_t o = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t v = (uint8_t)(x >> (8 * (3 - i)));
        v = (i % 2 == 0) ? S0[v] : S1[v];
        o = (o << 8) | v;
    }
    return o;
}
static uint32_t F(uint32_t x, uint32_t rc) { return rotl32(sub_word32(x), 11) ^ rc; }

static void permute(uint8_t b[16], int inv) {
    if (!inv) lin_fwd(b, b);
    else      lin_inv(b, b);
}

/* 非线性编排: 13 个 128-bit 轮密钥，全部由 256-bit 主密钥派生 */
static void key_schedule(const uint8_t key[32], uint8_t rk[][16]) {
    uint32_t W[8];
    for (int i = 0; i < 8; i++) W[i] = be32(key + 4 * i);
    for (int r = 0; r <= ROUNDS; r++) {
        for (int t = 0; t < STIR; t++)
            for (int i = 0; i < 8; i++)
                W[i] ^= F(W[(i + 1) % 8], RC[r * 8 + (i + t) % 8]);
        for (int i = 0; i < 4; i++) put_be32(rk[r] + 4 * i, W[i]);
    }
}

static dyn_ctx DC;
static uint8_t DC_RK[ROUNDS+1][16];
static int DC_READY = 0;
static void dc_ensure(const uint8_t rk[][16]) {
    if (DC_READY && !memcmp(DC_RK, rk, (ROUNDS+1)*16)) return;
    dyn_init(rk, &DC);
    memcpy(DC_RK, rk, (ROUNDS+1)*16);
    DC_READY = 1;
}
static void encrypt_block_ex(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    uint8_t st[16];
    dc_ensure(rk);
    memcpy(st, in, 16);
    for (int i = 0; i < 16; i++) st[i] ^= rk[0][i];
    permute(st, 0);                       /* 首轮前置扩散：R1 S 层 16 活跃盒 */
    for (int r = 1; r <= ROUNDS; r++) {
        sub_bytes(st, 0, r, &DC);
        if (r < ROUNDS) permute(st, 0);
        for (int i = 0; i < 16; i++) st[i] ^= rk[r][i];
    }
    memcpy(out, st, 16);
}
static void decrypt_block_ex(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    uint8_t st[16];
    memcpy(st, in, 16);
    dc_ensure(rk);
    for (int i = 0; i < 16; i++) st[i] ^= rk[ROUNDS][i];
    sub_bytes(st, 1, ROUNDS, &DC);
    for (int r = ROUNDS - 1; r >= 1; r--) {
        for (int i = 0; i < 16; i++) st[i] ^= rk[r][i];
        permute(st, 1);
        sub_bytes(st, 1, r, &DC);
    }
    permute(st, 1);
    for (int i = 0; i < 16; i++) st[i] ^= rk[0][i];
    memcpy(out, st, 16);
}
static void encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[ROUNDS + 1][16];
    key_schedule(key, rk);
    encrypt_block_ex(in, rk, out);
}
static void decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[ROUNDS + 1][16];
    key_schedule(key, rk);
    decrypt_block_ex(in, rk, out);
}

/* ---------------- SHA-256 ---------------- */
typedef struct { uint32_t h[8]; uint8_t buf[64]; size_t len; uint64_t total; } sha256_ctx;
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32-(n))))
static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a,b,cc,d,e,f,g,h;
    for (int i=0;i<16;i++) w[i]=be32(p+4*i);
    for (int i=16;i<64;i++) {
        uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (int i=0;i<64;i++) {
        uint32_t S1=ROR(e,6)^ROR(e,11)^ROR(e,25);
        uint32_t ch=(e&f)^((~e)&g);
        uint32_t t1=h+S1+ch+K256[i]+w[i];
        uint32_t S0=ROR(a,2)^ROR(a,13)^ROR(a,22);
        uint32_t maj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+maj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;
    c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void sha256_init(sha256_ctx *c) {
    static const uint32_t H0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                 0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h,H0,32); c->len=0; c->total=0;
}
static void sha256_update(sha256_ctx *c, const uint8_t *p, size_t n) {
    c->total += n;
    while (n) {
        size_t take = 64 - c->len < n ? 64 - c->len : n;
        memcpy(c->buf + c->len, p, take);
        c->len += take; p += take; n -= take;
        if (c->len == 64) { sha256_block(c, c->buf); c->len = 0; }
    }
}
static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;      /* 消息比特数，在 padding 之前取快照 */
    uint8_t pad[72]; memset(pad,0,sizeof(pad)); pad[0]=0x80;
    size_t plen = (c->len < 56) ? (56 - c->len) : (120 - c->len);
    sha256_update(c, pad, plen);
    for (int i=0;i<8;i++) pad[i]=(uint8_t)(bits >> (8*(7-i)));
    sha256_update(c, pad, 8);            /* total 此后不再被读取 */
    for (int i=0;i<8;i++) put_be32(out+4*i, c->h[i]);
}
static void sha256(const uint8_t *p, size_t n, uint8_t out[32]) {
    sha256_ctx c; sha256_init(&c); sha256_update(&c,p,n); sha256_final(&c,out);
}

/* ---------------- HMAC-SHA256 / HKDF ---------------- */
static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                        uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    memset(k,0,64);
    if (klen > 64) sha256(key,klen,k); else memcpy(k,key,klen);
    for (int i=0;i<64;i++) { ipad[i]=k[i]^0x36; opad[i]=k[i]^0x5c; }
    sha256_ctx c; sha256_init(&c);
    sha256_update(&c,ipad,64); sha256_update(&c,msg,mlen); sha256_final(&c,inner);
    sha256_init(&c); sha256_update(&c,opad,64); sha256_update(&c,inner,32); sha256_final(&c,out);
}
static void hkdf(const uint8_t master[32], const uint8_t *salt, size_t slen,
                 const uint8_t *info, size_t ilen, uint8_t *out, size_t olen) {
    uint8_t prk[32], t[32], buf[256];
    size_t tlen = 0, done = 0;
    hmac_sha256(salt,slen,master,32,prk);
    uint32_t i = 1;
    if (olen > 255u*32u || ilen > 200u) return;   /* RFC 5869 上限 + buf 容量 */
    while (done < olen) {
        size_t n = 0;
        if (tlen) { memcpy(buf,t,tlen); n = tlen; }
        if (ilen) { memcpy(buf+n,info,ilen); n += ilen; }
        buf[n++] = (uint8_t)i;
        hmac_sha256(prk,32,buf,n,t); tlen = 32;
        size_t take = olen - done < 32 ? olen - done : 32;
        memcpy(out+done,t,take); done += take; i++;
    }
}

/* ---------------- CTR / AEAD ---------------- */
static void ctr_apply(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[ROUNDS+1][16], ctr[16], ks[16];
    key_schedule(key, rk);                  /* 编排整条流只算一次 */
    memcpy(ctr,nonce,12);
    uint32_t counter = 0;
    if ((len+15)/16 > 0x100000000ULL) return;    /* 32-bit counter 上限，不静默回绕 */
    for (size_t off = 0; off < len; off += 16) {
        put_be32(ctr+12,counter++);
        encrypt_block_ex(ctr,rk,ks);
        size_t take = len-off < 16 ? len-off : 16;
        for (size_t j=0;j<take;j++) out[off+j] = in[off+j]^ks[j];
    }
}
static void derive(const uint8_t master[32], const uint8_t nonce[12],
                   uint8_t ke[32], uint8_t km[32]) {
    uint8_t salt[24], okm[64];
    memcpy(salt,"TWILL-128-v1",12); memcpy(salt+12,nonce,12);
    static const uint8_t info[] = "enc/mac";
    hkdf(master,salt,24,info,7,okm,64);
    memcpy(ke,okm,32); memcpy(km,okm+32,32);
    memset(okm,0,64);                       /* 派生材料用后零化 */
}
static void seal(const uint8_t master[32], const uint8_t nonce[12],
                 const uint8_t *pt, size_t ptlen, const uint8_t *aad, size_t aadlen,
                 uint8_t *out) {                    /* out = ct||tag, 长 ptlen+16 */
    uint8_t ke[32], km[32], mac[32], lenbuf[8];
    derive(master,nonce,ke,km);
    ctr_apply(ke,nonce,pt,out,ptlen);
    for (int i=0;i<8;i++) lenbuf[i]=(uint8_t)((uint64_t)aadlen >> (8*(7-i)));
    sha256_ctx c; sha256_init(&c);
    /* HMAC(km, nonce||len(aad)||aad||ct) 用流式接口拼装 */
    uint8_t ipad[64],opad[64],k[64],inner[32];
    memset(k,0,64); memcpy(k,km,32);
    for(int i=0;i<64;i++){ipad[i]=k[i]^0x36;opad[i]=k[i]^0x5c;}
    sha256_init(&c); sha256_update(&c,ipad,64);
    sha256_update(&c,nonce,12); sha256_update(&c,lenbuf,8);
    if(aadlen) sha256_update(&c,aad,aadlen);
    sha256_update(&c,out,ptlen); sha256_final(&c,inner);
    sha256_init(&c); sha256_update(&c,opad,64); sha256_update(&c,inner,32); sha256_final(&c,mac);
    memcpy(out+ptlen,mac,16);
    memset(ke,0,32); memset(km,0,32);
}
static int open_seal(const uint8_t master[32], const uint8_t nonce[12],
                     const uint8_t *sealed, size_t slen, const uint8_t *aad, size_t aadlen,
                     uint8_t *out) {                 /* 1=OK, 0=认证失败 */
    if (slen < 16) return 0;
    size_t ctlen = slen-16;
    uint8_t ke[32],km[32],mac[32],lenbuf[8];
    derive(master,nonce,ke,km);
    for (int i=0;i<8;i++) lenbuf[i]=(uint8_t)((uint64_t)aadlen >> (8*(7-i)));
    size_t mlen = 0;
    /* 拼装消息做一次性 HMAC（参考向量规模内足够） */
    if (aadlen > (size_t)-1 - ctlen - 20) { memset(ke,0,32); memset(km,0,32); return 0; }
    size_t cap = 12+8+aadlen+ctlen;
    uint8_t *msg = malloc(cap);
    if (!msg) { memset(ke,0,32); memset(km,0,32); return 0; }
    memcpy(msg,nonce,12); mlen=12;
    memcpy(msg+mlen,lenbuf,8); mlen+=8;
    if(aadlen){memcpy(msg+mlen,aad,aadlen);mlen+=aadlen;}
    memcpy(msg+mlen,sealed,ctlen); mlen+=ctlen;
    hmac_sha256(km,32,msg,mlen,mac); free(msg);
    uint8_t diff=0;
    for(int i=0;i<16;i++) diff |= (uint8_t)(sealed[ctlen+i]^mac[i]);  /* 恒时比较 */
    if (diff) { memset(ke,0,32); memset(km,0,32); return 0; }
    ctr_apply(ke,nonce,sealed,out,ctlen);
    memset(ke,0,32); memset(km,0,32);
    return 1;
}

/* ---------------- hex 工具 / 测试 ---------------- */
static int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='A'&&c<='F'?c-'A'+10:(c>='a'&&c<='f'?c-'a'+10:-1)); }
static int check_hex(const char *s, size_t nbytes){
    if (!s || strlen(s) != nbytes*2) return 0;
    for (size_t i=0;i<nbytes*2;i++) if (hexval(s[i]) < 0) return 0;
    return 1;
}
static int unhex(const char *s, uint8_t *o, size_t n){
    if (!check_hex(s,n)) return 0;
    for(size_t i=0;i<n;i++) o[i]=(uint8_t)((hexval(s[2*i])<<4)|hexval(s[2*i+1]));
    return 1;
}
static int eqhex(const char *s, const uint8_t *p, size_t n){
    if (!check_hex(s,n)) return 0;
    for(size_t i=0;i<n;i++) if((uint8_t)((hexval(s[2*i])<<4)|hexval(s[2*i+1])) != p[i]) return 0;
    return 1;
}
/* RFC 5869 标准 HKDF 展开（salt 作 HMAC key、ikm 作消息），与 derive 的 HKDF 共用 hmac_sha256 */
static void hkdf_expect(const uint8_t *ikm, const uint8_t *salt, size_t slen,
                        const uint8_t *info, size_t ilen, uint8_t *out, size_t olen) {
    uint8_t prk[32], t[32], buf[256];
    size_t tlen = 0, done = 0;
    hmac_sha256(salt,slen,ikm,22,prk);            /* TC1 的 ikm 固定 22B */
    for (uint32_t i=1; done<olen; i++) {
        size_t n=0;
        if(tlen){memcpy(buf,t,tlen);n=tlen;}
        if(ilen){memcpy(buf+n,info,ilen);n+=ilen;}
        buf[n++]=(uint8_t)i;
        hmac_sha256(prk,32,buf,n,t); tlen=32;
        size_t take=olen-done<32?olen-done:32;
        memcpy(out+done,t,take); done+=take;
    }
}
static int eqhex_bytes(const char *s, const uint8_t *p, size_t n){
    return check_hex(s,n) && eqhex(s,p,n);
}
static int fails = 0;
static void check(int cond, const char *what){ printf("  %-46s %s\n",what,cond?"OK":"FAIL"); if(!cond) fails++; }

/* --batch: stdin 每行 "K(64hex) P(32hex) NONCE(24hex) PT(hex|-) AAD(hex|-)"，
   输出 "C(32hex) SEALED(hex)"，供 Python 侧随机向量批量对拍。
   v10.3 / F15 输入输出契约：每行输入恰对应一条输出 ——
     合法行 → stdout 结果行；非法行 → stderr "skip: <原因>" 诊断行。
   两者取并集即可逐行对齐；不再有任何既不输出也不诊断的静默丢弃行。 */
static void print_hex_raw(const uint8_t *p, size_t n){ for(size_t i=0;i<n;i++) printf("%02X",p[i]); }
static int batch_mode(void) {
    char line[40000];   /* v9.1：双字段各 8192 B 的 hex ⇒ 最长 32892 字符 + 固定字段（对抗 F5） */
    while (fgets(line, sizeof(line), stdin)) {
        /* 行未以换行结尾 ⇒ fgets 截断，显式报错并清空残留，禁止静默截断 */
        size_t ln = strlen(line);
        if (ln && line[ln-1] != '\n') {
            fprintf(stderr, "skip: 行超长被截断（缓冲 %zu B）\n", sizeof(line));
            int ch; while ((ch = getchar()) != '\n' && ch != EOF) {}
            continue;
        }
        char *tok[6]; int nt = 0;
        for (char *p = strtok(line, " \t\r\n"); p && nt < 6; p = strtok(NULL, " \t\r\n")) tok[nt++] = p;
        /* F15：空字段/字段数错位此前是 `if (nt != 5) continue;`，既无输出也无诊断 */
        if (nt != 5) { fprintf(stderr,"skip: 字段数错位（需 5 字段，实得 %d）\n", nt); continue; }
        uint8_t key[32], in[16], out[16], nonce[12], pt[8192], aad[8192], sealed[8208];
        if (!unhex(tok[0],key,32) || !unhex(tok[1],in,16) || !unhex(tok[2],nonce,12)) {
            fprintf(stderr,"skip: 固定长度 hex 字段非法\n"); continue;
        }
        int ptempty = strcmp(tok[3],"-")==0, aempty = strcmp(tok[4],"-")==0;
        /* 奇数长度 hex 若直接 strlen/2 会向下取整、静默变成"合法偶数长度"从而绕过 unhex 校验 */
        if ((!ptempty && (strlen(tok[3]) & 1)) || (!aempty && (strlen(tok[4]) & 1))) {
            fprintf(stderr,"skip: 奇数长度 hex\n"); continue;
        }
        size_t ptlen = ptempty ? 0 : strlen(tok[3])/2;
        size_t aadlen = aempty ? 0 : strlen(tok[4])/2;
        if (ptlen > 8192 || aadlen > 8192) { fprintf(stderr,"skip: 超长\n"); continue; }
        if (ptlen && !unhex(tok[3],pt,ptlen)) { fprintf(stderr,"skip: PT hex 非法\n"); continue; }
        if (aadlen && !unhex(tok[4],aad,aadlen)) { fprintf(stderr,"skip: AAD hex 非法\n"); continue; }
        encrypt_block(key, in, out);
        seal(key, nonce, pt, ptlen, aad, aadlen, sealed);
        print_hex_raw(out, 16); putchar(' '); print_hex_raw(sealed, ptlen+16); putchar('\n');
    }
    return 0;
}

/* --verify: stdin 每行 "K(64hex) NONCE(24hex) SEALED(hex) AAD(hex|-)"，
   输出 "OK <pthex>" 或 "NO"，供 Python 侧随机认证/解密路径对拍 */
static int verify_mode(void) {
    char line[40000];   /* v9.2：verify 单字段 sealed 最长 8208 B，aad 最长 8192 B
                           （≈16416+16384 hex + 元数据）；与 --batch 同粒度，超长行显式报错 */
    while (fgets(line, sizeof(line), stdin)) {
        size_t ln = strlen(line);
        if (ln && line[ln-1] != '\n') {
            fprintf(stderr, "verify: 行超长被截断\n");
            int ch; while ((ch = getchar()) != '\n' && ch != EOF) {}
            printf("NO\n"); continue;
        }
        char *tok[5]; int nt = 0;
        for (char *p = strtok(line, " \t\r\n"); p && nt < 5; p = strtok(NULL, " \t\r\n")) tok[nt++] = p;
        /* F15：--verify 契约是每行恰一结果（OK <pthex> / NO），缺字段不再静默丢弃 */
        if (nt != 4) { printf("NO\n"); continue; }
        uint8_t key[32], nonce[12], sealed[8208], aad[8192], out[8192];
        if (!unhex(tok[0],key,32) || !unhex(tok[1],nonce,12)) { printf("NO\n"); continue; }
        if (strlen(tok[2]) & 1) { printf("NO\n"); continue; }
        int aempty = strcmp(tok[3],"-")==0;
        if (!aempty && (strlen(tok[3]) & 1)) { printf("NO\n"); continue; }
        size_t slen = strlen(tok[2])/2, aadlen = aempty ? 0 : strlen(tok[3])/2;
        if (slen > 8208 || aadlen > 8192 || !unhex(tok[2],sealed,slen)) { printf("NO\n"); continue; }
        if (aadlen && !unhex(tok[3],aad,aadlen)) { printf("NO\n"); continue; }
        if (open_seal(key,nonce,sealed,slen,aad,aadlen,out)) {
            printf("OK "); print_hex_raw(out,slen-16); putchar('\n');
        } else printf("NO\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    mul_tab_init();                 /* 乘表必须在任何模式（含 --batch）之前初始化 */
    if (argc > 1 && strcmp(argv[1], "--batch") == 0) return batch_mode();
    if (argc > 1 && strcmp(argv[1], "--verify") == 0) return verify_mode();
    if (argc > 2 && strcmp(argv[1], "--sha256") == 0) {
        /* --sha256 <hex>: 输出任意长度消息的 SHA-256，供标准向量对拍 */
        size_t n = strlen(argv[2])/2;
        uint8_t *m = malloc(n ? n : 1), dg[32];
        if (!m || !unhex(argv[2], m, n)) { fprintf(stderr,"bad hex\n"); free(m); return 2; }
        sha256(m,n,dg); free(m);
        print_hex_raw(dg,32); putchar('\n');
        return 0;
    }
    printf("============================================================\n");
    printf("TWILL C 参考实现 · 跨语言互操作自检\n");
    printf("============================================================\n");
    printf("[1] 分组 KAT 对拍（与 Python 固化向量）\n");
    uint8_t key[32], in[16], out[16], back[16];
    for (int i=0;i<NKAT;i++) {
        unhex(KAT_K[i],key,32); unhex(KAT_P[i],in,16);
        encrypt_block(key,in,out);
        char buf[128]; snprintf(buf,sizeof(buf),"KAT#%d C",i+1);
        check(eqhex(KAT_C[i],out,16),buf);
        decrypt_block(key,out,back);
        snprintf(buf,sizeof(buf),"KAT#%d 解密回文",i+1);
        check(eqhex(KAT_P[i],back,16),buf);
    }
    printf("[2] CTR keystream / 密文对拍\n");
    unhex(KAT_K[1],key,32);
    uint8_t nonce[12], pt[32], ct[32], ks[32], zero[32];
    unhex("00112233445566778899AABB",nonce,12);
    unhex(PT_EXPECT,pt,32); memset(zero,0,32);
    uint8_t rk[ROUNDS+1][16]; key_schedule(key,rk);
    uint8_t ctrb[16]; memcpy(ctrb,nonce,12);
    put_be32(ctrb+12,0); encrypt_block_ex(ctrb,rk,ks);
    put_be32(ctrb+12,1); encrypt_block_ex(ctrb,rk,ks+16);
    check(eqhex(KS_EXPECT,ks,32),"keystream[0:32]");
    ctr_apply(key,nonce,pt,ct,32);
    check(eqhex(CTRCT_EXPECT,ct,32),"CTR 密文 32B");
    printf("[3] AEAD seal / open / 失败向量\n");
    static const uint8_t aad[] = "TWILL-128-aad";
    uint8_t sealed[48], opened[32];
    seal(key,nonce,pt,32,aad,sizeof(aad)-1,sealed);
    check(eqhex(SEALED_EXPECT,sealed,48),"sealed = ct||tag");
    check(open_seal(key,nonce,sealed,48,aad,sizeof(aad)-1,opened) && eqhex(PT_EXPECT,opened,32),"open 往返");
    sealed[0]^=1;
    check(!open_seal(key,nonce,sealed,48,aad,sizeof(aad)-1,opened),"篡改密文 -> 拒绝");
    sealed[0]^=1; sealed[47]^=1;
    check(!open_seal(key,nonce,sealed,48,aad,sizeof(aad)-1,opened),"篡改 tag -> 拒绝");
    sealed[47]^=1;
    check(!open_seal(key,nonce,sealed,48,aad,sizeof(aad),opened),"篡改 aad -> 拒绝");
    printf("[4] SHA-256 / HMAC 自检（FIPS 180-4 向量）\n");
    uint8_t dg[32];
    sha256((const uint8_t*)"abc",3,dg);
    check(eqhex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",dg,32),"SHA256(\"abc\")");
    printf("[4b] 标准向量：SHA256 padding 边界 / RFC 4231 HMAC / RFC 5869 HKDF\n");
    static const int SHA_LEN[] = {0,1,55,56,57,63,64,65,119,120,121,127,128,191,192,193,255,256,257,511,512,1000};
    static const char *SHA_VEC[] = {
      "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
      "084FED08B978AF4D7D196A7446A86B58009E636B611DB16211B65A9AADFF29C5",
      "E7313D333C272E639F790978283F9EB392E843D0F29B7016828BB1DAA4AAC70B",
      "4324D65F3C103567F5589C710BC08F8523F929A9272E3AF36FC968E52ABC6C27",
      "35DF609437DCFEA3279283AB79FD554E2BF78F8F7AE2DE532D8EE300B09E8F73",
      "81C80242132F230C3BD41B3E63BBCFF16107339549214A99614FF26664625055",
      "39E3D7B6B5D075D37D053AD89B24B41BEF4F3C29760C84447CAB3F3BE1882241",
      "AACCA6FF74FDBB296D165A45CECFA04E5127BC008770FBBDD48006F2D2FAE95E",
      "9CE7368E4DAF32341631B492E80359DC9F594B48453CD0DD5BF0B19279CC177E",
      "7836B787757E95E58B3CA5AEC90B1B004E8DEBA1E50E9675AF9CABF1A13A04B5",
      "1189A98A00C71BC1848EA8BDC9700B442BEE0BE7C3F45172303F1AB0B6F1617E",
      "A8D23E75D936F303D248888D9B165EE543F4CBAFCAD3C9DD2A79BD84FAA11D07",
      "D2742F1F4AC6BB7CA2B239EE18402BA8B3F9F8E652D2A72973C2B9BA11C08CF6",
      "52BE17F8F5D0B166F3B1917D2B6BB862083001967FD0AA39D2DA9947EEBA437D",  /* 191 */
      "EC6732214091FA8455EE2251FB756475B04EC62610FBCEAA64218A11FAF571CD",  /* 192 */
      "C2E8235FC1C184C4F889CC8E481540DD11356B65B7C3BF4A0443F6BE2851DCD5",  /* 193 */
      "3C8AF6E36699077166F180B277F93992E354C66A63A3541EF18D61524EAC85E9",  /* 255 */
      "D9C76FA34978CB9620DAB8C3F46BBE075FDDC145EB282B39009141F98D0CFE82",  /* 256 */
      "B65C390E4482123AE81C3462CD2CE5BAC55CD9DFDE2FCF9295C7D320EE453FC5",  /* 257 */
      "93B22D6AD4CEE7E445D1A86C499EE7EBEDE7CD81D11F56EA484D70BD10F07CCA",  /* 511 */
      "C9D8E3352F9F790D8B0BE13CB1C18ED7963009888BE04ACC065EE5EFBD934076",  /* 512 */
      "1E9BC38CBF860B9EC31918B065F9B52476C549A782E0E7990BED8CE3868D2371",
    };
    int nb = sizeof(SHA_LEN)/sizeof(SHA_LEN[0]), sha_ok = 1;
    uint8_t *vmsg = malloc(1000);
    for (int i=0;i<nb;i++) {
        for (int j=0;j<SHA_LEN[i];j++) vmsg[j]=(uint8_t)((j*7+3)&0xFF);
        sha256(vmsg,SHA_LEN[i],dg);
        if (!eqhex(SHA_VEC[i],dg,32)) { sha_ok=0; printf("  SHA256 len=%d FAIL\n",SHA_LEN[i]); }
    }
    free(vmsg);
    check(sha_ok,"SHA256 padding 边界 22 组 (RFC 6234 口径)");
    uint8_t hm[32];
    hmac_sha256((const uint8_t*)"Jefe",4,(const uint8_t*)"what do ya want for nothing?",28,hm);
    check(eqhex("5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843",hm,32),"RFC 4231 TC2 HMAC-SHA256");
    {
        uint8_t ikm[22], salt[13], info[10], okm[42];
        memset(ikm,0x0b,22);
        for(int i=0;i<13;i++) salt[i]=(uint8_t)i;
        for(int i=0;i<10;i++) info[i]=(uint8_t)(0xf0+i);
        hkdf_expect(ikm,salt,13,info,10,okm,42);
        check(eqhex_bytes("3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865",okm,42),
              "RFC 5869 TC1 HKDF-SHA256 OKM[0:42]");
    }
    printf("[5] 吞吐（CTR 8 MiB，rk 复用）\n");
    size_t N = 8u*1024*1024;
    uint8_t *big = malloc(N), *dst = malloc(N);
    memset(big,0x5A,N);
    clock_t t0=clock(); ctr_apply(key,nonce,big,dst,N); double dt=(double)(clock()-t0)/CLOCKS_PER_SEC;
    printf("  %.2f MiB / %.3f s = %.1f MiB/s\n",(double)N/1048576,dt,(double)N/1048576/dt);
    free(big); free(dst);
    printf("============================================================\n");
    printf("总计 %d 项失败\n", fails);
    return fails ? 1 : 0;
}
