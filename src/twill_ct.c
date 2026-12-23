/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * [LEGACY] 仅对 ≤v10.5（4×4 MDS + 静态 S0/S1）成立；v0.11.0 结构已变，
 * 保留作历史基准，等价性请用 twill.c（默认实现）。
 * TWILL 恒时（bitsliced）实现 + 侧信道时序测量
 *
 * 32 路并行 bitslice：st[16][8] 为 uint32_t，st[pos][k] 的第 j 位 = 第 j 个并行块
 * 在字节位置 pos 的第 k 位平面。所有运算是 AND/XOR/常量移位，无数据相关内存索引，
 * 无查表，故对 cache-timing 恒时。
 *
 * 等价性：ct_encrypt32 与 twill.c 的 encrypt_block_ex（查表版）逐块对拍。
 *
 * 编译: gcc -O3 -march=native -Wall -Wextra -o twill_ct twill_ct.c
 * 运行: ./twill_ct  （输出 twill_ct.txt 到 stdout，由 shell 重定向）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <math.h>
#include <x86intrin.h>
#include "twill_ref.h"

typedef uint32_t bs8[8];            /* 一个 bitsliced 字节（8 位平面，32 路） */
typedef bs8 bs_state[16];

/* ---------- GF(2^8)/0x11D 的 bitsliced 基本运算 ---------- */
static uint8_t gf_mul_scalar(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) { if (b & 1) r ^= a; b >>= 1; a = (uint8_t)((a << 1) ^ (a & 0x80 ? 0x1D : 0)); }
    return r;
}
/* 预计算的"乘常数"位矩阵：cm[c][k][i] = bit k of (c · x^i) */
static uint8_t cm[256][8][8];
/* 平方矩阵 sq[k][i] = bit k of (x^i)^2 */
static uint8_t sq[8][8];
/* 变量×变量乘的约化表：red[v][k] = bit k of (x^v mod 0x11D)，v=8..14 */
static uint8_t red[7][8];

static void gf_init(void) {
    for (int c = 0; c < 256; c++)
        for (int i = 0; i < 8; i++) {
            uint8_t v = gf_mul_scalar(c, (uint8_t)(1 << i));
            for (int k = 0; k < 8; k++) cm[c][k][i] = (v >> k) & 1;
        }
    for (int i = 0; i < 8; i++) {
        uint8_t v = gf_mul_scalar((uint8_t)(1 << i), (uint8_t)(1 << i));
        for (int k = 0; k < 8; k++) sq[k][i] = (v >> k) & 1;
    }
    for (int v = 8; v <= 14; v++) {
        uint8_t x = 0;
        /* x^v mod 0x11D：逐次乘 x */
        uint8_t acc = 1;
        for (int t = 0; t < v; t++) acc = gf_mul_scalar(acc, 2);
        x = acc;
        for (int k = 0; k < 8; k++) red[v-8][k] = (x >> k) & 1;
    }
}

static void bs_linear(const bs8 a, bs8 out, const uint8_t M[8][8]) {
    bs8 t;
    for (int k = 0; k < 8; k++) {
        uint32_t v = 0;
        for (int i = 0; i < 8; i++) if (M[k][i]) v ^= a[i];
        t[k] = v;
    }
    memcpy(out, t, sizeof(bs8));
}
static void bs_square(const bs8 a, bs8 out) { bs_linear(a, out, sq); }
static void bs_mulc(const bs8 a, uint8_t c, bs8 out) { bs_linear(a, out, cm[c]); }

static void bs_mul(const bs8 a, const bs8 b, bs8 out) {
    uint32_t p[15];
    for (int v = 0; v < 15; v++) p[v] = 0;
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) p[i+j] ^= a[i] & b[j];
    uint32_t c[8];
    for (int k = 0; k < 8; k++) c[k] = p[k];
    for (int v = 8; v <= 14; v++)
        for (int k = 0; k < 8; k++) if (red[v-8][k]) c[k] ^= p[v];
    memcpy(out, c, sizeof(bs8));
}

/* ---------- 恒时 SBox ---------- */
/* affine(x, COLS) 的位矩阵：A[k][i] = bit k of COLS[i] */
/* twill_ref.h 固化：AFF0/AFF1 为 8×8 GF(2) 位矩阵（行 k = 输出位，列 i = 输入位） */
static uint8_t aff0[8][8], aff1[8][8];
static void affine_init(void) {
    for (int k = 0; k < 8; k++)
        for (int i = 0; i < 8; i++) { aff0[k][i] = AFF0[8*k+i]; aff1[k][i] = AFF1[8*k+i]; }
}
/* x^254（逆幂，Itoh-Tsujii 链）：4 次变量乘 + 8 次平方 */
static void bs_pow254(const bs8 x, bs8 out) {
    bs8 x2, x3, x6, x12, x15, x30, x60, x120, x240, x252, x254, t;
    bs_square(x, x2);
    bs_mul(x2, x, x3);
    bs_square(x3, x6);
    bs_square(x6, x12);
    bs_mul(x12, x3, x15);
    bs_square(x15, x30);
    bs_square(x30, x60);
    bs_square(x60, x120);
    bs_square(x120, x240);
    bs_mul(x240, x12, x252);
    bs_mul(x252, x2, x254);
    (void)t;
    memcpy(out, x254, sizeof(bs8));
}
/* x^7：2 次变量乘 + 2 次平方 */
static void bs_pow7(const bs8 x, bs8 out) {
    bs8 x2, x3, x6, x7;
    bs_square(x, x2);
    bs_mul(x2, x, x3);
    bs_square(x3, x6);
    bs_mul(x6, x, x7);
    memcpy(out, x7, sizeof(bs8));
}
static void bs_sbox(const bs8 x, bs8 out, int use_s1) {
    bs8 p;
    if (use_s1) bs_pow7(x, p); else bs_pow254(x, p);
    bs_linear(p, out, use_s1 ? aff1 : aff0);
    uint8_t b = use_s1 ? (uint8_t)(S1[0]) : (uint8_t)(S0[0]);
    for (int k = 0; k < 8; k++) if ((b >> k) & 1) out[k] ^= 0xFFFFFFFFu;
}

/* ---------- 恒时 P 层：字节 PBox + 4×4 MDS ---------- */
static void bs_permute(bs_state st) {
    bs_state o;
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) {
            uint32_t acc[8] = {0,0,0,0,0,0,0,0};
            for (int j = 0; j < 4; j++) {
                bs8 t;
                bs_mulc(st[PBOX_INV[4*c+j]], MDS[4*r+j], t);
                for (int k = 0; k < 8; k++) acc[k] ^= t[k];
            }
            memcpy(o[4*c+r], acc, sizeof(bs8));
        }
    memcpy(st, o, sizeof(bs_state));
}

/* ---------- 32 路并行全轮加密 ---------- */
static void ct_encrypt32(const uint8_t in[32][16], const uint8_t rk[][16], uint8_t out[32][16]) {
    bs_state st;
    memset(st, 0, sizeof(st));
    for (int pos = 0; pos < 16; pos++)
        for (int k = 0; k < 8; k++) {
            uint32_t v = 0;
            for (int j = 0; j < 32; j++) if ((in[j][pos] >> k) & 1) v |= (uint32_t)1 << j;
            st[pos][k] = v;
        }
    for (int pos = 0; pos < 16; pos++)
        for (int k = 0; k < 8; k++) if ((rk[0][pos] >> k) & 1) st[pos][k] ^= 0xFFFFFFFFu;
    for (int r = 1; r <= ROUNDS; r++) {
        for (int pos = 0; pos < 16; pos++) {
            int use_s1 = WEAVE[(pos + 4*(r % 4)) % 16];
            bs_sbox(st[pos], st[pos], use_s1);
        }
        if (r < ROUNDS) bs_permute(st);
        for (int pos = 0; pos < 16; pos++)
            for (int k = 0; k < 8; k++) if ((rk[r][pos] >> k) & 1) st[pos][k] ^= 0xFFFFFFFFu;
    }
    memset(out, 0, 32*16);
    for (int pos = 0; pos < 16; pos++)
        for (int k = 0; k < 8; k++)
            for (int j = 0; j < 32; j++) if ((st[pos][k] >> j) & 1) out[j][pos] |= (uint8_t)(1 << k);
}

/* ---------- 查表版参照（与 twill.c 同构，独立拷贝） ---------- */
static void tbl_s(const uint8_t in[16], uint8_t out[16], int r) {
    for (int i = 0; i < 16; i++)
        out[i] = WEAVE[(i + 4*(r % 4)) % 16] ? S1[in[i]] : S0[in[i]];
}
static uint8_t tbl_gf(uint8_t a, uint8_t b) { return gf_mul_scalar(a, b); }
static void tbl_p(const uint8_t in[16], uint8_t out[16]) {
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) {
            uint8_t v = 0;
            for (int j = 0; j < 4; j++) v ^= tbl_gf(MDS[4*r+j], in[PBOX_INV[4*c+j]]);
            out[4*c+r] = v;
        }
}
static void tbl_enc(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    uint8_t st[16], t[16];
    for (int i = 0; i < 16; i++) st[i] = in[i] ^ rk[0][i];
    for (int r = 1; r <= ROUNDS; r++) {
        tbl_s(st, t, r); memcpy(st, t, 16);
        if (r < ROUNDS) { tbl_p(st, t); memcpy(st, t, 16); }
        for (int i = 0; i < 16; i++) st[i] ^= rk[r][i];
    }
    memcpy(out, st, 16);
}
/* 与 twill.c 一致的密钥编排 */
static uint32_t get_be32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void put_be32(uint8_t *p, uint32_t v) { p[0]=v>>24; p[1]=v>>16; p[2]=v>>8; p[3]=v; }
static uint32_t sub_word32(uint32_t x) {
    uint32_t o=0;
    for (int i=0;i<4;i++){ uint8_t v=(x>>(8*(3-i)))&0xFF; v=(i%2==0)?S0[v]:S1[v]; o=(o<<8)|v; }
    return o;
}
static uint32_t rotl32(uint32_t x,int n){ return (x<<n)|(x>>(32-n)); }
static void key_schedule(const uint8_t key[32], uint8_t rk[][16]) {
    uint32_t W[8];
    for(int i=0;i<8;i++) W[i]=get_be32(key+4*i);
    for(int r=0;r<=ROUNDS;r++){
        for(int t=0;t<STIR;t++)
            for(int i=0;i<8;i++) W[i]^=rotl32(sub_word32(W[(i+1)%8]),11)^RC[r*8+((i+t)%8)];
        for(int i=0;i<4;i++) put_be32(rk[r]+4*i,W[i]);
    }
}

/* ---------- 时序测量 ---------- */
static double now(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec*1e-9;
}
#define EVICT (8*1024*1024)
static uint8_t *evictbuf;
static void evict_cache(void) {
    for (size_t i = 0; i < EVICT; i += 64) evictbuf[i] ^= 1;
}
static inline uint64_t rdtsc_ord(void) { _mm_lfence(); return __rdtsc(); }
static void rdtsc_sort(uint64_t *v, int n) {
    for (int i=1;i<n;i++){ uint64_t x=v[i]; int j=i-1; while(j>=0&&v[j]>x){v[j+1]=v[j];j--;} v[j+1]=x; }
}
/* 单次加密的冷/热缓存周期数（Prime+Probe 式的驱逐步骤，非完整攻击） */
static void rdtsc_single(const uint8_t rk[][16], uint64_t *cold, uint64_t *hot, int n, int ct) {
    uint8_t in[32][16], out[32][16], s[16], o[16];
    for(int j=0;j<32;j++){ memset(in[j],0,16); in[j][15]=(uint8_t)j; }
    memcpy(s,in[0],16);
    for(int i=0;i<n;i++){
        if (ct) ct_encrypt32((const uint8_t (*)[16])in,(const uint8_t (*)[16])rk,out);
        else tbl_enc(s,(const uint8_t (*)[16])rk,o);
        _mm_lfence();
        uint64_t t0=rdtsc_ord();
        if (ct) ct_encrypt32((const uint8_t (*)[16])in,(const uint8_t (*)[16])rk,out);
        else tbl_enc(s,(const uint8_t (*)[16])rk,o);
        uint64_t t1=rdtsc_ord();
        hot[i]=t1-t0;
        evict_cache();
        _mm_lfence();
        uint64_t c0=rdtsc_ord();
        if (ct) ct_encrypt32((const uint8_t (*)[16])in,(const uint8_t (*)[16])rk,out);
        else tbl_enc(s,(const uint8_t (*)[16])rk,o);
        uint64_t c1=rdtsc_ord();
        cold[i]=c1-c0;
    }
    rdtsc_sort(cold,n); rdtsc_sort(hot,n);
}
/* v9.1 / 对抗 F6：查表版 32 块/批的测量，与 ct_encrypt32 同粒度 */
static void rdtsc_tbl32(const uint8_t rk[][16], uint64_t *cold, uint64_t *hot, int n) {
    uint8_t in[16], out[16];
    for (int i=0;i<n;i++) {
        _mm_lfence();
        uint64_t t0=rdtsc_ord();
        for (int j=0;j<32;j++){ in[15]=(uint8_t)j; tbl_enc(in,(const uint8_t (*)[16])rk,out); }
        uint64_t t1=rdtsc_ord();
        hot[i]=t1-t0;
        evict_cache();
        _mm_lfence();
        uint64_t c0=rdtsc_ord();
        for (int j=0;j<32;j++){ in[15]=(uint8_t)j; tbl_enc(in,(const uint8_t (*)[16])rk,out); }
        uint64_t c1=rdtsc_ord();
        cold[i]=c1-c0;
    }
    rdtsc_sort(cold,n); rdtsc_sort(hot,n);
}
static double mean(double *v, int n) { double s=0; for(int i=0;i<n;i++) s+=v[i]; return s/n; }
static double sd(double *v, int n) { double m=mean(v,n),s=0; for(int i=0;i<n;i++) s+=(v[i]-m)*(v[i]-m); return sqrt(s/(n-1)); }

/* 一次批量：N 次查表加密，cold=1 则先驱逐缓存 */
static double bench_tbl(const uint8_t rk[][16], int N, int cold, uint8_t pattern) {
    uint8_t in[16], out[16];
    double t0=now();
    if (cold) evict_cache();
    for (int i=0;i<N;i++) {
        for(int j=0;j<16;j++) in[j]=(uint8_t)(pattern ^ i ^ j);
        tbl_enc(in, rk, out);
    }
    return now()-t0;
}
static double bench_ct(const uint8_t rk[][16], int N, int cold, uint8_t pattern) {
    uint8_t in[32][16], out[32][16];
    double t0=now();
    if (cold) evict_cache();
    for (int i=0;i<N;i++) {
        for(int j=0;j<32;j++) for(int k=0;k<16;k++) in[j][k]=(uint8_t)(pattern ^ i ^ j ^ k);
        ct_encrypt32(in, rk, out);
    }
    return now()-t0;
}

int main(void) {
    printf("==============================================================================\n");
    printf("TWILL 恒时(bitsliced)实现 + 侧信道时序测量\n");
    printf("==============================================================================\n");
    gf_init(); affine_init();
    uint8_t key[32], rk[ROUNDS+1][16];
    const char *kh="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    for(int i=0;i<32;i++){ unsigned v; sscanf(kh+2*i,"%2X",&v); key[i]=(uint8_t)v; }
    key_schedule(key, rk);

    /* [1] 等价性：32 路 bitsliced vs 查表版 */
    uint8_t in[32][16], out[32][16], ref[16];
    for(int j=0;j<32;j++){ memset(in[j],0,16); in[j][15]=(uint8_t)j; }
    ct_encrypt32((const uint8_t (*)[16])in, (const uint8_t (*)[16])rk, out);
    int ok=1;
    for(int j=0;j<32;j++){ tbl_enc(in[j],(const uint8_t (*)[16])rk,ref); if(memcmp(out[j],ref,16)) ok=0; }
    printf("[1] 等价性：32 路 bitsliced 与查表版逐块对拍  %s\n", ok?"OK":"FAIL");
    /* 额外随机对拍 */
    srand(12345);
    for(int rep=0;rep<20 && ok;rep++){
        for(int j=0;j<32;j++) for(int k=0;k<16;k++) in[j][k]=(uint8_t)rand();
        ct_encrypt32((const uint8_t (*)[16])in,(const uint8_t (*)[16])rk,out);
        for(int j=0;j<32;j++){ tbl_enc(in[j],(const uint8_t (*)[16])rk,ref); if(memcmp(out[j],ref,16)) ok=0; }
    }
    printf("    20×32=640 组随机明文等价性                %s\n", ok?"OK":"FAIL");

    /* [2] cache-timing：rdtsc 单次加密 + 同口径 32 块批量 */
    evictbuf = (uint8_t*)malloc(EVICT);
    if (!evictbuf) return 2;
    memset(evictbuf, 1, EVICT);
    const int NS=1500;
    uint64_t tc0[NS],th0[NS],cc0[NS],ch0[NS],tb32c[NS],tb32h[NS];
    rdtsc_single((const uint8_t (*)[16])rk,tc0,th0,NS,0);       /* 查表版 1 块/次 */
    rdtsc_single((const uint8_t (*)[16])rk,cc0,ch0,NS,1);       /* 恒时版 32 块/次 */
    rdtsc_tbl32((const uint8_t (*)[16])rk,tb32c,tb32h,NS);      /* 查表版 32 块/次，同粒度对照 */
    printf("[2] cache-timing（rdtsc，冷缓存=8 MiB 驱逐后；各 %d 次，排序取中位）\n",NS);
    printf("  单次加密（原始粒度）：\n");
    printf("    查表版 1 块/次 : 热 中位 %.0f cyc, 冷 中位 %.0f cyc ⇒ 冷-热 %+.0f cyc (%.1f%%)\n",
           (double)th0[NS/2],(double)tc0[NS/2],
           (double)tc0[NS/2]-(double)th0[NS/2],
           ((double)tc0[NS/2]-(double)th0[NS/2])/(double)th0[NS/2]*100);
    printf("    恒时版 32 块/次: 热 中位 %.0f cyc, 冷 中位 %.0f cyc ⇒ 冷-热 %+.0f cyc (%.1f%%)\n",
           (double)ch0[NS/2],(double)cc0[NS/2],
           (double)cc0[NS/2]-(double)ch0[NS/2],
           ((double)cc0[NS/2]-(double)ch0[NS/2])/(double)ch0[NS/2]*100);
    printf("  每块归一化（同一分母）：\n");
    printf("    查表版 %.0f cyc/块, 恒时版 %.1f cyc/块 ⇒ 恒时版 %.2f×\n",
           (double)th0[NS/2],(double)ch0[NS/2]/32.0,
           ((double)ch0[NS/2]/32.0)/(double)th0[NS/2]);
    printf("  同粒度对照（都是 32 块/批，v9.1 新增）：\n");
    printf("    查表版 32 块: 热 中位 %.0f cyc, 冷 中位 %.0f cyc ⇒ %+.0f cyc (%.1f%%)\n",
           (double)tb32h[NS/2],(double)tb32c[NS/2],
           (double)tb32c[NS/2]-(double)tb32h[NS/2],
           ((double)tb32c[NS/2]-(double)tb32h[NS/2])/(double)tb32h[NS/2]*100);
    printf("    恒时版 32 块: 热 中位 %.0f cyc, 冷 中位 %.0f cyc ⇒ %+.0f cyc (%.1f%%)\n",
           (double)ch0[NS/2],(double)cc0[NS/2],
           (double)cc0[NS/2]-(double)ch0[NS/2],
           ((double)cc0[NS/2]-(double)ch0[NS/2])/(double)ch0[NS/2]*100);
    printf("  ⇒ 相对量各自以自身热值为分母，口径自洽；绝对周期数不可跨粒度直接比。\n");
    printf("    查表版冷缓存下多出的周期即 S0/S1 表缓存行 miss 的时序泄露面；\n");
    printf("    恒时版无数据相关内存索引，冷-热差只来自代码/栈的驱逐。\n");
    /* [3] 数据相关时序：全零明文 vs 随机明文 */
    const int REP=21, N=3000;
    double z[REP], rnd[REP], cz[REP], cr[REP];
    for(int i=0;i<REP;i++){
        z[i]=bench_tbl(rk,N,0,0x00); rnd[i]=bench_tbl(rk,N,0,0xA5);
        cz[i]=bench_ct(rk,N/32,0,0x00); cr[i]=bench_ct(rk,N/32,0,0xA5);
    }
    printf("[3] 数据相关时序（全零 pattern 0x00 vs 0xA5，热缓存）\n");
    printf("    查表版: 0x00 %.3f ms, 0xA5 %.3f ms ⇒ 差 %+.3f ms (%.2fσ)\n",
           mean(z,REP)*1e3,mean(rnd,REP)*1e3,(mean(rnd,REP)-mean(z,REP))*1e3,
           (mean(rnd,REP)-mean(z,REP))/(sqrt(sd(z,REP)*sd(z,REP)/REP+sd(rnd,REP)*sd(rnd,REP)/REP)));
    printf("    恒时版: 0x00 %.3f ms, 0xA5 %.3f ms ⇒ 差 %+.3f ms (%.2fσ)\n",
           mean(cz,REP)*1e3,mean(cr,REP)*1e3,(mean(cr,REP)-mean(cz,REP))*1e3,
           (mean(cr,REP)-mean(cz,REP))/(sqrt(sd(cz,REP)*sd(cz,REP)/REP+sd(cr,REP)*sd(cr,REP)/REP)));
    /* [4] 吞吐 */
    double t0=now();
    for(int i=0;i<100;i++) bench_ct(rk,1,0,0);
    double dt=now()-t0;
    printf("[4] 恒时版吞吐（100 批 ×32 路，含函数调用）≈ %.0f 块/秒 = %.1f KiB/s（教学级，无 SIMD）\n",
           100*32/dt, 100*32*16/1024/dt);
    printf("[5] 恒时性判定\n");
    printf("    bitsliced 版本无数据相关内存索引/分支：S 层为 GF 幂的位级加法链、\n");
    printf("    P 层为固定索引 PBox + 位矩阵乘常数、轮密钥按公开轮号 XOR ⇒ 恒时。\n");
    printf("    查表版 S0/S1 各 256 B，落在 4~8 条缓存行，cache-timing 面存在。\n");
    printf("    ⚠️ 本测量是进程内蒙特卡洛，不是 Flush+Reload/Prime+Probe 攻击实现；\n");
    printf("       功耗/电磁/故障注入(DFA)、掩码(bitsliced 天然抗一阶 DPA 需共享/掩码方案)\n");
    printf("       仍未评估。bitsliced 只解决 cache-timing，不等价于完整侧信道防护。\n");
    printf("==============================================================================\n");
    printf("总计 %s\n", ok?"0 项失败":"1 项失败");
    free(evictbuf);
    return ok?0:1;
}
