/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * [LEGACY] 仅对 ≤v10.5（4×4 MDS + 静态 S0/S1）成立；v0.11.0 结构已变，
 * 保留作历史基准，等价性请用 twill.c（默认实现）。
 * TWILL v10 —— 整轮 SIMD 化（SSSE3 pshufb）
 *
 * S 层：16 路并行字节查表。对高 nibble h 各一张 16 字节表，用 pshufb 按低 nibble 索引，
 *       再按 (hi==h) 掩码选择；S0/S1 按轮相关 WEAVE 指派用 pblendvb 混合。
 * P 层：pshufb 完成字节 PBox 重排（4 个源索引向量），每个 (r,j) 组合用双 nibble 表法
 *       做 GF(2^8) 常数乘，16 组 XOR 累加。
 * 全程表在 XMM 寄存器 / static 常量，无数据相关内存索引 ⇒ 顺带接近恒时。
 *
 * 自检：4 组固化 KAT + 1000 组随机明密文与同文件内标量参考实现对拍 + 吞吐对比。
 * 编译: gcc -O3 -march=native -Wall -Wextra -o twill_simd twill_simd.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <tmmintrin.h>   /* SSSE3: pshufb */
#include <smmintrin.h>   /* SSE4.1: pblendvb */
#include "twill_ref.h"
#include "twill_kat.h"

#define STIR 6
static const __m128i ZERO = {0};
static __m128i T0H[16], T1H[16];        /* h=高 nibble 的 S0/S1 16 字节表 */
static __m128i TLO[16], THI[16];        /* 系数 MDS[k] 的双 nibble 乘表 */
static __m128i IDX[4];                  /* P 层源索引（PBOX_INV 融合） */
static __m128i MASKR[4];                /* 目标字节 i%4==r 的字节掩码 */
static __m128i ASSIGN[4];               /* 第 r%4 图案的 S1 指派掩码 */
static uint8_t mul_tabb[16][256];       /* 标量参考用 */

static uint8_t gf8_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        uint8_t hi = a & 0x80;
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1D;
        b >>= 1;
    }
    return r;
}

static void init_tables(void) {
    uint8_t v[16];
    for (int h = 0; h < 16; h++) {
        for (int l = 0; l < 16; l++) v[l] = S0[h*16+l];
        T0H[h] = _mm_loadu_si128((const __m128i*)v);
        for (int l = 0; l < 16; l++) v[l] = S1[h*16+l];
        T1H[h] = _mm_loadu_si128((const __m128i*)v);
    }
    for (int k = 0; k < 16; k++) {
        uint8_t c = MDS[k];
        for (int n = 0; n < 16; n++) v[n] = gf8_mul(c, (uint8_t)n);
        TLO[k] = _mm_loadu_si128((const __m128i*)v);
        for (int n = 0; n < 16; n++) v[n] = gf8_mul(c, (uint8_t)(n<<4));
        THI[k] = _mm_loadu_si128((const __m128i*)v);
        for (int x = 0; x < 256; x++) mul_tabb[k][x] = gf8_mul(c, (uint8_t)x);
    }
    for (int j = 0; j < 4; j++) {
        for (int i = 0; i < 16; i++) v[i] = (uint8_t)PBOX_INV[4*(i/4)+j];
        IDX[j] = _mm_loadu_si128((const __m128i*)v);
        for (int i = 0; i < 16; i++) v[i] = (i%4==j) ? 0xFF : 0x00;
        MASKR[j] = _mm_loadu_si128((const __m128i*)v);
        for (int i = 0; i < 16; i++) v[i] = WEAVE[(i + 4*j) % 16] ? 0xFF : 0x00;
        ASSIGN[j] = _mm_loadu_si128((const __m128i*)v);
    }
}

static inline __m128i gfmul_k(__m128i x, int k) {
    __m128i lo = _mm_and_si128(x, _mm_set1_epi8(0x0F));
    __m128i hi = _mm_srli_epi16(x, 4);
    hi = _mm_and_si128(hi, _mm_set1_epi8(0x0F));   /* srli_epi16 会串入相邻字节高 4 位，掩掉 */
    return _mm_xor_si128(_mm_shuffle_epi8(TLO[k], lo), _mm_shuffle_epi8(THI[k], hi));
}

static inline __m128i sub_layer(__m128i x, int r) {
    __m128i lo = _mm_and_si128(x, _mm_set1_epi8(0x0F));
    __m128i hi = _mm_srli_epi16(x, 4);
    hi = _mm_and_si128(hi, _mm_set1_epi8(0x0F));
    __m128i o0 = ZERO, o1 = ZERO;
    for (int h = 0; h < 16; h++) {
        __m128i m = _mm_cmpeq_epi8(hi, _mm_set1_epi8((char)h));
        o0 = _mm_or_si128(o0, _mm_and_si128(m, _mm_shuffle_epi8(T0H[h], lo)));
        o1 = _mm_or_si128(o1, _mm_and_si128(m, _mm_shuffle_epi8(T1H[h], lo)));
    }
    return _mm_blendv_epi8(o0, o1, ASSIGN[r % 4]);
}

static inline __m128i p_layer(__m128i x) {
    __m128i o = ZERO;
    for (int j = 0; j < 4; j++) {
        __m128i s = _mm_shuffle_epi8(x, IDX[j]);
        for (int r = 0; r < 4; r++)
            o = _mm_xor_si128(o, gfmul_k(_mm_and_si128(s, MASKR[r]), r*4+j));
    }
    return o;
}

/* ---------- 标量参考（同常量，独立执行路径） ---------- */
static inline int assign_s(int i, int r) { return WEAVE[(i + 4*(r%4)) % 16]; }
static void permute_s(const uint8_t in[16], uint8_t out[16]) {
    uint8_t t[16];
    for (int i = 0; i < 16; i++) {
        uint8_t v = 0;
        for (int j = 0; j < 4; j++) v ^= mul_tabb[(i%4)*4+j][in[PBOX_INV[4*(i/4)+j]]];
        t[i] = v;
    }
    memcpy(out, t, 16);
}
static uint32_t be32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put_be32(uint8_t *p, uint32_t x){p[0]=x>>24;p[1]=x>>16;p[2]=x>>8;p[3]=x;}
static uint32_t rotl32(uint32_t x,int n){return (x<<n)|(x>>(32-n));}
static uint32_t sub_word32(uint32_t x){
    uint32_t o=0;
    for(int i=0;i<4;i++){uint8_t v=(uint8_t)(x>>(8*(3-i)));v=(i%2==0)?S0[v]:S1[v];o=(o<<8)|v;}
    return o;
}
static uint32_t F(uint32_t x,uint32_t rc){return rotl32(sub_word32(x),11)^rc;}
static void key_schedule(const uint8_t key[32], uint8_t rk[][16]) {
    uint32_t W[8];
    for (int i=0;i<8;i++) W[i]=be32(key+4*i);
    for (int r=0;r<=ROUNDS;r++){
        for(int t=0;t<STIR;t++) for(int i=0;i<8;i++) W[i]^=F(W[(i+1)%8],RC[r*8+(i+t)%8]);
        for(int i=0;i<4;i++) put_be32(rk[r]+4*i,W[i]);
    }
}
static void encrypt_scalar(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    uint8_t st[16]; memcpy(st,in,16);
    for(int i=0;i<16;i++) st[i]^=rk[0][i];
    for(int r=1;r<=ROUNDS;r++){
        for(int i=0;i<16;i++){uint8_t v=st[i];st[i]=assign_s(i,r)?S1[v]:S0[v];}
        if(r<ROUNDS) permute_s(st,st);
        for(int i=0;i<16;i++) st[i]^=rk[r][i];
    }
    memcpy(out,st,16);
}
static void encrypt_simd(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    __m128i st = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), _mm_loadu_si128((const __m128i*)rk[0]));
    for (int r=1;r<=ROUNDS;r++){
        st = sub_layer(st,r);
        if (r<ROUNDS) st = p_layer(st);
        st = _mm_xor_si128(st, _mm_loadu_si128((const __m128i*)rk[r]));
    }
    _mm_storeu_si128((__m128i*)out, st);
}

static int unhex(const char *s, uint8_t *o, size_t n) {
    for (size_t i=0;i<n;i++){
        int a=s[2*i], b=s[2*i+1];
        a = a<='9'?a-'0':(a|32)-'a'+10; b = b<='9'?b-'0':(b|32)-'a'+10;
        if(a<0||a>15||b<0||b>15) return 0;
        o[i]=(uint8_t)((a<<4)|b);
    }
    return 1;
}
static void phex(const uint8_t *p, size_t n){for(size_t i=0;i<n;i++)printf("%02X",p[i]);}

int main(void) {
    init_tables();
    int fails = 0;
    printf("============================================================\n");
    printf("TWILL v10 · 整轮 SIMD（SSSE3 pshufb）等价性与吞吐\n");
    printf("============================================================\n");
    uint8_t rk[ROUNDS+1][16];
    for (int k=0;k<NKAT;k++){
        uint8_t key[32], pt[16], want[16], got[16], ref[16];
        unhex(KAT_K[k],key,32); unhex(KAT_P[k],pt,16); unhex(KAT_C[k],want,16);
        key_schedule(key,rk);
        encrypt_simd(pt,rk,got); encrypt_scalar(pt,rk,ref);
        int ok = !memcmp(got,want,16) && !memcmp(ref,want,16);
        printf("  KAT %d: %s  SIMD=",k+1,ok?"OK":"FAIL"); phex(got,16); printf("\n");
        if(!ok) fails++;
    }
    /* 随机对拍：SIMD vs 标量参考，v10.1 / F12 每组独立随机密钥（原单一固定密钥） */
    srand(12345);
    int bad=0;
    const int NPAIR = 6000;
    for(int t=0;t<NPAIR;t++){
        uint8_t key[32], pt[16], a[16], b[16];
        for(int i=0;i<32;i++) key[i]=(uint8_t)rand();
        for(int i=0;i<16;i++) pt[i]=(uint8_t)rand();
        key_schedule(key,rk);
        encrypt_simd(pt,rk,a); encrypt_scalar(pt,rk,b);
        if(memcmp(a,b,16)) bad++;
    }
    printf("  SIMD vs 标量参考 %d 组随机密钥对拍: %d 不一致 %s\n",NPAIR,bad,bad?"FAIL":"OK");
    if(bad) fails++;

    /* 吞吐：复用 rk，N 块加密 */
    const int N = 1<<20;
    uint8_t *buf = malloc((size_t)N*16);
    uint8_t tmp[16];
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC,&ts0);
    for(int i=0;i<N;i++){ memset(tmp,(uint8_t)i,16); encrypt_simd(tmp,rk,tmp); buf[i*16]=tmp[0]; }
    clock_gettime(CLOCK_MONOTONIC,&ts1);
    double simd_t = (ts1.tv_sec-ts0.tv_sec)+(ts1.tv_nsec-ts0.tv_nsec)/1e9;
    clock_gettime(CLOCK_MONOTONIC,&ts0);
    for(int i=0;i<N;i++){ memset(tmp,(uint8_t)i,16); encrypt_scalar(tmp,rk,tmp); buf[i*16+1]=tmp[0]; }
    clock_gettime(CLOCK_MONOTONIC,&ts1);
    double scal_t = (ts1.tv_sec-ts0.tv_sec)+(ts1.tv_nsec-ts0.tv_nsec)/1e9;
    printf("  SIMD  : %.3f s = %.2f MiB/s (%.1f ns/块)\n", simd_t, (double)N*16/1048576/simd_t, simd_t/N*1e9);
    printf("  标量  : %.3f s = %.2f MiB/s (%.1f ns/块)\n", scal_t, (double)N*16/1048576/scal_t, scal_t/N*1e9);
    printf("  SIMD/标量 = %.3f×\n", scal_t/simd_t);
    printf("  ⚠️ 吞吐为单负载、单次时钟测量；CPU 争用/并发重任务下比值显著波动（实测 1.33~2.33×），\n");
    printf("     只用于同机同次 SIMD vs 标量对比，不作为稳定性能证据；等价性结论不受影响。\n");
    free(buf);
    printf("============================================================\n总计 %d 项失败\n",fails);
    return fails ? 1 : 0;
}
