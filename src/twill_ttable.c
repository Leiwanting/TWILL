/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * [LEGACY] 仅对 ≤v10.5（4×4 MDS + 静态 S0/S1）成立；v0.11.0 结构已变，
 * 保留作历史基准，等价性请用 twill.c（默认实现）。
 * TWILL T-table / SIMD 收益量化（v9）
 *
 * 当前 v8 C 实现：S 层 16 次查表 + 融合线性层 64 次乘表查表 = 80 次/轮。
 * T-table 版：预计算 TT[r][i][p][v] = COEF[i][p] · S_{assign(p,r)}(v)，
 *   把 S 查表与 GF 乘融合成一次查表，64 次/轮，但表大 17×16×16×256 = 1.1 MiB。
 *
 * 输出：等价性、分组/CTR 吞吐对比、SSSE3 pshufb GF 乘微基准。
 * 编译: gcc -O3 -march=native -Wall -Wextra -o twill_ttable twill_ttable.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <tmmintrin.h>
#include "twill_ref.h"

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r=0;
    while(b){ if(b&1) r^=a; b>>=1; a=(uint8_t)((a<<1)^(a&0x80?0x1D:0)); }
    return r;
}
/* COEF[i][p]：输出 i=4c+rr 的 MDS[rr][j] · S(st[p])，p=PBOX_INV[4c+j] */
static uint8_t COEF[16][16];
static uint8_t TT[ROUNDS+1][16][16][256];     /* [r][out_i][src_p][v] */

static void tt_init(const uint8_t rk[][16]) {
    (void)rk;
    memset(COEF,0,sizeof(COEF));
    for(int c=0;c<4;c++)
        for(int rr=0;rr<4;rr++)
            for(int j=0;j<4;j++) COEF[4*c+rr][PBOX_INV[4*c+j]]=MDS[4*rr+j];
    for(int r=1;r<=ROUNDS;r++)
        for(int i=0;i<16;i++)
            for(int p=0;p<16;p++)
                if(COEF[i][p]) {
                    int use1=WEAVE[(p+4*(r%4))%16];
                    for(int v=0;v<256;v++)
                        TT[r][i][p][v]=gf_mul(COEF[i][p],use1?S1[v]:S0[v]);
                }
}

static void tt_round(uint8_t st[16], int r) {
    uint8_t o[16];
    for(int i=0;i<16;i++){
        uint8_t v=0;
        for(int p=0;p<16;p++) if(COEF[i][p]) v^=TT[r][i][p][st[p]];
        o[i]=v;
    }
    memcpy(st,o,16);
}
static void tt_s(uint8_t st[16], int r) {
    for(int i=0;i<16;i++) st[i]=WEAVE[(i+4*(r%4))%16]?S1[st[i]]:S0[st[i]];
}
static void tt_enc(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]) {
    uint8_t st[16];
    for(int i=0;i<16;i++) st[i]=in[i]^rk[0][i];
    for(int r=1;r<=ROUNDS;r++){
        if(r<ROUNDS){ tt_round(st,r); }
        else { tt_s(st,r); }
        for(int i=0;i<16;i++) st[i]^=rk[r][i];
    }
    memcpy(out,st,16);
}

/* ---- 当前 v8 实现（乘表融合）参照 ---- */
static uint8_t mul_tab[32][256];
static uint8_t lin_src[16][4];
static void mul_init(void){
    for(int k=0;k<16;k++){
        uint8_t c=MDS[k], ci=MDS_INV[k];
        for(int v=0;v<256;v++){ mul_tab[k][v]=gf_mul(c,(uint8_t)v); mul_tab[16+k][v]=gf_mul(ci,(uint8_t)v); }
    }
    for(int c=0;c<4;c++) for(int r=0;r<4;r++)
        for(int j=0;j<4;j++) lin_src[4*c+r][j]=PBOX_INV[4*c+j];
}
static void lin_fwd(const uint8_t in[16], uint8_t out[16]){
    for(int i=0;i<16;i++){
        uint8_t v=0;
        for(int j=0;j<4;j++) v^=mul_tab[(i%4)*4+j][in[lin_src[i][j]]];
        out[i]=v;
    }
}
static void tbl_s(const uint8_t in[16], uint8_t out[16], int r){
    for(int i=0;i<16;i++) out[i]=WEAVE[(i+4*(r%4))%16]?S1[in[i]]:S0[in[i]];
}
static void cur_enc(const uint8_t in[16], const uint8_t rk[][16], uint8_t out[16]){
    uint8_t st[16],t[16];
    for(int i=0;i<16;i++) st[i]=in[i]^rk[0][i];
    for(int r=1;r<=ROUNDS;r++){
        tbl_s(st,t,r); memcpy(st,t,16);
        if(r<ROUNDS){ lin_fwd(st,t); memcpy(st,t,16); }
        for(int i=0;i<16;i++) st[i]^=rk[r][i];
    }
    memcpy(out,st,16);
}
static uint32_t get_be32(const uint8_t*p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put_be32(uint8_t*p,uint32_t v){p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v;}
static uint32_t sub_word32(uint32_t x){uint32_t o=0;for(int i=0;i<4;i++){uint8_t v=(x>>(8*(3-i)))&0xFF;v=(i%2==0)?S0[v]:S1[v];o=(o<<8)|v;}return o;}
static uint32_t rotl32(uint32_t x,int n){return (x<<n)|(x>>(32-n));}
static void key_schedule(const uint8_t key[32], uint8_t rk[][16]){
    uint32_t W[8];for(int i=0;i<8;i++)W[i]=get_be32(key+4*i);
    for(int r=0;r<=ROUNDS;r++){
        for(int t=0;t<STIR;t++)for(int i=0;i<8;i++)W[i]^=rotl32(sub_word32(W[(i+1)%8]),11)^RC[r*8+((i+t)%8)];
        for(int i=0;i<4;i++)put_be32(rk[r]+4*i,W[i]);
    }
}
static double now(void){struct timespec ts;clock_gettime(CLOCK_MONOTONIC,&ts);return ts.tv_sec+ts.tv_nsec*1e-9;}

/* pshufb GF 乘：16 个系表各自用低/高 nibble 查表 XOR */
static __m128i pshufb_mul(__m128i x, const __m128i *lo, const __m128i *hi) {
    __m128i l=_mm_and_si128(x,_mm_set1_epi8(0x0F));
    __m128i h=_mm_and_si128(_mm_srli_epi16(x,4),_mm_set1_epi8(0x0F));
    (void)lo;(void)hi;
    return _mm_xor_si128(_mm_shuffle_epi8(_mm_load_si128(lo),l),
                         _mm_shuffle_epi8(_mm_load_si128(hi),h));
}

int main(void){
    printf("==============================================================================\n");
    printf("TWILL T-table / SIMD 收益量化\n");
    printf("==============================================================================\n");
    uint8_t key[32],rk[ROUNDS+1][16];
    const char*kh="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    for(int i=0;i<32;i++){unsigned v;sscanf(kh+2*i,"%2X",&v);key[i]=(uint8_t)v;}
    key_schedule(key,rk); mul_init(); tt_init((const uint8_t (*)[16])rk);

    /* [1] 等价性 */
    srand(7);int ok=1;
    for(int i=0;i<512;i++){
        uint8_t in[16],a[16],b[16];
        for(int j=0;j<16;j++) in[j]=(uint8_t)rand();
        cur_enc(in,(const uint8_t (*)[16])rk,a);
        tt_enc(in,(const uint8_t (*)[16])rk,b);
        if(memcmp(a,b,16))ok=0;
    }
    printf("[1] 等价性：T-table 版与 v8 乘表版 512 组随机明文  %s\n",ok?"OK":"FAIL");

    /* [2] 吞吐（3 次中位） */
    const int N=200000;
    double tc[3],tt[3];
    uint8_t in[16],out[16];
    for(int rep=0;rep<3;rep++){
        double t=now();
        for(int i=0;i<N;i++){in[15]=(uint8_t)i;in[14]=(uint8_t)(i>>8);cur_enc(in,(const uint8_t (*)[16])rk,out);}
        tc[rep]=N*16/1048576.0/(now()-t);
        t=now();
        for(int i=0;i<N;i++){in[15]=(uint8_t)i;in[14]=(uint8_t)(i>>8);tt_enc(in,(const uint8_t (*)[16])rk,out);}
        tt[rep]=N*16/1048576.0/(now()-t);
    }
    for(int i=0;i<3;i++)for(int j=i+1;j<3;j++){if(tc[i]>tc[j]){double d=tc[i];tc[i]=tc[j];tc[j]=d;}if(tt[i]>tt[j]){double d=tt[i];tt[i]=tt[j];tt[j]=d;}}
    printf("[2] 分组吞吐 %d 块（3 次中位）\n",N);
    printf("    v8 乘表融合版 : %.2f MiB/s (%.0f 块/s)\n",tc[1],tc[1]*1048576/16);
    printf("    T-table 版    : %.2f MiB/s (%.0f 块/s) ⇒ %+.1f%%\n",tt[1],tt[1]*1048576/16,(tt[1]/tc[1]-1)*100);
    printf("    T-table 大小  : %.2f MiB（%d 轮 ×16×16×256 B，超出 L1、部分落 L2）\n",
           sizeof(TT)/1048576.0,ROUNDS+1);
    printf("    查表次数/轮   : v8 = 16(S)+64(乘表) = 80；T-table = 64（融合但表更大）\n");

    /* [3] SSSE3 pshufb GF 乘微基准 */
    __builtin_cpu_init();
    int ssse3=__builtin_cpu_supports("ssse3");
    printf("[3] SIMD/SSSE3 支持: %s\n",ssse3?"是":"否");
    if(ssse3){
        __m128i lo[16],hi[16],tab[16];
        for(int k=0;k<16;k++){
            uint8_t L[16],H[16];
            for(int v=0;v<16;v++){L[v]=gf_mul(MDS[k],(uint8_t)v);H[v]=gf_mul(MDS[k],(uint8_t)(v<<4));}
            lo[k]=_mm_loadu_si128((const __m128i*)L);hi[k]=_mm_loadu_si128((const __m128i*)H);
        }
        for(int k=0;k<16;k++) tab[k]=_mm_set1_epi8((char)(k*17+3));
        const int M=2000000;
        volatile uint8_t sink=0;
        uint8_t tmp[16];
        double t=now();
        for(int i=0;i<M;i++){
            __m128i r=_mm_setzero_si128();
            for(int k=0;k<16;k++) r=_mm_xor_si128(r,pshufb_mul(tab[k],&lo[k],&hi[k]));
            _mm_storeu_si128((__m128i*)tmp,r);
            sink^=tmp[i&15];
        }
        double dt=now()-t;
        printf("    pshufb GF 乘（16 路并行字节 × %d 次）: %.1f M 乘组/s, %.2f ns/16 乘组\n",
               M,M/dt/1e6,dt/M*1e9);
        printf("    对比标量 gf_mul 循环 ≈ 8 次迭代 ⇒ SIMD 可把 GF 乘降到查表+shuffle；\n");
        printf("    但 TWILL 的瓶颈是 SBox 查表与轮间依赖，pshufb 单独收益需整轮 SIMD 化才体现。\n");
    }
    printf("[4] 结论\n");
    printf("    T-table 与 SIMD 的实测收益见上；若 T-table 未提速，说明大表缓存代价抵消了\n");
    printf("    查表融合收益，默认实现保持 v8 乘表融合版（1.1 MiB 表不适合嵌入式）。\n");
    printf("    ⚠️ 本基准只测吞吐，不测恒时性：T-table 与 pshufb 版都仍是数据相关查表，\n");
    printf("       不解决 cache-timing；恒时需求请用 twill_ct.c 的 bitsliced 实现。\n");
    printf("==============================================================================\n");
    printf("总计 %s\n",ok?"0 项失败":"1 项失败");
    return ok?0:1;
}
