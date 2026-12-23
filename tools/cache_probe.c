/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdint.h>
#include <stddef.h>
#if defined(__x86_64__) || defined(__i386__)
static inline uint64_t rdtsc(void){ unsigned lo,hi; __asm__ __volatile__("rdtsc":"=a"(lo),"=d"(hi)); return ((uint64_t)hi<<32)|lo; }
static inline uint64_t rdtscp(void){ unsigned lo,hi; __asm__ __volatile__("rdtscp":"=a"(lo),"=d"(hi)::"rcx"); return ((uint64_t)hi<<32)|lo; }
static inline void mfence(void){ __asm__ __volatile__("mfence":::"memory"); }
static inline void lfence(void){ __asm__ __volatile__("lfence":::"memory"); }
static inline void clflush(const void *p){ __asm__ __volatile__("clflush (%0)"::"r"(p):"memory"); }

uint64_t cb_rdtsc(void){ lfence(); return rdtsc(); }
void cb_fence(void){ mfence(); }
void cb_flush(const void *p){ mfence(); clflush(p); mfence(); }
/* reload: 返回读取 *p 的 rdtsc 周期差（含 fence 开销） */
uint64_t cb_reload(const void *p){
    volatile uint64_t v;
    mfence(); uint64_t t0=rdtsc(); lfence();
    v = *(const volatile uint64_t *)p;
    (void)v;
    mfence(); uint64_t t1=rdtscp(); mfence();
    return t1-t0;
}
void cb_flush_lines(const void *p, int nlines){
    const char *q=(const char*)p; mfence();
    for(int i=0;i<nlines;i++) clflush(q+64*i);
    mfence();
}
void cb_reload_lines(const void *p, int nlines, uint64_t *out){
    const char *q=(const char*)p;
    for(int i=0;i<nlines;i++) out[i]=cb_reload(q+64*i);
}
/* prime: 按 64B 步长读一遍驱逐集，返回耗时 */
uint64_t cb_prime(const void *set, size_t nlines){
    const volatile char *q=(const volatile char*)set;
    volatile uint64_t acc=0;
    mfence(); uint64_t t0=rdtsc();
    for(size_t i=0;i<nlines;i++) acc += q[64*i];
    mfence(); uint64_t t1=rdtscp(); mfence();
    return t1-t0;
}
/* 按置换顺序 reload：perm[i] 给出第 i 次读取的行号（真随机访问顺序） */
void cb_reload_perm(const void *p, int n, uint64_t *out, const int *perm){
    const char *q=(const char*)p;
    mfence();
    for(int i=0;i<n;i++){
        int j=perm[i];
        mfence(); uint64_t t0=rdtsc(); lfence();
        volatile uint64_t v = *(const volatile uint64_t *)(q+64*j);
        (void)v;
        mfence(); uint64_t t1=rdtscp(); mfence();
        out[j]=t1-t0;
    }
}

/* 按地址列表 prime/probe：用于精确 L1 set 驱逐集 */
uint64_t cb_prime_list(const void *const *addrs, int n){
    volatile uint64_t acc=0;
    mfence(); uint64_t t0=rdtsc();
    for(int i=0;i<n;i++) acc += *(const volatile uint64_t *)addrs[i];
    mfence(); uint64_t t1=rdtscp(); mfence();
    return t1-t0;
}
/* 攻击序：flush 目标行 -> 调用目标(由 Python 侧) -> reload_lines 分开调用 */
#else
uint64_t cb_rdtsc(void){return 0;} void cb_fence(void){} void cb_flush(const void*p){(void)p;}
uint64_t cb_reload(const void*p){(void)p;return 0;} void cb_flush_lines(const void*p,int n){(void)p;(void)n;}
void cb_reload_lines(const void*p,int n,uint64_t*o){(void)p;(void)n;(void)o;}
uint64_t cb_prime(const void*s,size_t n){(void)s;(void)n;return 0;}
uint64_t cb_prime_list(const void*const*a,int n){(void)a;(void)n;return 0;}
void cb_reload_perm(const void*p,int n,uint64_t*o,const int*perm){(void)p;(void)n;(void)o;(void)perm;}
#endif
