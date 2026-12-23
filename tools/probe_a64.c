/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdint.h>
#include <stddef.h>
#if defined(__aarch64__)
static inline uint64_t cntvct(void){ uint64_t v; __asm__ __volatile__("isb; mrs %0, cntvct_el0":"=r"(v)); return v; }
static inline uint64_t cntfrq(void){ uint64_t v; __asm__ __volatile__("mrs %0, cntfrq_el0":"=r"(v)); return v; }
static inline void dcivac(const void *p){ __asm__ __volatile__("dc civac, %0"::"r"(p):"memory"); }
static inline void isb(void){ __asm__ __volatile__("isb":::"memory"); }
uint64_t cb_rdtsc(void){ return cntvct(); }
uint64_t cb_freq(void){ return cntfrq(); }
void cb_fence(void){ isb(); }
void cb_flush(const void *p){ dcivac(p); isb(); }
uint64_t cb_reload(const void *p){
    volatile uint64_t v;
    isb(); uint64_t t0=cntvct();
    v = *(const volatile uint64_t *)p; (void)v;
    isb(); uint64_t t1=cntvct();
    return t1-t0;
}
void cb_flush_lines(const void *p, int nlines){ const char *q=(const char*)p; for(int i=0;i<nlines;i++) dcivac(q+64*i); isb(); }
void cb_reload_lines(const void *p, int nlines, uint64_t *out){
    const char *q=(const char*)p;
    for(int i=0;i<nlines;i++) out[i]=cb_reload(q+64*i);
}
void cb_reload_perm(const void *p, int n, uint64_t *out, const int *perm){
    const char *q=(const char*)p;
    for(int i=0;i<n;i++){ int j=perm[i]; out[j]=cb_reload(q+64*j); }
}
/* 批量计时：一次读 n 次同一地址，返回总 tick（放大分辨率不足） */
uint64_t cb_reload_n(const void *p, int n){
    volatile uint64_t acc=0; const volatile uint64_t *q=(const volatile uint64_t*)p;
    isb(); uint64_t t0=cntvct();
    for(int i=0;i<n;i++) acc += q[0];
    isb(); uint64_t t1=cntvct();
    (void)acc; return t1-t0;
}
uint64_t cb_flush_n(const void *p, int nlines){ isb(); uint64_t t0=cntvct(); const char*q=(const char*)p; for(int i=0;i<nlines;i++) dcivac(q+64*i); isb(); return cntvct()-t0; }
#else
uint64_t cb_rdtsc(void){return 0;} uint64_t cb_freq(void){return 1;} void cb_fence(void){}
void cb_flush(const void*p){(void)p;} uint64_t cb_reload(const void*p){(void)p;return 0;}
void cb_flush_lines(const void*p,int n){(void)p;(void)n;} void cb_reload_lines(const void*p,int n,uint64_t*o){(void)p;(void)n;(void)o;}
void cb_reload_perm(const void*p,int n,uint64_t*o,const int*perm){(void)p;(void)n;(void)o;(void)perm;}
uint64_t cb_reload_n(const void*p,int n){(void)p;(void)n;return 0;} uint64_t cb_flush_n(const void*p,int n){(void)p;(void)n;return 0;}
#endif
