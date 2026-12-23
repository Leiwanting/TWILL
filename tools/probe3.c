/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdint.h>
#include <stddef.h>

static inline uint64_t cntvct(void){ uint64_t v; __asm__ __volatile__("isb; mrs %0, cntvct_el0":"=r"(v)); return v; }
static inline uint64_t cntfrq(void){ uint64_t v; __asm__ __volatile__("mrs %0, cntfrq_el0":"=r"(v)); return v; }
static inline void dsb(void){ __asm__ __volatile__("dsb sy":::"memory"); }
static inline void isb(void){ __asm__ __volatile__("isb":::"memory"); }
static inline void dcivac(const void *p){ __asm__ __volatile__("dc civac, %0"::"r"(p):"memory"); }

uint64_t tsc(void){ return cntvct(); }
uint64_t freq(void){ return cntfrq(); }

void flush_lines(const void *base, int n){
    const char *q = (const char*)base;
    for(int i=0;i<n;i++) dcivac(q + 64*i);
    dsb(); isb();
}

void flush_list(const void *base, const int *lines, int n){
    const char *q = (const char*)base;
    for(int i=0;i<n;i++) dcivac(q + 64*lines[i]);
    dsb(); isb();
}

void touch_list(const void *base, const int *lines, int n){
    const volatile char *q = (const volatile char*)base;
    volatile uint64_t acc = 0;
    for(int i=0;i<n;i++) acc += q[64*lines[i]];
    dsb();
    (void)acc;
}

uint64_t time_list(const void *base, const int *lines, int n){
    const volatile char *q = (const volatile char*)base;
    volatile uint64_t acc = 0;
    dsb(); isb();
    uint64_t t0 = cntvct();
    for(int i=0;i<n;i++){
        dsb();
        acc += q[64*lines[i]];
    }
    dsb();
    uint64_t t1 = cntvct();
    (void)acc;
    return t1 - t0;
}

void time_list_per(const void *base, const int *lines, int n, int M, uint64_t *out){
    const volatile char *q = (const volatile char*)base;
    volatile uint64_t acc = 0;
    for(int i=0;i<n;i++){
        const volatile char *p = q + 64*lines[i];
        dsb(); isb();
        uint64_t t0 = cntvct();
        for(int m=0;m<M;m++){ dsb(); acc += p[0]; }
        dsb();
        out[i] = cntvct() - t0;
    }
    (void)acc;
}

/* 逐行计时，每行 M 次读，顺序由 lines 给出（调用方可预先洗牌）。
 * out[i] 对应 lines[i]，是独立 tick 增量，不是总和。 */
void time_lines_each(const void *base, const int *lines, int n, int M, uint64_t *out){
    const volatile char *q = (const volatile char*)base;
    volatile uint64_t acc = 0;
    for(int i=0;i<n;i++){
        const volatile char *p = q + 64*lines[i];
        dsb(); isb();
        uint64_t t0 = cntvct();
        for(int m=0;m<M;m++){
            dsb();
            acc += p[0];
        }
        dsb();
        out[i] = cntvct() - t0;
    }
    (void)acc;
}

