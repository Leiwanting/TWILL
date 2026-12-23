/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ---- aarch64 原语 ---- */
static inline uint64_t cntvct(void){ uint64_t v; __asm__ __volatile__("isb; mrs %0, cntvct_el0":"=r"(v)); return v; }
static inline uint64_t cntfrq(void){ uint64_t v; __asm__ __volatile__("mrs %0, cntfrq_el0":"=r"(v)); return v; }
static inline void dsb(void){ __asm__ __volatile__("dsb sy":::"memory"); }
static inline void isb(void){ __asm__ __volatile__("isb":::"memory"); }
static inline void dcivac(const void *p){ __asm__ __volatile__("dc civac, %0"::"r"(p):"memory"); }

uint64_t tsc(void){ return cntvct(); }
uint64_t freq(void){ return cntfrq(); }

/* 逐行 flush（64B 步长），末尾 dsb+isb 保证落定 */
void flush_lines(const void *base, int n){
    const char *q = (const char*)base;
    for(int i=0;i<n;i++) dcivac(q + 64*i);
    dsb(); isb();
}

/* 按给定地址数组逐个读取并序列化。
 * 每次读前 dsb ⇒ cache miss 必须先完成才能进入下一次读 ⇒ 延迟线性累加。
 * 返回总 tick。 */
uint64_t time_reads(const void *const *addrs, int count){
    volatile uint64_t acc = 0;
    dsb(); isb();
    uint64_t t0 = cntvct();
    for(int i=0;i<count;i++){
        dsb();
        acc += *(const volatile uint64_t*)addrs[i];
    }
    dsb();
    uint64_t t1 = cntvct();
    (void)acc;
    return t1 - t0;
}

/* 同上但读同一地址 count 次（用于测 dsb 基线开销） */
uint64_t time_same(const void *p, int count){
    volatile uint64_t acc = 0;
    dsb(); isb();
    uint64_t t0 = cntvct();
    for(int i=0;i<count;i++){
        dsb();
        acc += *(const volatile uint64_t*)p;
    }
    dsb();
    uint64_t t1 = cntvct();
    (void)acc;
    return t1 - t0;
}

/* 纯 dsb 空转基线（不读内存） */
uint64_t time_dsb_only(int count){
    volatile uint64_t acc = 0;
    dsb(); isb();
    uint64_t t0 = cntvct();
    for(int i=0;i<count;i++){ dsb(); acc += (uint64_t)i; }
    dsb();
    uint64_t t1 = cntvct();
    (void)acc;
    return t1 - t0;
}

/* 一次性把整块读热（不做计时） */
void touch_lines(const void *base, int n){
    const volatile char *q = (const volatile char*)base;
    volatile uint64_t acc = 0;
    for(int i=0;i<n;i++) acc += q[64*i];
    dsb();
    (void)acc;
}
