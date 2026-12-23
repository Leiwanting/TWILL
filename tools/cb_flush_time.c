/* SPDX-License-Identifier: AGPL-3.0-only */

#include <stdint.h>
static inline uint64_t rdtsc(void){unsigned lo,hi;__asm__ __volatile__("rdtsc":"=a"(lo),"=d"(hi));return ((uint64_t)hi<<32)|lo;}
static inline uint64_t rdtscp(void){unsigned lo,hi;__asm__ __volatile__("rdtscp":"=a"(lo),"=d"(hi)::"rcx");return ((uint64_t)hi<<32)|lo;}
static inline void mfence(void){__asm__ __volatile__("mfence":::"memory");}
static inline void lfence(void){__asm__ __volatile__("lfence":::"memory");}
uint64_t cb_flush_time(const void *p){
    mfence(); uint64_t t0=rdtsc();
    __asm__ __volatile__("clflush (%0)"::"r"(p):"memory");
    mfence(); uint64_t t1=rdtscp(); mfence();
    return t1-t0;
}
void cb_flush_time_lines(const void *p, int n, uint64_t *out){
    const char *q=(const char*)p; mfence();
    for(int i=0;i<n;i++){
        mfence(); uint64_t t0=rdtsc();
        __asm__ __volatile__("clflush (%0)"::"r"(q+64*i):"memory");
        mfence(); uint64_t t1=rdtscp(); mfence();
        out[i]=t1-t0;
    }
}
