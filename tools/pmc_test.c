/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdint.h>
static inline uint64_t pmccntr(void){ uint64_t v; __asm__ __volatile__("mrs %0, pmccntr_el0":"=r"(v)); return v; }
int main(void){
    printf("pmccntr: ");
    fflush(stdout);
    uint64_t a = pmccntr();
    volatile uint64_t s=0; for(int i=0;i<1000000;i++) s+=i;
    uint64_t b = pmccntr();
    printf("%llu -> %llu (delta %llu)\n",(unsigned long long)a,(unsigned long long)b,(unsigned long long)(b-a));
    return 0;
}
