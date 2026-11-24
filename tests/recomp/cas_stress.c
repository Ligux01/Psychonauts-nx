/* Atomic-primitive stress only: no guest scheduler or Windows ordering claim. */
#include "recomp_types.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#define DEST 0x11000u
enum { THREADS=4, STEPS=10000 };
ptrdiff_t g_xbox_mem_offset;
_Alignas(4) static uint32_t counter;
static uint32_t claims[THREADS][STEPS];
static int process_access(uint32_t a,uint32_t n,uint32_t p) { return a==DEST && n==4 && p==3; }
#include "../../runtime/guest/interlocked_fixture.h"
static void *worker(void *arg) {
    size_t t=(size_t)arg;
    for(unsigned i=0;i<STEPS;i++) {
        uint32_t old=__atomic_load_n(&counter,__ATOMIC_SEQ_CST),actual;
        while((actual=process_cas_word(DEST,old+1u,old))!=old)old=actual;
        claims[t][i]=old;
    }
    return NULL;
}
int main(void) {
    g_xbox_mem_offset=(ptrdiff_t)(uintptr_t)&counter-DEST;
    pthread_t threads[THREADS];
    for(size_t i=0;i<THREADS;i++)if(pthread_create(&threads[i],NULL,worker,(void *)i))return 1;
    for(unsigned i=0;i<THREADS;i++)if(pthread_join(threads[i],NULL))return 2;
    if(counter!=THREADS*STEPS)return 3;
    uint8_t seen[THREADS*STEPS]={0};
    for(unsigned t=0;t<THREADS;t++)for(unsigned i=0;i<STEPS;i++) {
        uint32_t old=claims[t][i];
        if(old>=THREADS*STEPS || seen[old]++)return 4;
    }
    puts("40000 successful increments; 40000 unique previous values");
    return 0;
}
