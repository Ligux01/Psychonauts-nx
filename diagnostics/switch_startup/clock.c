#define _POSIX_C_SOURCE 200809L
#include "clock.h"
#include <time.h>
static uint64_t origin,last;
static int initialized;
int startup_clock_convert(uint64_t ns,uint64_t *qpc,uint64_t *tsc) {
    if(!qpc || !tsc || ns>INT64_MAX-1000000000ull)return -1;
    *qpc=1000000000ull+ns;
    *tsc=(uint64_t)((__uint128_t)ns*2400000000ull/1000000000ull+5000000000ull);
    return 0;
}
int startup_clock_read(uint64_t *ns,uint64_t *qpc,uint64_t *tsc) {
    struct timespec now;
    if(!ns || clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec<0 ||
       now.tv_nsec<0 || now.tv_nsec>=1000000000L ||
       (__uint128_t)now.tv_sec*1000000000u+(unsigned long)now.tv_nsec>UINT64_MAX)return -1;
    uint64_t value=(uint64_t)now.tv_sec*1000000000ull+(unsigned long)now.tv_nsec;
    if(!initialized){origin=last=value;initialized=1;}
    if(value<last || value-origin>INT64_MAX)return -1;
    last=value;*ns=value-origin;
    return startup_clock_convert(*ns,qpc,tsc);
}
