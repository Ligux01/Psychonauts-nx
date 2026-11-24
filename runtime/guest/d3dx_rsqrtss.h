#pragma once
#include <stdint.h>
#include <string.h>
#include "d3dx_rsqrtss_table.h"

/* RSQRTSS of a positive normal float, from the measured table. */
static float cpp_rsqrtss(float value){
    uint32_t x;memcpy(&x,&value,4);
    const int32_t u=(int32_t)((x>>23)&255u)-127;
    const int32_t half=u>=0?u/2:-((1-u)/2);
    const uint32_t r=cpp_rsqrtss_table[u&1][(x>>12)&2047u]-(uint32_t)(half*(1<<23));
    float out;memcpy(&out,&r,4);return out;
}

