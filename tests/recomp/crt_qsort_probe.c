/* runtime/guest/crt_qsort_fixture.h against the real VC90 qsort: the same arrays, the same
 * comparator, and the digest of every comparator call and every final array. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint8_t memory[0x4000];
#define MEM8(a) (memory[(a)])
#include "../../runtime/guest/crt_qsort_fixture.h"
#ifndef QSORT_SEED
#error "QSORT_SEED, QSORT_ARRAYS, QSORT_DIGEST and QSORT_CALLS are required"
#endif
#define BASE 0x100u
static uint32_t state=QSORT_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(uint32_t w){for(unsigned b=0;b<4;b++){fnv^=(w>>(8*b))&255;fnv*=0x100000001b3ull;}}
static uint32_t calls;
static int32_t compare(uint32_t a,uint32_t b,void *context){
 (void)context;int32_t x,y;memcpy(&x,memory+a,4);memcpy(&y,memory+b,4);
 const int32_t r=(x>y)-(x<y);mix(a-BASE);mix(b-BASE);mix((uint32_t)r);calls++;return r;
}
int main(void){
 for(unsigned t=0;t<QSORT_ARRAYS;t++){
  const uint32_t shape=next()&3;
  const uint32_t count=shape==0?next()%12:shape==1?next()%40:next()%601;
  const uint32_t width=(next()%3+1)*4;
  const uint32_t range=(next()&1)?(next()%6+1):0x7fffffffu;
  for(uint32_t i=0;i<count;i++){
   const uint32_t key=next()%range;memcpy(memory+BASE+i*width,&key,4);
   for(uint32_t k=4;k<width;k+=4){const uint32_t id=i*16+k;memcpy(memory+BASE+i*width+k,&id,4);}
  }
  mix(count);mix(width);
  cpp_qsort(BASE,count,width,compare,NULL);
  for(uint32_t i=0;i<count*width;i+=4){uint32_t w;memcpy(&w,memory+BASE+i,4);mix(w);}
 }
 if(calls!=QSORT_CALLS){fprintf(stderr,"calls %u\n",calls);return 1;}
 if(fnv!=QSORT_DIGEST){fprintf(stderr,"digest %016llx\n",(unsigned long long)fnv);return 2;}
 return 0;
}
