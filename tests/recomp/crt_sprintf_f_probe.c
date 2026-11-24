/* VC90 "%f" (runtime/guest/legacy_snprintf.h) against the real DLL's text for the random doubles
 * below 1e10: a digest replay of manifests/windows/crt_sprintf_f_reference.json
 * (domain_below_1e10). The generator is the %.16g probe's (crt_sprintf_g_probe.c). */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Only the formatting function is exercised; the rest of the header needs these to compile. */
static uint8_t memory[0x2000];
static int stops;
#define lock_stop_at(reason,token) ((void)(reason),(void)(token),stops++,exit(97))
#define process_access(a,n,p) ((void)(p),(uint64_t)(a)+(n)<=sizeof memory)
#define MEM32(a) (*(uint32_t *)(memory+(a)))
#define MEM8(a) (memory[(a)])
#define XBOX_PTR(a) ((void *)(memory+(a)))
#define PROCESS_CRT 0u
static const char *cpp_checked_string(uint32_t a,size_t n){(void)n;return (const char *)memory+a;}
#include "../../runtime/guest/legacy_snprintf.h"
#ifndef SPRINTF_SEED
#error "SPRINTF_SEED, SPRINTF_COUNT and SPRINTF_DIGEST are required"
#endif
static uint32_t state=SPRINTF_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static double value(void){
 const uint32_t kind=next()&3,sign=next()&1;double d;
 if(kind==0){uint64_t u;do{const uint64_t high=next(),low=next();u=high<<32|low;}while(((u>>52)&0x7ff)==0x7ff);memcpy(&d,&u,8);return d;}
 if(kind==1){const uint32_t a=next(),b=next()&31;d=(double)(a>>b);}
 else if(kind==2){static const double scale[5]={1,10,100,1000,10000};const uint32_t a=next()%2000000,b=next()%5;d=(double)a/scale[b];}
 else{const uint32_t a=next()>>8,b=next()%24;d=(double)a/(double)(1u<<b);}
 return sign?-d:d;
}
int main(void){
 uint64_t fnv=0xcbf29ce484222325ull;unsigned counted=0;
 for(unsigned i=0;i<SPRINTF_COUNT;i++){
  const double d=value();
  if(!(fabs(d)<1e10))continue;
  char text[64];const int n=cpp_format_vc90_f(d,text,sizeof text);
  if(n<8||n>30)return 2;
  uint64_t u;memcpy(&u,&d,8);counted++;
  for(unsigned b=0;b<8;b++){fnv^=(u>>(8*b))&255;fnv*=0x100000001b3ull;}
  for(int k=0;k<=n;k++){fnv^=(unsigned char)text[k];fnv*=0x100000001b3ull;}
 }
 if(fnv!=SPRINTF_DIGEST||counted!=SPRINTF_IN_DOMAIN){fprintf(stderr,"digest %016llx over %u\n",(unsigned long long)fnv,counted);return 1;}
 /* Spot checks: the game's settings, rounding at the sixth place, tiny negatives. */
 const struct{double v;const char *t;}rows[]={{0.5,"0.500000"},{0.15,"0.150000"},{0.0,"0.000000"},{-0.0,"-0.000000"},
  {1.0000005,"1.000001"},{-1e-9,"-0.000000"},{9999999.9999999,"10000000.000000"},{123.456,"123.456000"}};
 for(unsigned i=0;i<sizeof rows/sizeof *rows;i++){char text[64];cpp_format_vc90_f(rows[i].v,text,sizeof text);if(strcmp(text,rows[i].t)){fprintf(stderr,"%.17g gave %s, want %s\n",rows[i].v,text,rows[i].t);return 3;}}
 return stops;
}
