#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <fenv.h>
#include "../../runtime/guest/d3dx_inverse_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
static int test_case(unsigned kind) {
    uint32_t input[16]={0x3f800000u,0,0,0,0,0x3f800000u,0,0,
                       0,0,0x3f800000u,0,0,0,0x43480000u,0x3f800000u};
    uint32_t expected[16]={0x3f7fffffu,0,0,0,0,0x3f7fffffu,0,0,
                                0,0,0x3f7fffffu,0,0,0,0xc347ffffu,0x3f7fffffu};
    uint32_t expected_det=0x3f800000u;
    if(kind) {
        const uint32_t projection[16]={0x3fc4d445u,0,0,0,0,0x4003382eu,0,0,
                                      0,0,0xbf80068eu,0xbf800000u,0,0,0xc1200832u,0};
        const uint32_t inverse[16]={0x3f267ab8u,0x80000000u,0x80000000u,0x80000000u,
            0x80000000u,0x3ef9b815u,0x80000000u,0x80000000u,
            0x80000000u,0x80000000u,0x80000000u,0xbdccc250u,
            0x80000000u,0x80000000u,0xbf800000u,0x3dccccccu};
        memcpy(input,projection,64);memcpy(expected,inverse,64);expected_det=0xc1fc4676u;
    }
    union {float f;uint32_t u;} det={.u=expected_det},seed;
    seed.f=cpp_camera_reciprocal_seed(det.f);
    CHECK(seed.u==(kind?0xbd01e000u:0x3f7ff000u));
    uint32_t box[18],saved[18],detbox[3]={0x12345678u,0,0x98765432u};
    memset(box,0xa5,sizeof box);memcpy(saved,box,sizeof box);
    feclearexcept(FE_ALL_EXCEPT);feraiseexcept(FE_INVALID);
    int flags=fetestexcept(FE_ALL_EXCEPT);
    CHECK(cpp_camera_inverse(input,box+1,detbox+1,0x27f));
    CHECK(!memcmp(box+1,expected,64) && detbox[1]==expected_det);
    CHECK(box[0]==saved[0] && box[17]==saved[17]);
    CHECK(detbox[0]==0x12345678u && detbox[2]==0x98765432u);
    CHECK(fetestexcept(FE_ALL_EXCEPT)==flags && fegetround()==FE_TONEAREST);
    memcpy(saved,box,sizeof box);
    for(unsigned i=0;i<16;i++) {
        uint32_t original=input[i];input[i]=(i&1)?0x7f800000u:0xffc00000u;detbox[1]=0xaabbccddu;
        CHECK(!cpp_camera_inverse(input,box+1,detbox+1,0x27f));
        CHECK(!memcmp(saved,box,sizeof box)&&detbox[1]==0xaabbccddu);input[i]=original;
    }
    CHECK(!cpp_camera_inverse(input,box+1,detbox+1,0x37f));
    CHECK(!memcmp(saved,box,sizeof box)&&detbox[1]==0xaabbccddu);
    CHECK(!fesetround(FE_DOWNWARD));
    CHECK(!cpp_camera_inverse(input,box+1,detbox+1,0x27f));
    CHECK(fegetround()==FE_DOWNWARD && !memcmp(saved,box,sizeof box));
    CHECK(!fesetround(FE_TONEAREST));
    return 0;
}

#ifdef INVERSE_SEED
static uint32_t state=INVERSE_SEED;
static uint32_t next(void){uint32_t x=state;x^=x<<13;x^=x>>17;x^=x<<5;state=x;return x;}
static uint32_t word(void){uint32_t k=next()&7,v=next();if(k==0)return v&0x80000000u;if(k==1)return v&0x807fffffu;return (v&0x807fffffu)|((100+next()%57)<<23);}
static uint64_t fnv=0xcbf29ce484222325ull;
static void mix(const uint32_t *w,unsigned n){for(unsigned i=0;i<n;i++)for(unsigned b=0;b<4;b++){fnv^=(w[i]>>(8*b))&255;fnv*=0x100000001b3ull;}}
static int digest_case(void){
    unsigned mixed=0;
    for(unsigned c=0;c<INVERSE_COUNT;c++){
        uint32_t w[16],out[16],d=0;
        for(unsigned i=0;i<16;i++)w[i]=word();
        if(cpp_camera_inverse(w,out,&d,0x27f)!=1)continue; /* the DLL side skips NULL results too */
        mix(w,16);mix(out,16);mix(&d,1);mixed++;
    }
    CHECK(mixed==INVERSE_MIXED&&fnv==INVERSE_DIGEST);
    /* Singular and nearly singular matrices (manifests/windows/d3dx_inverse_singular_windows_reference.json):
     * where the DLL returns NULL and stores nothing, 2 and nothing stored; where it returns NaN or zero
     * matrices (tiny or overflowing determinants), still refused. */
    static const struct {uint32_t input[16];int expected;} measured[]={{{0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u},2},{{0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},2},{{0x3f800000u,0x40000000u,0x40400000u,0x00000000u,0x3f800000u,0x40000000u,0x40400000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},2},{{0x1e3ce508u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x1e3ce508u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},0},{{0x0da24260u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x0da24260u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x0da24260u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},2},{{0x5f0ac723u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x5f0ac723u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},0},{{0x7149f2cau,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x7149f2cau,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u},0},{{0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x3f800000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u,0x00000000u},2}};
    for(unsigned c=0;c<sizeof measured/sizeof *measured;c++){
        uint32_t box[16],d=0xaabbccddu;
        for(unsigned i=0;i<16;i++)box[i]=0x7f13579bu+i;
        CHECK(cpp_camera_inverse(measured[c].input,box,&d,0x27f)==measured[c].expected&&d==0xaabbccddu);
        for(unsigned i=0;i<16;i++)CHECK(box[i]==0x7f13579bu+i);
    }
    return 0;
}
#endif
int main(void){CHECK(!test_case(0));CHECK(!test_case(1));
#ifdef INVERSE_SEED
    CHECK(!digest_case());
#endif
    return 0;}
