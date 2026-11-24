#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <fenv.h>
#include "../../runtime/guest/d3dx_projection_fixture.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d\n",__LINE__);return 1;}}while(0)
int main(void) {
    uint32_t input[4]={0x3f685696u,0x3faaaaabu,0x41200000u,0x47435000u};
    const uint32_t expected[16]={0x3fc4d445u,0,0,0,0,0x4003382eu,0,0,
                                0,0,0xbf80068eu,0xbf800000u,0,0,0xc1200832u,0};
    uint32_t box[18],saved[18];memset(box,0xa5,sizeof box);memcpy(saved,box,sizeof box);
    feclearexcept(FE_ALL_EXCEPT);feraiseexcept(FE_INVALID);
    int flags=fetestexcept(FE_ALL_EXCEPT);
    CHECK(cpp_projection_matrix(input,box+1,0x27f));
    CHECK(!memcmp(box+1,expected,64));
    CHECK(box[0]==saved[0] && box[17]==saved[17]);
    CHECK(fetestexcept(FE_ALL_EXCEPT)==flags && fegetround()==FE_TONEAREST);
    memcpy(saved,box,sizeof box);
    /* Other inputs are admitted since the random differential against the DLL
     * (tests/test_d3dx_perspective.py); only the guard words around the output stay untouched. */
    for(unsigned i=0;i<4;i++) {
        uint32_t original=input[i];input[i]^=1;
        CHECK(cpp_projection_matrix(input,box+1,0x27f));
        CHECK(box[0]==saved[0] && box[17]==saved[17]);input[i]=original;
    }
    CHECK(cpp_projection_matrix(input,box+1,0x27f));
    memcpy(saved,box,sizeof box);
    CHECK(!cpp_projection_matrix(input,box+1,0x37f));
    CHECK(!memcmp(saved,box,sizeof box));
    CHECK(!fesetround(FE_DOWNWARD));
    CHECK(!cpp_projection_matrix(input,box+1,0x27f));
    CHECK(fegetround()==FE_DOWNWARD && !memcmp(saved,box,sizeof box));
    CHECK(!fesetround(FE_TONEAREST));
    return 0;
}
