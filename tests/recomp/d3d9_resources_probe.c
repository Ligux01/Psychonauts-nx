/* Host resource ABI negative controls. No GPU implementation is simulated. */
#include "d3d9_resources.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int owned=1,resolves;
static int owner(void*p){(void)p;return owned;}
static void unexpected_gl(void){abort();}
static void *resolve(void*p,const char*n){(void)p;(void)n;resolves++;void(*f)(void)=unexpected_gl;void*out=NULL;_Static_assert(sizeof out==sizeof f,"host pointer ABI");memcpy(&out,&f,sizeof out);return out;}
static void *missing(void*p,const char*n){(void)p;(void)n;resolves++;return NULL;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"resource ABI assertion %d\n",__LINE__);return 91;}}while(0)
static int test_handle_index(void) {
    PsychD9Resources *s = psych_d9_resources_open_null();
    CHECK(s);
    uint32_t first, handle, kind, width, height, detail, name;
    CHECK(!psych_d9_resource_create(s, PSYCH_D9_L8_MANAGED, 1, 1, &first));
    for (uint32_t expected = 2; expected <= 16384; expected++) {
        CHECK(!psych_d9_resource_create(s, PSYCH_D9_L8_MANAGED, 1, 1, &handle));
        CHECK(handle == expected);
    }
    handle = 0;
    CHECK(psych_d9_resource_create(s, PSYCH_D9_L8_MANAGED, 1, 1, &handle) && handle == 0);
    CHECK(!psych_d9_resource_release(s, 8000));
    /* Recycle one row until a new handle collides with the first one's bucket. */
    for (uint32_t expected = 16385; expected <= 32768; expected++) {
        CHECK(!psych_d9_resource_create_managed_buffer(s, 64, &handle) && handle == expected);
        if (expected != 32768) CHECK(!psych_d9_resource_release(s, handle));
    }
    CHECK(psych_d9_resource_release(s, 8000));
    CHECK(!psych_d9_resource_describe(s, first, &kind, &width, &height, &detail, &name));
    CHECK(kind == PSYCH_D9_L8_MANAGED && width == 1);
    CHECK(!psych_d9_resource_release(s, first));
    CHECK(psych_d9_resource_describe(s, first, &kind, &width, &height, &detail, &name));
    CHECK(!psych_d9_resource_describe(s, handle, &kind, &width, &height, &detail, &name));
    CHECK(kind == PSYCH_D9_VERTEX_BUFFER && width == 64);
    CHECK(!psych_d9_resources_close(s));
    return 0;
}
int main(void){
 CHECK(!psych_d9_resources_open(NULL,owner,NULL));CHECK(!psych_d9_resources_open(resolve,NULL,NULL));
 owned=0;CHECK(!psych_d9_resources_open(resolve,owner,NULL));CHECK(!resolves);owned=1;
 CHECK(!psych_d9_resources_open(missing,owner,NULL));CHECK(resolves==1);
 PsychD9Resources*s=psych_d9_resources_open(resolve,owner,NULL);CHECK(s);uint32_t out=0x12345678;unsigned char data[4]={0};
 CHECK(psych_d9_resource_create(s,99,1,1,&out)&&out==0x12345678);CHECK(psych_d9_resource_create(s,PSYCH_D9_L8_MANAGED,2,1,&out)&&out==0x12345678);
 CHECK(psych_d9_resource_create(s,PSYCH_D9_RGBA8_TARGET,640,480,NULL));CHECK(psych_d9_resource_upload(s,7,data,4,1));CHECK(psych_d9_resource_release(s,7));
 owned=0;CHECK(psych_d9_resource_create(s,PSYCH_D9_L8_MANAGED,1,1,&out));CHECK(psych_d9_resources_close(s)==2);owned=1;
 CHECK(!psych_d9_resources_close(s));CHECK(!test_handle_index());puts("native resource ABI, owner, resolver and before-effect guards passed");return 0;
}
