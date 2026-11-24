#include "d3d9_vertex_decl.h"
#include <stdio.h>
#include <string.h>
int main(void){
    unsigned char bytes[521];size_t n=fread(bytes,1,sizeof(bytes),stdin);
    PsychD9Decl out;memset(&out,0x5a,sizeof(out));
    int rc=psych_d9_ffp_declaration(bytes,n,&out);
    printf("%d %u",rc,out.elements);
    for(unsigned i=0;i<16;++i)printf(" %d %d %d %u",out.input[i].stream,out.input[i].offset,out.input[i].type,out.min_stride[i]);
    puts("");return 0;
}
