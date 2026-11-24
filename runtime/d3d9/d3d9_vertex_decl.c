#include "d3d9_vertex_decl.h"
#include <string.h>
static unsigned le16(const uint8_t *p){return p[0]|((unsigned)p[1]<<8);}
int psych_d9_ffp_declaration(const uint8_t *bytes,size_t length,PsychD9Decl *out){
    /* At most 64 D3D9 elements plus END. Never read beyond the supplied guest
       span; the future guest bridge must validate/map that span first. */
    if(!bytes||!out||length<8||length%8||length>65*8)return PSYCH_D9_DECL_INVALID;
    PsychD9Decl parsed;memset(&parsed,0,sizeof(parsed));
    for(unsigned i=0;i<16;++i)parsed.input[i].stream=-1;
    static const unsigned sizes[8]={4,8,12,16,4,4,4,8};
    unsigned seen[14]={0},unsupported=0;
    for(size_t n=0;n<length;n+=8){
        const uint8_t *p=bytes+n;
        unsigned stream=le16(p),offset=le16(p+2),type=p[4],method=p[5],usage=p[6],index=p[7];
        if(stream==255){
            if(offset||type!=17||method||usage||index||!parsed.elements||n+8!=length)return PSYCH_D9_DECL_INVALID;
            if(unsupported)return PSYCH_D9_DECL_UNSUPPORTED;
            *out=parsed;return PSYCH_D9_DECL_OK; /* atomic publication only */
        }
        if(stream>=16||type>=17||method>6||usage>13||index>=16||parsed.elements==64)return PSYCH_D9_DECL_INVALID;
        if(seen[usage]&(1u<<index))return PSYCH_D9_DECL_INVALID;
        seen[usage]|=1u<<index;++parsed.elements;
        int reg=-1;
        if(usage<=4&&index==0)reg=(int)usage;
        else if(usage==5&&index<8)reg=7+(int)index;
        else if(usage==10&&index<2)reg=5+(int)index;
        /* SH2 attrib() implements D3DVSDT 0..7 exactly. Normalized integer,
           packed/half types, tessellation, POSITIONT and programmable DCL
           binding require explicit backend work, never a default GL_FLOAT. */
        if(type>7||method||reg<0){unsupported=1;continue;}
        if(offset+sizes[type]>65536)return PSYCH_D9_DECL_INVALID;
        if(parsed.input[reg].stream!=-1)return PSYCH_D9_DECL_INVALID;
        parsed.input[reg]=(PsychD9Input){(int)stream,(int)offset,(int)type};
        unsigned end=offset+sizes[type];if(parsed.min_stride[stream]<end)parsed.min_stride[stream]=end;
    }
    return PSYCH_D9_DECL_INVALID; /* missing END */
}
