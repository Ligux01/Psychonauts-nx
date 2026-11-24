#pragma once
#include <stdint.h>
#include <stddef.h>
/* Authored L8 BOX reduction, independently checked against native d3dx9_40.
 * Exact reached square power-of-two levels only. Destination padding untouched. */
static inline int psych_d9_l8_box_level(const unsigned char*src,uint32_t width,uint32_t height,uint32_t src_pitch,size_t src_size,unsigned char*dst,uint32_t dst_pitch,size_t dst_size){
 if(!src||!dst||width!=height||width<2||width>256||(width&(width-1))||src_pitch!=((width+3)&~3u)||dst_pitch!=(((width/2)+3)&~3u))return 1;
 size_t source_bytes=(size_t)src_pitch*height,dest_bytes=(size_t)dst_pitch*(height/2);
 if(src_size<source_bytes||dst_size<dest_bytes||(uintptr_t)src>UINTPTR_MAX-source_bytes||(uintptr_t)dst>UINTPTR_MAX-dest_bytes)return 1;
 if((uintptr_t)src<(uintptr_t)dst+dest_bytes&&(uintptr_t)dst<(uintptr_t)src+source_bytes)return 1;
 for(uint32_t y=0;y<height/2;y++)for(uint32_t x=0;x<width/2;x++){
  uint32_t a=2*y*src_pitch+2*x;
  dst[y*dst_pitch+x]=(unsigned char)(((uint32_t)src[a]+src[a+1]+src[a+src_pitch]+src[a+src_pitch+1]+2)/4);
 }
 return 0;
}
