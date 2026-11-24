#include "d3d9_box_filter.h"
#include <stdio.h>
#include <string.h>
#include "box_mip_expected.h"
int main(void){
 unsigned char image[7][4096];
 for(unsigned pattern=0;pattern<5;pattern++){
  memset(image,0xa5,sizeof image);uint32_t seed=0x12345678;
  for(unsigned y=0;y<64;y++)for(unsigned x=0;x<64;x++){
   seed=1664525u*seed+1013904223u;unsigned value=pattern==0?(x+y)&255:pattern==1?seed>>24:pattern==2?((x&1)&&(y&1)?2:0):pattern==3?((x==0&&y==0)?255:0):((x+3*y)&7);image[0][y*64+x]=(unsigned char)value;
  }
  for(unsigned level=1;level<7;level++){
   unsigned width=64u>>(level-1),pitch=(width+3)&~3u,dest_width=width/2,dest_pitch=(dest_width+3)&~3u;
   if(psych_d9_l8_box_level(image[level-1],width,width,pitch,pitch*width,image[level],dest_pitch,dest_pitch*dest_width))return 91;
   uint32_t hash=2166136261u;for(unsigned y=0;y<dest_width;y++)for(unsigned x=0;x<dest_width;x++){hash^=image[level][y*dest_pitch+x];hash*=16777619u;}
   if(hash!=expected_box[pattern][level-1])return 92;
   for(unsigned y=0;y<dest_width;y++)for(unsigned x=dest_width;x<dest_pitch;x++)if(image[level][y*dest_pitch+x]!=0xa5)return 93;
  }
 }
 if(!psych_d9_l8_box_level(image[0],64,64,64,4096,image[0],32,1024))return 94;
 memset(image[1],0xa5,4096);if(!psych_d9_l8_box_level(image[0],64,64,64,4095,image[1],32,1024)||image[1][0]!=0xa5)return 95;

 static unsigned char large[9][65536];uint32_t seed=0x12345678;
 for(unsigned y=0;y<256;y++)for(unsigned x=0;x<256;x++){seed=1664525u*seed+1013904223u;large[0][y*256+x]=(unsigned char)(seed>>24);}
 const uint32_t expected256[]={0x9BD08192u,0xEE0F7A12u,0x0474F61Fu,0x5B2ECC6Bu,0xFB3E95E7u,0xD2045F07u,0x0572805Du,0x840B920Cu};
 for(unsigned n=1;n<9;n++){
  unsigned w=256u>>(n-1),pitch=(w+3)&~3u,dw=w/2,dp=(dw+3)&~3u;
  if(psych_d9_l8_box_level(large[n-1],w,w,pitch,pitch*w,large[n],dp,dp*dw))return 96;
  uint32_t hash=2166136261u;for(unsigned y=0;y<dw;y++)for(unsigned x=0;x<dw;x++){hash^=large[n][y*dp+x];hash*=16777619u;}
  if(hash!=expected256[n-1])return 97;
 }
 puts("authored native D3DX BOX pixels and padding match");return 0;
}
