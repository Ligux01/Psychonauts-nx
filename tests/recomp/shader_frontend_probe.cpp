// Authored bounded parser/translator probe. No original shaders or guest logic.
#include "frontend.h"
#include <cstdio>
#include <cstring>
#include <vector>
#include <cstdint>
#include "shader_sm2_cases.h"
static char source[1048576],why[1024];static ShaderInfo info;
static int translate(const std::vector<uint32_t>& words){return psynx_shader_translate_v2((const unsigned char*)words.data(),words.size()*4,source,sizeof(source),&info,sizeof(info),why,sizeof(why));}
static uint64_t control(){
#if defined(__x86_64__)
 unsigned short cw;unsigned mxcsr;asm volatile("fnstcw %0":"=m"(cw));asm volatile("stmxcsr %0":"=m"(mxcsr));return uint64_t(cw)|(uint64_t(mxcsr&~63u)<<16);
#elif defined(__aarch64__)
 uint64_t value;asm volatile("mrs %0,fpcr":"=r"(value));return value;
#else
#error Unsupported control-state probe target
#endif
}
int main(){
 const auto original_control=control();
 std::vector<uint32_t> valid={0xffff0200,0x02000001,0x800f0800,0xa0e40000,0xffff};
 if(!translate(valid)||!info.pixel||info.constants!=1)return 1;
 for(size_t size=0;size<valid.size()*4;size++)if(psynx_shader_translate_v2((const unsigned char*)valid.data(),size,source,sizeof(source),&info,sizeof(info),why,sizeof(why)))return 2;
 std::vector<uint32_t> relative={0xfffe0200,0x03000001,0xc00f0000,0xa0e42000,0xb0000000,0xffff};
 if(!translate(relative)||!info.relative||info.constants!=256)return 3;
 auto bad=valid;bad[0]=0xffff0000;if(translate(bad))return 4;
 bad=valid;bad[1]=0x0200001c;if(translate(bad))return 5;
 bad=valid;bad.pop_back();if(translate(bad))return 6;
 bad={0xffff0200,0x7ffffffe,0xffff};if(translate(bad))return 7;
 for(uint32_t op:{12u,13u,33u}){bad={0xffff0200,0x03000000u|op,0x800f0000,0xa0e40000,0xa0e40000,0xffff};if(translate(bad))return 9;}
 for(const auto& fixture:shader_cases){std::vector<uint32_t> program(fixture.words,fixture.words+fixture.count);if(!translate(program))return 10;for(size_t size=0;size<fixture.count*4;size++)if(psynx_shader_translate_v2((const unsigned char*)fixture.words,size,source,sizeof(source),&info,sizeof(info),why,sizeof(why)))return 11;}
 memset(&info,0xa5,sizeof(info));source[0]='Y';why[0]='X';
 if(psynx_shader_translate_v2((const unsigned char*)valid.data(),valid.size()*4,source,sizeof(source),&info,sizeof(info)-4,why,sizeof(why)))return 12;
 if(info.pixel!=0xa5a5a5a5u||source[0]!='Y'||why[0]!='X')return 13;
 // Deterministic adversarial bytes exercise decode+codegen, not a mirrored expected model.
 uint32_t rng=0x91ead45;unsigned accepted=0;uint64_t digest=1469598103934665603ull;
 for(unsigned n=0;n<30000;n++){
  std::vector<uint32_t> words=n%3==0?valid:n%3==1?relative:std::vector<uint32_t>(shader_cases[n%(sizeof(shader_cases)/sizeof(*shader_cases))].words,shader_cases[n%(sizeof(shader_cases)/sizeof(*shader_cases))].words+shader_cases[n%(sizeof(shader_cases)/sizeof(*shader_cases))].count);
  for(unsigned change=0;change<1+n%3;change++){
   rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;unsigned pos=rng%words.size();
   rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;words[pos]^=n%2? (1u<<(rng%32)):rng;
  }
  if(translate(words)){accepted++;for(const unsigned char* p=(const unsigned char*)source;*p;p++){digest^=*p;digest*=1099511628211ull;}for(size_t n=0;n<sizeof(info);n++){digest^=((unsigned char*)&info)[n];digest*=1099511628211ull;}}
 }
 if(control()!=original_control)return 8;
 printf("{\"passed\":true,\"mutations\":30000,\"accepted_mutations\":%u,\"info_bytes\":%zu,\"generated_digest\":\"%016llx\"}\n",accepted,sizeof(info),(unsigned long long)digest);return 0;
}
