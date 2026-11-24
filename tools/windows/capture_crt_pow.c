/* Native VC90 x86 _CIpow, through the existing trusted activation facilities. */
#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char output[262144];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(const char*k,unsigned v){static const char d[]="0123456789ABCDEF";str("\"");str(k);str("\":\"");for(int i=7;i>=0;i--)output[used++]=d[(v>>(4*i))&15];str("\",");}
static void key(char*s,const char*prefix,unsigned n){while(*prefix)*s++=*prefix++;*s++='0'+n/100;*s++='0'+(n/10)%10;*s++='0'+n%10;*s=0;}
extern void probe_pow(void*,float,float,unsigned*);
__asm__(".text\n.globl _probe_pow\n_probe_pow:\n"
 "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 20(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nflds 12(%ebp)\nfstpt 44(%edi)\nfldt 44(%edi)\nflds 16(%ebp)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "movl $0x12345678,%eax\nmovl $0x23456789,%ecx\nmovl $0x3456789a,%edx\ncall *%esi\n"
 "movl %eax,16(%edi)\nmovl %ecx,20(%edi)\nmovl %edx,24(%edi)\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfldt 56(%edi)\nfstpl 68(%edi)\nfldt 56(%edi)\nfstps 36(%edi)\nfstps 40(%edi)\npopl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
#include "crt_trig_reference.h"
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");if(!crt)ExitProcess(93);void*fn=GetProcAddress(crt,"_CIpow");if(!fn)ExitProcess(94);
 str("{");hex("pointer_bytes",sizeof(void*));
 for(unsigned i=0;i<256;i++){
  union{float f;unsigned u;}base;volatile float value=(float)i/256.0f;base.f=value;unsigned row[20]={0};probe_pow(fn,base.f,1.0f,row);char k[32];key(k,"base_",i);hex(k,base.u);key(k,"result_",i);hex(k,row[9]);
  if(row[11]!=row[14]||row[12]!=row[15]||(row[13]&65535)!=(row[16]&65535))ExitProcess(96);
  key(k,"status_",i);hex(k,row[7]);
  key(k,"eax_",i);hex(k,row[4]);key(k,"ecx_",i);hex(k,row[5]);key(k,"edx_",i);hex(k,row[6]);
  if((row[0]>>11&7)!=5||(row[7]>>11&7)!=6||row[1]!=0x27f||row[8]!=0x27f||row[2]!=row[3]||row[10]!=0x3f800000)ExitProcess(95);
  if(i==0){hex("status_before",row[0]);hex("status_after",row[7]);hex("cw_before",row[1]);hex("cw_after",row[8]);hex("eax_after",row[4]);hex("ecx_after",row[5]);hex("edx_after",row[6]);hex("canary_bits",row[10]);}
 }
 for(unsigned i=0;i<16;i++){
  union{float f;unsigned u;}base;base.f=(float)i/16.0f;unsigned row[20]={0};probe_pow(fn,base.f,1.5f,row);char k[40];key(k,"hemi_base_",i);hex(k,base.u);key(k,"hemi_result_",i);hex(k,row[9]);key(k,"hemi_double_lo_",i);hex(k,row[17]);key(k,"hemi_double_hi_",i);hex(k,row[18]);key(k,"hemi_extended_lo_",i);hex(k,row[14]);key(k,"hemi_extended_hi_",i);hex(k,row[15]);key(k,"hemi_extended_se_",i);hex(k,row[16]&65535);
  if((row[0]>>11&7)!=5||(row[7]>>11&7)!=6||row[1]!=0x27f||row[8]!=0x27f||row[2]!=row[3]||row[10]!=0x3f800000)ExitProcess(97);
 }
 hex("hemisphere_cases",16);capture_trig(crt,fn);
 hex("extended_identity_cases",256);DeactivateActCtx(0,cookie);ReleaseActCtx(context);str("\"complete\":true}");DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}
