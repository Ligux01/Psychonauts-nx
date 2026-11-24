/* Native VC90 x86 _CIexp finite Gaussian-input domain, through the existing trusted activation facilities. */
#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char output[65536];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(const char*k,unsigned v){static const char d[]="0123456789ABCDEF";str("\"");str(k);str("\":\"");for(int i=7;i>=0;i--)output[used++]=d[(v>>(4*i))&15];str("\",");}
static void key(char*s,const char*prefix,unsigned n){while(*prefix)*s++=*prefix++;*s++='0'+n/100;*s++='0'+(n/10)%10;*s++='0'+n%10;*s=0;}
extern void probe_exp(void*,float,unsigned*);
__asm__(".text\n.globl _probe_exp\n_probe_exp:\n"
 "pushl %ebp\nmovl %esp,%ebp\npushl %ebx\npushl %esi\npushl %edi\n"
 "movl 16(%ebp),%edi\nmovl 8(%ebp),%esi\n"
 "fninit\nsubl $4,%esp\nmovw $0x027f,(%esp)\nfldcw (%esp)\naddl $4,%esp\n"
 "fld1\nflds 12(%ebp)\nfstpt 44(%edi)\nfldt 44(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,0(%edi)\nfnstcw 4(%edi)\nmovl %esp,8(%edi)\n"
 "movl $0x12345678,%eax\nmovl $0x23456789,%ecx\nmovl $0x3456789a,%edx\ncall *%esi\n"
 "movl %eax,16(%edi)\nmovl %ecx,20(%edi)\nmovl %edx,24(%edi)\nmovl %esp,12(%edi)\nfnstsw %ax\nmovzwl %ax,%eax\nmovl %eax,28(%edi)\nfnstcw 32(%edi)\n"
 "fstpt 56(%edi)\nfldt 56(%edi)\nfstpl 68(%edi)\nfldt 56(%edi)\nfstps 36(%edi)\nfstps 40(%edi)\npopl %edi\npopl %esi\npopl %ebx\npopl %ebp\nret\n");
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");if(!crt)ExitProcess(93);void*fn=GetProcAddress(crt,"_CIexp");if(!fn)ExitProcess(94);
 str("{");hex("pointer_bytes",sizeof(void*));
 for(unsigned i=0;i<256;i++){
  union{float f;unsigned u;}arg;volatile float x=((float)(2*(int)i-255))/128.0f;arg.f=-(x*x);unsigned row[20]={0};probe_exp(fn,arg.f,row);char k[32];
  key(k,"input_",i);hex(k,arg.u);key(k,"result_",i);hex(k,row[9]);key(k,"double_lo_",i);hex(k,row[17]);key(k,"double_hi_",i);hex(k,row[18]);
  key(k,"extended_lo_",i);hex(k,row[14]);key(k,"extended_hi_",i);hex(k,row[15]);key(k,"extended_se_",i);hex(k,row[16]&65535);
  if((row[0]>>11&7)!=6||(row[7]>>11&7)!=6||row[1]!=0x27f||row[8]!=0x27f||row[2]!=row[3]||row[10]!=0x3f800000)ExitProcess(95);
  if(i==0){hex("status_before",row[0]);hex("status_after",row[7]);hex("cw_before",row[1]);hex("cw_after",row[8]);hex("canary_bits",row[10]);}
 }
 hex("finite_exp_cases",256);DeactivateActCtx(0,cookie);ReleaseActCtx(context);str("\"complete\":true}");DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}
