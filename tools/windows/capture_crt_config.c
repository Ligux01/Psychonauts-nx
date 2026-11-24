/* Ordinary PE32 reference; reads only the observed missing owned configuration. */
#include <windows.h>
void *memcpy(void*d,const void*s,size_t n){unsigned char*a=d;const unsigned char*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,size_t n){unsigned char*a=d;while(n--)*a++=(unsigned char)c;return d;}
static char output[2048];static unsigned used;
static void str(const char*s){while(*s)output[used++]=*s++;}
static void hex(const char*k,unsigned v){static const char d[]="0123456789ABCDEF";str("\"");str(k);str("\":\"");for(int i=7;i>=0;i--)output[used++]=d[(v>>(4*i))&15];str("\",");}
void probe_entry(void){
 char path[1024];DWORD n=GetModuleFileNameA(0,path,sizeof path);if(!n||n>=sizeof path)ExitProcess(91);while(n&&path[n-1]!='\\'&&path[n-1]!='/')n--;memcpy(path+n,"vc90.manifest",14);
 ACTCTXA a={sizeof a};a.lpSource=path;HANDLE context=CreateActCtxA(&a);ULONG_PTR cookie;if(context==INVALID_HANDLE_VALUE||!ActivateActCtx(context,&cookie))ExitProcess(92);
 HMODULE crt=LoadLibraryA("C:\\Windows\\WinSxS\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\\msvcr90.dll");if(!crt)ExitProcess(93);
 typedef void*(__cdecl *open_fn)(const char*,const char*);typedef int*(__cdecl *errno_fn)(void);typedef unsigned long*(__cdecl *dos_fn)(void);
 open_fn open=(open_fn)GetProcAddress(crt,"fopen");errno_fn error=(errno_fn)GetProcAddress(crt,"_errno");dos_fn dos=(dos_fn)GetProcAddress(crt,"__doserrno");if(!open||!error||!dos)ExitProcess(94);
 const char *target="\\\\wsl.localhost\\Ubuntu\\home\\ligux\\Documents\\psychonauts-nx\\game\\DisplaySettings.ini";
 str("{");hex("pointer_bytes",sizeof(void*));hex("attributes",GetFileAttributesA(target));hex("attributes_error",GetLastError());*error()=0x1234;*dos()=0x5678;SetLastError(0x2468);
 void *file=open(target,"r");DWORD last=GetLastError();hex("fopen_null",file==0);hex("errno",*error());hex("doserrno",*dos());hex("last_error",last);
 if(file)ExitProcess(95);DeactivateActCtx(0,cookie);ReleaseActCtx(context);str("\"complete\":true}");DWORD wrote;WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,used,&wrote,0);ExitProcess(0);
}
