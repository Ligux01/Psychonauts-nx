#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <sys/stat.h>
#include <limits.h>
static unsigned char mem[1048576];
_Noreturn static void rt_fatal(const char *text,...){exit(89);}
static uint32_t g_fs_base=0x1000,process_crt_target=0;
#define PROCESS_TIB 0x1000u
#define PROCESS_CRT 0x2000u
#define PSYCHONAUTS_BUILD_ROOT BUILD_ROOT
#define XBOX_PTR(a) ((uintptr_t)(mem+(a)))
#define MEM32(a) (*(uint32_t *)(mem+(a)))
static int process_access(uint32_t a,uint32_t n,unsigned flags){return a&&a<sizeof mem&&n<=sizeof mem-a;}
static const char *cpp_checked_string(uint32_t a,unsigned n){if(!process_access(a,n,1)||!memchr(mem+a,0,n))exit(91);return (char *)mem+a;}
_Noreturn static void lock_stop_at(unsigned a,unsigned b){exit(88);}
#define SH2_USERDATA_SERVICES 1
#include "../../runtime/guest/file_fixture.h"
#include "config_find_path.inc"
#include "../../runtime/guest/crt_config_fixture.h"
int main(int argc,char **argv){
 strcpy((char*)mem+PROCESS_CRT+0x600,"C:\\Psychonauts");strcpy((char*)mem+0x3000,"C:\\Psychonauts\\DisplaySettings.ini");strcpy((char*)mem+0x4000,"r");
 MEM32(PROCESS_TIB+0x34)=0x2468;
 if(argc>1&&!strcmp(argv[1],"mode"))strcpy((char*)mem+0x4000,"w");
 if(argc>1&&!strcmp(argv[1],"escape"))strcpy((char*)mem+0x3000,"../escape.ini");
 if(argc>1&&!strcmp(argv[1],"thread"))g_fs_base+=16;
 uint32_t result=cpp_crt_config_open(0x3000,0x4000);
 printf("%u %u %u %u\n",result,cpp_crt_errno,cpp_crt_doserrno,MEM32(PROCESS_TIB+0x34));return 0;
}
