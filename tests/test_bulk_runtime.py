"""Real bulk relocatable -> SH2 dispatch -> original leaf, with x86 oracle.

This is a standalone runtime link, not the engine startup executable. All bulk
bodies remain O2 cached objects; the driver is checked at O0/O2. The translator's
published g_ebp is frame metadata (as in the existing call tests); saved/restored
architectural EBP is verified through the original stack image instead.
"""
import json,os,random,struct,subprocess,unittest
from tools.validation import validate_recomp as V;from tools.validation import validate_real_function as R;from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import target_settings
@unittest.skipUnless(os.environ.get('PSYCHONAUTS_RUN_REAL_TESTS')=='1','requires owned original executable and bulk artifacts')
class BulkRuntime(unittest.TestCase):
 def test_cached_bulk_link_dispatch_and_original_memory_effects(self):
  import unicorn as U
  from unicorn import x86_const as X
  root=V.ROOT;bulk=root/'build/game-code/whole-game';d=root/'build/fixtures/phase27/bulk-runtime';d.mkdir(parents=True,exist_ok=True)
  catalog=json.loads((bulk/'discovery.json').read_text());rows={r['address']:r for r in catalog['functions']};a=0x420760;row=rows[a]
  self.assertFalse(row['calls']or row['imports']or row['indirect_calls']or row['exception_entries']);data=R.verify_input()
  import pefile
  pe=pefile.PE(data=data);code=pe.get_data(a-pe.OPTIONAL_HEADER.ImageBase,row['size']);pe.close()
  translations=json.loads((bulk/'translations.json').read_text());self.assertEqual(translations['successes'],10034)
  (d/"coverage.inc").write_text("static const uint32_t expected_addresses[]={"+",".join(str(a)for a in sorted(set(rows)|set(translations["guarded_targets"])))+"};\n")
  source=r"""
#include "recomp_types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
recomp_func_t recomp_lookup_manual(uint32_t a){(void)a;return NULL;}
recomp_func_t recomp_lookup_kernel(uint32_t a){(void)a;return NULL;}
void recomp_abi_violation_log(uint32_t a,uint32_t b,uint32_t c,uint32_t d,uint32_t e){exit(82);}
void recomp_icall_fail_log(uint32_t a){exit(83);}
void recomp_cpuid(void){exit(84);}
uint64_t xbox_ReadTimeStampCounter(void){exit(85);}
_Noreturn void psychonauts_bulk_stop(uint32_t site,uint32_t target){fprintf(stderr,"bulk-stop:%08x:%08x\n",site,target);exit(88);}
extern int recomp_dispatch_init(void);
extern size_t recomp_get_count(void);
#include "coverage.inc"
int main(int argc,char **argv){
 if(recomp_get_count()!=10071)return 90;
 if(argc>1 && argv[1][0]=='f' && !recomp_dispatch_init())return 91;
 for(unsigned i=0;i<sizeof expected_addresses/sizeof *expected_addresses;i++)if(!recomp_lookup(expected_addresses[i]))return 95;
 if(recomp_lookup(0x420761)||recomp_lookup(0x123))return 92;
 unsigned char *mem=calloc(1,0x800000);if(!mem)return 93;g_xbox_mem_offset=(ptrdiff_t)mem;
 uint32_t in[12];while(fread(in,4,12,stdin)==12){
  for(unsigned i=0;i<0x800000;i++)mem[i]=0;
  g_eax=in[0];g_ecx=in[1];g_edx=in[2];g_ebx=in[3];g_esp=in[4];g_ebp=in[5];g_esi=in[6];g_edi=in[7];
  MEM32(g_esp)=0x1000;for(unsigned i=0;i<4;i++)MEM32(g_esp+4+4*i)=in[8+i];MEM32(0x7831f4)=0x87654321;
  uint32_t target=argc>2?(uint32_t)strtoul(argv[2],NULL,0):0x420760;
  recomp_func_t fn=recomp_lookup(target);if(!fn)return 94;fn();
  uint32_t out[]={g_eax,g_ecx,g_edx,g_ebx,g_esp,g_ebp,g_esi,g_edi};fwrite(out,4,8,stdout);
  fwrite(mem+0x2ff0,1,48,stdout);fwrite(mem+0xfff0,1,48,stdout);fwrite(mem+0x7831f4,1,4,stdout);
  /* All remaining initialized guest bytes must still be zero. This catches
     writes outside the sampled output spans without serializing 8 MiB/vector. */
  memset(mem+0x2ff0,0,48);memset(mem+0xfff0,0,48);memset(mem+0x7831f4,0,4);
  static const unsigned char zero[4096]={0};for(unsigned off=0;off<0x800000;off+=4096)if(memcmp(mem+off,zero,4096))return 96;
 }
 return 0;
}
"""
  (d/'driver.c').write_text(source);rng=random.Random(27);vectors=[];expected=[]
  ids=[X.UC_X86_REG_EAX,X.UC_X86_REG_ECX,X.UC_X86_REG_EDX,X.UC_X86_REG_EBX,X.UC_X86_REG_ESP,X.UC_X86_REG_EBP,X.UC_X86_REG_ESI,X.UC_X86_REG_EDI]
  for k in range(16):
   regs=[rng.getrandbits(32)for _ in range(8)];regs[1]=0x3000;regs[4]=0x10000;args=[rng.getrandbits(32)for _ in range(4)];vectors.append(struct.pack('<12I',*regs,*args))
   u=U.Uc(U.UC_ARCH_X86,U.UC_MODE_32);u.mem_map(0,0x800000);u.mem_write(a,code);u.mem_write(regs[4],struct.pack('<5I',0x1000,*args));u.mem_write(0x7831f4,struct.pack('<I',0x87654321))
   for reg,v in zip(ids,regs):u.reg_write(reg,v)
   u.emu_start(a,0x1000,count=1000);self.assertEqual(u.reg_read(X.UC_X86_REG_EIP),0x1000);self.assertEqual(u.reg_read(ids[5]),regs[5])
   expected.append(([u.reg_read(reg)for reg in ids],bytes(u.mem_read(0x2ff0,48))+bytes(u.mem_read(0xfff0,48))+bytes(u.mem_read(0x7831f4,4))))
   rest=bytearray(u.mem_read(0,0x800000));rest[a:a+len(code)]=bytes(len(code))
   for start,size in ((0x2ff0,48),(0xfff0,48),(0x7831f4,4)):rest[start:start+size]=bytes(size)
   self.assertEqual(rest,bytes(len(rest)))
  reports=[];targets=('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)
  for target in targets:
   cc,flags,ld,runner=target_settings(target);obj=bulk/'objects'/('psychonauts-'+target+'-O2.o');before=V.digest(obj)
   for opt in ('O0','O2'):
    binary=d/(target+'-'+opt);V.command([cc,*flags,'-'+opt,'-I',S.XR/'templates/runtime',d/'driver.c',obj,*ld,'-lm','-o',binary],d)
    for mode in ('binary','flat'):
     p=subprocess.run([*map(str,runner),str(binary),mode],input=b''.join(vectors),capture_output=True,check=True);self.assertEqual(len(p.stdout),len(vectors)*132)
     for k,(regs,memory)in enumerate(expected):
      raw=p.stdout[k*132:(k+1)*132];actual=struct.unpack('<8I',raw[:32]);self.assertEqual([v for j,v in enumerate(actual)if j!=5],[v for j,v in enumerate(regs)if j!=5]);self.assertEqual(actual[5],0xfffc);self.assertEqual(raw[32:],memory)
     # A registered guard must stop before any original body or host service.
     guard=translations['guarded_targets'][0];negative=subprocess.run([*map(str,runner),str(binary),mode,str(guard)],input=vectors[0],capture_output=True);self.assertEqual(negative.returncode,88);self.assertIn(b'bulk-stop:',negative.stderr);self.assertFalse(negative.stdout)
     reports.append(dict(target=target,driver_optimization=opt,bulk_optimization='O2',dispatch=mode,vectors=len(vectors),guard=hex(guard),negative_exit=88,binary_sha256=V.digest(binary),bulk_object_sha256=before))
   self.assertEqual(V.digest(obj),before)
  (d/'report.json').write_text(json.dumps(dict(linked_originals=10034,dispatch_entries=10071,executed_originals=[hex(a)],comparisons=reports,limitation='Standalone bulk runtime; engine link integration remains separate. g_ebp is published frame metadata; original restored EBP checked in x86 and saved stack bytes.'),indent=2)+'\n')
