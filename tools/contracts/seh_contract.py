"""Original SEH frame helpers and a CRT prefix stopped at its first API entry."""
from functools import lru_cache
import hashlib
import random
import struct
from tools.contracts import cookie_contract as T;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_recomp as V
SEED=0x50535939


@lru_cache(maxsize=1)
def process():return P.with_thread(T.process())


def frame(memory,initial,h,size,ret,old_head):
    """Expected record/stack fields reviewed from the original helper; no execution substitute."""
    p=process();m=bytearray(memory);b=h+8;sp=h-size-24
    cookie=P.read32(p,m,K.COOKIE);scope=K.SEH_SCOPE
    for a,value in ((h-8,old_head),(h-4,K.SEH_HANDLER),(h,scope^cookie),(h+4,0xFFFFFFFE),(h+8,initial[5]),
                    (sp,cookie^b),(sp+4,initial[7]),(sp+8,initial[6]),(sp+12,initial[3]),
                    (h-16,sp),(sp-4,ret),(K.TIB,h-8)):
        P.write32(p,m,a,value)
    return m,b,sp


def run_original(entry,vector,imports,instructions=None):
    from unicorn import UcError,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as X
    p=process();u,ids=P.unicorn_process(p,vector,imports);trace=[];returns=[];events=[];entries=[];fs_writes=[]
    allowed=None if instructions is None else {i.address for seq in instructions.values() for i in seq}
    errors=[];token=0xFE000060
    def hook(uc,a,size,_):
        esp=uc.reg_read(ids[4])
        if a==token and imports:
            ret,arg=struct.unpack("<II",uc.mem_read(esp,8))
            events.append([0,esp,ret,arg,0,0,0,uc.reg_read(ids[5])])
            uc.emu_stop();return
        if allowed is not None and a not in allowed:
            errors.append("unexpected_original_code");uc.emu_stop();return
        if a in (K.SEH_PROLOG,K.SEH_EPILOG):entries.append(esp)
        if a in (K.SEH_EPILOG-1,K.SEH_HANDLER-1):
            returns.append([esp,struct.unpack("<I",uc.mem_read(esp,4))[0]])
        trace.append(a)
    def write_hook(uc,access,a,size,value,_):
        if K.TIB<=a<K.TIB+P.PAGE:fs_writes.append((a,size,value))
        elif not (K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE):
            errors.append("unexpected_original_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook)
    stop=token if imports else K.RETURN
    try:u.emu_start(entry,stop if not imports else 0,count=100,timeout=1000000)
    except UcError:return {"error":"original_execution"}
    if errors or u.reg_read(X.UC_X86_REG_EIP)!=stop:return {"error":"original_boundary","details":errors}
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":P.unicorn_snapshot(u,p,len(vector[3])),"trace":trace,"returns":returns,"entries":entries,
            "events":events,"fs_writes":fs_writes,"stopped_eip":stop}


class Contract:
    EXTRA_WORDS=55
    process=staticmethod(process)
    def __init__(self,kind):
        self.kind=kind
        self.entry={"prolog":K.SEH_PROLOG,"epilog":K.SEH_EPILOG,"prefix":K.CRT_HANDOFF}[kind]
    def cases(self):
        return [{"size":x} for x in (0x20,0x58,0x80,0x100)]+[
            {"cookie":0xFFFF0001},{"head":K.STACK+0x40},{"esp":K.STACK+0x200},{"esp":K.ESP+1},
            {"esp":K.STACK+K.STACK_SIZE-16}]
    def make_case(self,index):
        rng=random.Random(SEED^index)
        c={"size":rng.choice((0x20,0x58,0x80,0x100)),"cookie":rng.getrandbits(32)|0x80000000,
           "head":0xFFFFFFFF}
        if index<len(self.cases()):c.update(self.cases()[index])
        if self.kind=="prefix":c["size"]=0x58
        return c
    def services(self,case,index):return [0]*8
    def prolog_vector(self,case,index):
        rng=random.Random(SEED^index^0xB00);r=[rng.getrandbits(32) for _ in range(8)]
        r[4]=case.get("esp",K.ESP)
        m=bytearray(P.initialize(process(),r,rng.randbytes(K.STACK_SIZE),{}))
        for a,v in ((r[4]+4,K.SEH_SCOPE),(r[4]+8,case["size"]),(r[4]+12,K.RETURN),
                    (K.COOKIE,case["cookie"]),(K.COMPLEMENT,~case["cookie"]&0xFFFFFFFF),(K.TIB,case["head"])):
            P.write32(process(),m,a,v)
        return r,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)
    def make_vector(self,case,index):
        if self.kind=="epilog":
            start=self.prolog_vector(case,index)
            original=run_original(K.SEH_PROLOG,start,{})
            if "error" in original:raise ValueError("Original-produced SEH frame unavailable.")
            r=original["state"][:8];r[4]-=4;m=bytearray(original["memory"])
            P.write32(process(),m,r[4],K.RETURN)
            return r,original["state"][8],start[2],bytes(m)
        if self.kind=="prolog":return self.prolog_vector(case,index)
        rng=random.Random(SEED^index^0xB00);r=[rng.getrandbits(32) for _ in range(8)]
        r[4]=case.get("esp",K.ESP)
        m=bytearray(P.initialize(process(),r,rng.randbytes(K.STACK_SIZE),K.CRT_PREFIX_IMPORTS))
        for a,v in ((K.COOKIE,case["cookie"]),(K.COMPLEMENT,~case["cookie"]&0xFFFFFFFF),(K.TIB,case["head"])):P.write32(process(),m,a,v)
        return r,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)
    def verify_imports(self,data,manifest):
        for name,fn in manifest["functions"].items():
            if (int(fn["address"],16),fn["size"],fn["sha256"])!=K.SEH_RANGES.get(name):
                raise ValueError("Unreviewed original SEH/prefix identity.")
        import pefile
        pe=pefile.PE(data=data)
        try:
            if self.kind=="prefix":
                if manifest.get("imports")!=K.CRT_PREFIX_IMPORTS:raise ValueError("Unreviewed prefix import boundary.")
                actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
                if actual.get(0x70001C)!=("KERNEL32.dll","GetStartupInfoA"):raise ValueError("Startup-info IAT changed.")
            for name,fn in manifest["functions"].items():
                a=int(fn["address"],16);raw=pe.get_data(a-pe.OPTIONAL_HEADER.ImageBase,fn["size"])
                if hashlib.sha256(raw).hexdigest()!=fn["sha256"]:raise ValueError("SEH/prefix range changed.")
            if not P.accessible(process()["regions"],K.SEH_SCOPE,4,P.R) or not P.accessible(process()["regions"],K.SEH_HANDLER,1,P.X):
                raise ValueError("Unmapped original scope/handler.")
        finally:pe.close()
    def preamble(self):
        return """#include <stdlib.h>
static inline void psychonauts_checked_seh_call(uint32_t va,void (*fn)(void)) {
    if(getenv("PSYCHONAUTS_RAW_SEH_ABI")) { RECOMP_ABI_CALL(va,fn);return; }
    uint32_t sp=g_esp,ebp=g_seh_ebp,head=MEM32(g_fs_base);
    uint32_t _sf_b=g_ebx,_sf_s=g_esi,_sf_d=g_edi,_sf_c=g_ecx,_sf_x=g_edx;
    uint32_t size=MEM32(sp+8),scope=MEM32(sp+4),ret=MEM32(sp),cookie=MEM32(0x781f90u);
    if(va!=0x6edb4cu || size<0x20u || size>0x100u)exit(97);
    fn(); /* generated original helper body */
    uint32_t bottom=sp-size-24u;
    if(g_ebx!=_sf_b || g_esi!=_sf_s || g_edi!=_sf_d || g_ecx!=_sf_c || g_edx!=_sf_x ||
       g_eax!=sp-8u || g_esp!=bottom || g_seh_ebp!=sp+8u ||
       MEM32(g_fs_base)!=sp-8u || MEM32(sp-8u)!=head || MEM32(sp-4u)!=0x6edba5u ||
       MEM32(sp)!=(scope^cookie) || MEM32(sp+4u)!=0xfffffffeu || MEM32(sp+8u)!=ebp ||
       MEM32(sp-16u)!=bottom || MEM32(bottom)!=(cookie^(sp+8u)) ||
       MEM32(bottom+4u)!=_sf_d || MEM32(bottom+8u)!=_sf_s || MEM32(bottom+12u)!=_sf_b ||
       MEM32(bottom-4u)!=ret)
        recomp_abi_violation_log(va,_sf_b,_sf_s,_sf_d,sp);
}
#define PSYCHONAUTS_SEH_CALL(va,fn) psychonauts_checked_seh_call((va),(fn))
"""
    def config(self):
        return ("#define SH2_SEH_FIXTURE 1\n"+("#define SH2_CRT_PREFIX 1\n" if self.kind=="prefix" else "")+
                "#define PROCESS_PROLOG 0x%xu\n#define PROCESS_EPILOG 0x%xu\n"%(K.SEH_PROLOG,K.SEH_EPILOG))
    def oracle(self,code,instructions,vector,case,index):
        return run_original(self.entry,vector,K.CRT_PREFIX_IMPORTS if self.kind=="prefix" else {},instructions)
    def compare(self,native,original,vector,case,index):
        if "error" in native or "error" in original:return ["execution_error"]
        p=process();r=vector[0];e=r[4];errors=[]
        if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
        if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
        if native["memory"]!=original["memory"]:errors.append("full_memory")
        if self.kind=="epilog":
            parent=self.prolog_vector(case,index)[0];h=parent[4];b=parent[5];sp=h+12
            expected=bytearray(vector[3]);P.write32(p,expected,K.TIB,case["head"]);P.write32(p,expected,h+8,K.RETURN)
            expected_regs=[r[0],K.RETURN,r[2],parent[3],sp,b,parent[6],parent[7]]
            before_return=h+8
        else:
            h=e if self.kind=="prolog" else e-12
            expected,b,sp=frame(vector[3],r,h,case["size"],K.RETURN if self.kind=="prolog" else 0x6ED48C,case["head"])
            expected_regs=[h-8,r[1],r[2],r[3],sp,b,r[6],r[7]]
            before_return=sp-4
            if self.kind=="prefix":
                buffer=b-0x68
                for a,value in ((h+4,0),(h-20,0),(sp-4,buffer),(sp-8,K.CRT_PREFIX_END)):P.write32(p,expected,a,value)
                expected_regs[0]=buffer;expected_regs[3]=0;expected_regs[4]=sp-8
        if original["state"][:8]!=expected_regs:errors.append("independent_register_contract")
        if native["memory"]!=expected or original["memory"]!=expected:errors.append("independent_memory_contract")
        ret=K.RETURN if self.kind!="prefix" else 0x6ED48C
        if original["returns"]!=[[before_return,ret]]:errors.append("original_return_slot")
        helper_entry=e if self.kind!="prefix" else e-12
        if original["entries"]!=[helper_entry]:errors.append("original_helper_call")
        if original["fs_writes"]!=[(K.TIB,4,P.read32(p,expected,K.TIB))]:errors.append("original_fs_chain_write")
        events=original["events"]
        if self.kind=="prefix":
            expected_event=[0,expected_regs[4],K.CRT_PREFIX_END,b-0x68,0,0,0,b]
            if events!=[expected_event] or original["stopped_eip"]!=0xFE000060:errors.append("original_api_boundary")
        elif events or original["stopped_eip"]!=K.RETURN:errors.append("original_return_boundary")
        extras=[1,1 if self.kind=="prefix" else 0,2 if self.kind=="prefix" else 1,1 if self.kind=="prefix" else 0,len(events)]
        extras += [x for row in events for x in row]+[0]*(40-8*len(events))
        extras += [K.TIB,P.read32(p,expected,K.TIB),b,self.entry,e,helper_entry,before_return,ret,1,1]
        if native["extra"]!=extras:errors.append("native_frame_or_boundary_trace")
        return errors


PROLOG=Contract("prolog")
EPILOG=Contract("epilog")
PREFIX=Contract("prefix")
