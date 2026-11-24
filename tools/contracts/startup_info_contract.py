"""GetStartupInfoA return plus original CRT/TIB execution to the first CAS entry."""
import ctypes as C
import hashlib
import random
import struct
from tools.contracts import seh_contract as H;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_recomp as V
SEED=0x5053593A


class StartupInfo32(C.LittleEndianStructure):
    _pack_=4
    _fields_=[(n,C.c_uint32) for n in ("cb","lpReserved","lpDesktop","lpTitle","dwX","dwY","dwXSize","dwYSize",
                "dwXCountChars","dwYCountChars","dwFillAttribute","dwFlags")]+[
        ("wShowWindow",C.c_uint16),("cbReserved2",C.c_uint16)]+[
        (n,C.c_uint32) for n in ("lpReserved2","hStdInput","hStdOutput","hStdError")]
assert C.sizeof(StartupInfo32)==68
assert {n:getattr(StartupInfo32,n).offset for n in ("dwFlags","wShowWindow","cbReserved2","lpReserved2","hStdInput","hStdOutput","hStdError")}=={
    "dwFlags":44,"wShowWindow":48,"cbReserved2":50,"lpReserved2":52,"hStdInput":56,"hStdOutput":60,"hStdError":64}


def expected_buffer(case):
    """Independent explicit wire-offset postcondition; oracle uses named ctypes fields."""
    data=bytearray(68)
    struct.pack_into("<I",data,0,68)
    struct.pack_into("<I",data,44,case["flags"])
    struct.pack_into("<H",data,48,case["show"])
    handles=case["handles"] if case["flags"]&0x100 else (0,0,0)
    for offset,value in zip((56,60,64),handles):struct.pack_into("<I",data,offset,value)
    return bytes(data)


class Continuation(H.Contract):
    EXTRA_WORDS=67
    def __init__(self):super().__init__("prefix")
    def cases(self):
        return [{"flags":0},{"flags":1,"show":5},{"flags":0x100,"handles":[0x100,0x101,0x102]},
            {"flags":0x101,"show":10,"handles":[1,0x80000000,0xFFFFFFFF]},
            {"flags":1,"show":0},{"flags":1,"show":0xFFFF},
            {"flags":0,"show":0xFFFF,"handles":[0xFFFFFFFF]*3},{"flags":0x100,"handles":[0,0,0]},
            {"eax":0,"ecx":0,"edx":0},{"eax":0xFFFFFFFF,"ecx":0x80000000,"edx":0xFFFFFFFF},
            {"esp":K.STACK+0x200},{"esp":K.STACK+K.STACK_SIZE-16},{"esp":K.ESP+1},
            {"head":K.STACK+0x40},{"cookie":0xFFFF0001},{"flags":0x101,"show":1,"handles":[0xFFFFFFFE,2,3]}]
    def make_case(self,index):
        rng=random.Random(SEED^index)
        case={"size":0x58,"cookie":rng.getrandbits(32)|0x80000000,"head":0xFFFFFFFF,
              "flags":rng.choice((0,1,0x100,0x101)),"show":rng.getrandbits(16),
              "handles":[rng.getrandbits(32) for _ in range(3)],
              "eax":rng.getrandbits(32),"ecx":rng.getrandbits(32),"edx":rng.getrandbits(32)}
        if index<len(self.cases()):case.update(self.cases()[index])
        return case
    def services(self,case,index):
        return [case["flags"],case["show"],*case["handles"],case["eax"],case["ecx"],case["edx"]]
    def make_vector(self,case,index):
        rng=random.Random(SEED^index^0xB00);r=[rng.getrandbits(32) for _ in range(8)]
        r[4]=case.get("esp",K.ESP)
        m=bytearray(P.initialize(self.process(),r,rng.randbytes(K.STACK_SIZE),K.CRT_STARTUP_IMPORTS))
        for a,value in ((K.COOKIE,case["cookie"]),(K.COMPLEMENT,~case["cookie"]&0xFFFFFFFF),(K.TIB,case["head"])):
            P.write32(self.process(),m,a,value)
        return r,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(m)
    def verify_imports(self,data,manifest):
        expected={"crt_startup":K.CRT_STARTUP_RANGE,"seh_prolog":K.SEH_RANGES["seh_prolog"]}
        if set(manifest["functions"])!=set(expected) or manifest.get("imports")!=K.CRT_STARTUP_IMPORTS:
            raise ValueError("Unreviewed continuation dependencies.")
        for name,fn in manifest["functions"].items():
            if (int(fn["address"],16),fn["size"],fn["sha256"])!=expected[name]:raise ValueError("Unreviewed continuation range.")
        import pefile
        pe=pefile.PE(data=data)
        try:
            actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
            for name,imp in K.CRT_STARTUP_IMPORTS.items():
                if actual.get(int(imp["iat"],16))!=(imp["dll"],name):raise ValueError("Continuation IAT mismatch.")
            for name,(a,n,digest) in expected.items():
                if hashlib.sha256(pe.get_data(a-pe.OPTIONAL_HEADER.ImageBase,n)).hexdigest()!=digest:raise ValueError("Continuation bytes changed.")
        finally:pe.close()
    def config(self):return super().config()+"#define SH2_CRT_STARTUP 1\n"
    def instrument(self,translator):
        from tools.pipeline.sh2_compat import trace_import_return
        trace_import_return(translator,0x6ED498)
    def oracle(self,code,instructions,vector,case,index):
        from unicorn import UcError,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
        from unicorn import x86_const as X
        p=self.process();u,ids=P.unicorn_process(p,vector,K.CRT_STARTUP_IMPORTS)
        trace=[];events=[];returns=[];entries=[];fs_writes=[];tib_reads=[];states=[];after=[];api_writes=[];violations=[]
        e=vector[0][4];b=e-4
        allowed={i.address for seq in instructions.values() for i in seq}
        def fault(reason):violations.append(reason);u.emu_stop()
        def hook(uc,a,size,_):
            sp=uc.reg_read(ids[4]);bp=uc.reg_read(ids[5])
            if a==0xFE000060:
                ret,arg=struct.unpack("<II",uc.mem_read(sp,8))
                if "_bad_pointer" in case:
                    arg=case["_bad_pointer"];uc.mem_write(sp+4,struct.pack("<I",arg))
                if events or ret!=0x6ED49E or arg!=e-108 or not P.accessible(p["regions"],arg,68,P.W):
                    fault("startup_invalid_buffer_or_call_frame");return
                if case["flags"] not in (0,1,256,257) or not 0<=case["show"]<=65535:
                    fault("unreviewed_startup_environment");return
                # Independent named 32-bit ABI structure, not the native word-array serializer.
                info=StartupInfo32();info.cb=C.sizeof(StartupInfo32)
                info.dwFlags=case["flags"];info.wShowWindow=case["show"]
                if case["flags"]&0x100:info.hStdInput,info.hStdOutput,info.hStdError=case["handles"]
                uc.mem_write(arg,bytes(info));api_writes.append((arg,68))
                events.append([0,sp,ret,arg,case["eax"],case["flags"],case["show"],bp])
                for reg,key in zip(ids[:3],("eax","ecx","edx")):uc.reg_write(reg,case[key])
                uc.reg_write(ids[4],sp+8);uc.reg_write(X.UC_X86_REG_EIP,ret);return
            if a==0xFE000070:
                ret,dest,value,comparand=struct.unpack("<4I",uc.mem_read(sp,16))
                if len(events)!=1 or ret!=K.CRT_STARTUP_END or dest!=0x796148 or comparand!=0:
                    fault("cas_entry_frame");return
                events.append([1,sp,ret,dest,value,comparand,a,bp])
                uc.emu_stop();return
            if a not in allowed:fault("unexpected_original_code");return
            if a==0x6ED49E:
                after.extend([0x6ED498,a,sp,*[uc.reg_read(r) for r in ids[:4]],uc.reg_read(ids[6]),uc.reg_read(ids[7]),
                              bp,struct.unpack("<I",uc.mem_read(K.TIB,4))[0],1])
            if a==K.SEH_PROLOG:entries.append(sp)
            if a==K.SEH_EPILOG-1:returns.append([sp,struct.unpack("<I",uc.mem_read(sp,4))[0]])
            trace.append(a)
        def write_hook(uc,access,a,size,value,_):
            if a==K.TIB:fs_writes.append((a,size,value))
            elif not (K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE):fault("unexpected_original_write")
            if a==b-4:states.append(value)
        def read_hook(uc,access,a,size,value,_):
            if a in (K.TIB,K.TIB+4,K.TIB+24):tib_reads.append((a,size))
            if not (K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE) and (a,size) not in (
                    (K.COOKIE,4),(K.TIB,4),(K.TIB+4,4),(K.TIB+24,4),(0x70001C,4),(0x700020,4)):
                fault("unexpected_original_read")
        u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook);u.hook_add(UC_HOOK_MEM_READ,read_hook)
        try:u.emu_start(K.CRT_HANDOFF,0,count=100,timeout=1000000)
        except UcError:return {"error":"original_execution"}
        if violations or u.reg_read(X.UC_X86_REG_EIP)!=0xFE000070:return {"error":"original_boundary","details":violations}
        return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
                "memory":P.unicorn_snapshot(u,p,len(vector[3])),"trace":trace,"events":events,"returns":returns,"entries":entries,
                "fs_writes":fs_writes,"tib_reads":tib_reads,"frame_states":states,"after_return":after,"api_writes":api_writes,
                "stopped_eip":u.reg_read(X.UC_X86_REG_EIP)}
    def compare(self,native,original,vector,case,index):
        if "error" in native or "error" in original:return ["execution_error"]
        p=self.process();r=vector[0];e=r[4];h=e-12
        expected,b,sp=H.frame(vector[3],r,h,0x58,0x6ED48C,case["head"])
        buffer=b-0x68;owner=P.read32(p,vector[3],K.TIB+4)
        for a,value in ((h+4,1),(h-20,0),(sp-4,0),(sp-8,owner),(sp-12,0x796148),(sp-16,K.CRT_STARTUP_END)):
            P.write32(p,expected,a,value)
        offset=P.memory_offset(p,buffer,68,P.W);expected[offset:offset+68]=expected_buffer(case)
        regs=[K.TIB,case["ecx"],case["edx"],0,sp-16,b,owner,0x796148]
        errors=[]
        if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
        if original["state"][:8]!=regs:errors.append("independent_register_contract")
        if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
        if native["memory"]!=original["memory"]:errors.append("full_memory")
        if native["memory"]!=expected or original["memory"]!=expected:errors.append("independent_memory_contract")
        after=[0x6ED498,0x6ED49E,sp,case["eax"],case["ecx"],case["edx"],0,r[6],r[7],b,h-8,1]
        if original["after_return"]!=after:errors.append("original_stdcall_return")
        if original["api_writes"]!=[(buffer,68)]:errors.append("original_api_write_span")
        events=[[0,sp-8,0x6ED49E,buffer,case["eax"],case["flags"],case["show"],b],
                [1,sp-16,K.CRT_STARTUP_END,0x796148,owner,0,0xFE000070,b]]
        if original["events"]!=events or original["stopped_eip"]!=0xFE000070:errors.append("original_import_or_boundary")
        if original["returns"]!=[[sp-4,0x6ED48C]] or original["entries"]!=[h]:errors.append("original_helper_call_return")
        if original["fs_writes"]!=[(K.TIB,4,h-8)] or original["tib_reads"]!=[(K.TIB,4),(K.TIB+24,4),(K.TIB+4,4)]:
            errors.append("original_tib_accesses")
        if original["frame_states"]!=[K.SEH_SCOPE,K.SEH_SCOPE^case["cookie"],0xFFFFFFFE,0,0xFFFFFFFE,1]:errors.append("original_frame_states")
        extras=[1,1,2,2,2]+[x for row in events for x in row]+[0]*24
        extras += [K.TIB,h-8,b,K.CRT_HANDOFF,e,h,sp-4,0x6ED48C,1,1]+after
        if native["extra"]!=extras:errors.append("native_startup_return_or_boundary_trace")
        return errors


CONTINUATION=Continuation()
