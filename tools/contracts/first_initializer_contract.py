"""Execute the original first initializer inside fresh CRT; stop at real frontiers."""
import copy
import hashlib
import struct
from functools import lru_cache
from types import MethodType
from tools.contracts import crt_initializer_contract as B;from tools.contracts import crt_lock_contract as L;from tools.contracts import initializer_spec as J
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.contracts import seh_contract as H;from tools.contracts import initterm_oracle as O
SEED=0x5053593D

@lru_cache(maxsize=1)
def process():return P.with_crt(H.process())


def expected_data(c):
    return {0x795DF0:0,0x796154:(~c["encoding_key"])&0xFFFFFFFF,
        0x796158:(~c["encoding_key"])&0xFFFFFFFF,0x796140:0,J.CRT:0,J.CRT+4:0,
        J.CRT+8:0,J.CRT+12:2,J.CRT+16:c["encoding_key"],J.CRT+20:0x9001F,
        L.LOCK_WORD:c["owner"],L.STATE:1}


class FirstInitializer(B.OriginalInitializerBoundary):
    EXTRA_WORDS=717
    imports=J.IMPORTS
    process=staticmethod(process)
    evidence_notes={"oracle":"Original PE instructions plus independent Python import contracts and project-owned x86 walker",
        "vendor_dll_comparison":False,"first_initializer_executed":True,
        "first_initializer_completed":True,"post_initterm_e_original_continuation_executed":False,
        "boundary":"Second original C initializer 0x006EDA45, before first instruction"}
    def make_case(self,index):
        c=super().make_case(index)
        # Whole initializer is not allowed to reach optional branches yet.
        c["encoding_key"]=c["cookie"]
        return c
    def config(self):return super().config()+"#define SH2_FIRST_INITIALIZER 1\n"
    def make_vector(self,case,index):
        r,f,cw,m=super().make_vector(case,index);m=bytearray(m)
        for i in J.IMPORTS.values():struct.pack_into("<I",m,int(i["iat"],16)-process()["base"],int(i["token"],16))
        struct.pack_into("<I",m,J.DATA_IAT-process()["base"],J.CRT+8)
        for a,v in ((J.CRT,0x4000),(J.CRT+4,index&1),(J.CRT+16,case["encoding_key"]),(J.CRT+20,0x8001F)):
            P.write32(process(),m,a,v)
        return r,f,cw,bytes(m)
    def verify_imports(self,data,manifest):
        expected={"crt_first_initializer":K.CRT_LOCK_RANGE,"seh_prolog":K.SEH_RANGES["seh_prolog"],**K.CRT_LOCK_THUNKS,**J.RANGES}
        if set(manifest["functions"])!=set(expected) or manifest["imports"]!=J.IMPORTS:
            raise ValueError("Unreviewed first initializer graph.")
        for name,(a,n,h) in expected.items():
            f=manifest["functions"][name]
            if (int(f["address"],16),f["size"],f["sha256"])!=(a,n,h):raise ValueError("Unreviewed first initializer range.")
        # Reuse all previous original CRT/IAT/table checks.
        old=copy.deepcopy(manifest);old["imports"]=K.CRT_LOCK_IMPORTS
        old["functions"]={n:f for n,f in old["functions"].items() if n not in J.RANGES}
        old["functions"]["crt_init_boundary"]=old["functions"].pop("crt_first_initializer")
        super().verify_imports(data,old)
        import pefile
        pe=pefile.PE(data=data)
        try:
            actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
            for name,i in J.IMPORTS.items():
                if actual[int(i["iat"],16)]!=(i["dll"],name):raise ValueError("Initializer IAT identity changed.")
            if actual[J.DATA_IAT]!=("MSVCR90.dll","_adjust_fdiv"):raise ValueError("Imported data identity changed.")
            for a,n,h in J.RANGES.values():
                if hashlib.sha256(pe.get_data(a-0x400000,n)).hexdigest()!=h:raise ValueError("Initializer identity changed.")
        finally:pe.close()
        m=process()["image"]+bytes(K.STACK_SIZE)+process()["thread_image"]+process()["crt_image"]
        if (P.read32(process(),m,0x781FA4),P.read32(process(),m,0x781FA0))!=(1,0xFFFFFFFE):
            raise ValueError("Original normal-path profile changed.")
    def instrument(self,translator):
        super().instrument(translator)
        lifter=translator.lifter;original=lifter._lift_call
        def call(self,insn,ops):
            lines=original(insn,ops)
            if insn.address==0x6EDC40:
                if insn.call_target is not None:raise ValueError("Indirect frontier changed.")
                return ['RECOMP_TRACE_ESP("first-initializer", "unresolved call 0x006EDC40");',*lines]
            return lines
        lifter._lift_call=MethodType(call,lifter)
    def oracle_extension(self,u,ids,p):
        from unicorn import x86_const as X
        service_spec={int(i["token"],16):(name,i) for name,i in J.IMPORTS.items() if int(i["token"],16)>=0xFE000100}
        readable={(a,4) for a in (0x795E10,0x795E0C,0x781FA4,0x781FA0,J.DATA_IAT,*[int(i["iat"],16) for i in J.IMPORTS.values()])}
        writable={(a,4) for a in (0x795DF0,0x796154,0x796158,0x796140)}
        class ExecutingReference(O.ReferenceWalker):
            def __init__(self):
                super().__init__(u,ids,p,known_targets={J.ROOT,J.NEXT})
                self.services=[]
            def execute_callback(self,a):return a==J.ROOT
            def start(self):
                sp=self.u.reg_read(ids[4])
                if (self.read(sp),self.read(sp+4),self.read(sp+8))!=(0x6ED514,B.TABLE,B.END) or tuple(
                        self.read(B.TABLE+4*i) for i in range(4))!=(0,J.ROOT,J.NEXT,0x6EDC0C):
                    self.fault("original_table_identity");return
                super().start()
            def memory_access(self,a,n,write):
                if J.CRT<=a and a+n<=J.CRT+P.PAGE:return True
                if write:return (a,n) in writable
                return (0x400000<=a and a+n<=0x401000) or (a,n) in readable
            def frontier_hook(self,a,finish):
                if a==0x6EDC40:finish(9,a);return True
                if a not in service_spec:return False
                name,imp=service_spec[a];r=self.registers();sp=r[4]
                arguments=list(struct.unpack("<"+"I"*imp["stack_arguments"],u.mem_read(sp+4,4*imp["stack_arguments"]))) if imp["stack_arguments"] else []
                row=[a,sp,self.read(sp),*(arguments+[0]*3)[:3],0,0];self.services.append(row)
                import os
                frontier=int(os.environ.get("PSYCHONAUTS_INIT_STOP_TOKEN","0"),0)
                if a==frontier or name in ("__setusermatherr","_configthreadlocale","_invoke_watson"):
                    finish(8,a);return True
                expected={"__set_app_type":0x6ED72A,"_encode_pointer":0x6ED732,"__p__fmode":0x6ED744,
                          "__p__commode":0x6ED752,"_controlfp_s":0x6EDE29}
                if self.read(sp)!=expected[name]:self.fault("crt_service_frame");return True
                result=0
                if name=="__set_app_type":
                    if arguments!=[2]:self.fault("app_type");return True
                    u.mem_write(J.CRT+12,struct.pack("<I",2))
                elif name=="_encode_pointer":result=(arguments[0]^self.read(J.CRT+16))&0xFFFFFFFF
                elif name=="__p__fmode":result=J.CRT
                elif name=="__p__commode":result=J.CRT+4
                elif name=="_controlfp_s":
                    if arguments!=[0,0x10000,0x30000]:self.fault("unsupported_fp_profile");return True
                    portable=self.read(J.CRT+20)
                    portable=(portable&0xFFFCFFFF)|0x10000
                    u.mem_write(J.CRT+20,struct.pack("<I",portable))
                    # Independent x87 bit mapping for the sole executed _PC_53 case.
                    cw=u.reg_read(X.UC_X86_REG_FPCW)
                    u.reg_write(X.UC_X86_REG_FPCW,(cw&~0x300)|0x200)
                else:self.fault("unsupported_service");return True
                row[6:8]=[result,sp+4]
                u.reg_write(ids[0],result);u.reg_write(ids[4],sp+4);u.reg_write(X.UC_X86_REG_EIP,self.read(sp))
                return True
            def snapshot(self):
                return {"crt_services":self.services,"fp_control":u.reg_read(X.UC_X86_REG_FPCW)}
        return ExecutingReference()
    def coverage(self,instructions):
        # Only normal immutable PE header/profile, free or same-owner startup.
        # This exact set was reviewed from original-x86 path inspection.
        from tools.contracts.first_initializer_coverage import INACTIVE,EDGES
        decoded={i.address for seq in instructions.values() for i in seq}
        if not INACTIVE<=decoded:raise ValueError("Initializer coverage contract changed.")
        return {"not_executed_before_dependencies":sorted(INACTIVE),"required_conditional_edges":EDGES,
                "reason":"Pinned normal PE image and original globals; optional imports, empty internal table and later callbacks remain stopped."}
    def compare(self,n,o,v,c,index):
        if "error" in n or "error" in o:return ["execution_error"]
        errors=[];p=process();regs=o["state"][:8]
        if n["registers"]!=regs:errors.append("registers")
        if n["memory"]!=o["memory"]:errors.append("complete_memory")
        if n["df"]!=((o["state"][8]>>10)&1) or n["df"]!=((v[1]>>10)&1):errors.append("df")
        # Prior independently checked startup effects remain required.
        _,_,events,rets,_,writes=L.LockContract.expected(self,v,c)
        if o["events"]!=events or o["after_returns"]!=rets or o["api_writes"]!=writes:errors.append("startup_contract")
        stop=o["stop"];wire=o["initializer"]
        if stop[:2]!=[7,J.NEXT] or o["stopped_eip"]!=J.NEXT or wire[8:12]!=[3,1,1,1]:errors.append("real_callback_completion")
        e=v[0][4];b=e-4;s=e-124
        if o["initializer_dispatches"]!=[[J.ROOT,s-16,O.CALLBACK_RETURN],[J.NEXT,s-16,O.CALLBACK_RETURN]]:errors.append("callback_order")
        completed=wire[28:44]
        if completed[11:14]!=[1,s-12,0]:errors.append("original_callback_return")
        services=o["crt_services"]
        if [r[0] for r in services]!=[0xFE000100,0xFE000110,0xFE000120,0xFE000130,0xFE000160]:errors.append("executed_service_order")
        expected_globals=expected_data(c)
        for a,value in expected_globals.items():
            if P.read32(p,n["memory"],a)!=value or P.read32(p,o["memory"],a)!=value:errors.append("independent_data_contract");break
        if o["fp_control"]!=0x27F:errors.append("independent_fp_control")
        # Match the existing native observation wire to independent x86 observations.
        startup=o["startup"]
        prefix=[*regs,n["df"],1,7,5,6,1]+startup+[0]*32+[
            K.TIB,e-20,b,K.CRT_HANDOFF,e,e-12,s-4,0x6ED48C,1,1]+rets[0]
        prefix += [len(events),len(rets),len(o["blocks"]),0]
        prefix += [x for row in events for x in row]+[0]*(144-12*len(events))
        prefix += [x for row in rets for x in row]+[0]*(96-12*len(rets))
        prefix += o["blocks"]+[0]*(64-len(o["blocks"]))+stop+wire
        prefix += [len(services),o["fp_control"]]+[x for row in services for x in row]+[0]*(64-8*len(services))
        if len(prefix)!=726:raise ValueError("Initializer observation wire size.")
        if n["registers"]+[n["df"]]+n["extra"]!=prefix:errors.append("native_execution_trace")
        if 0x6ED79E not in o["trace"] or 0x6EDC40 in o["trace"] or 0x6ED514 in o["trace"]:errors.append("execution_boundary")
        return errors


INITIALIZER=FirstInitializer()
