"""Execute ordered original C callbacks and the original CRT continuation."""
import copy
import hashlib
import os
import random
import struct
from functools import lru_cache
from types import MethodType
from tools.contracts import first_initializer_contract as F;from tools.contracts import c_initialization_spec as Q;from tools.contracts import initializer_spec as J
from tools.contracts import crt_lock_contract as L;from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.contracts import initterm_oracle as O
SEED=0x5053593E

@lru_cache(maxsize=1)
def process():
    from unicorn import x86_const as X
    return {**F.process(),"cpu_model":X.UC_CPU_X86_QEMU32}


class CInitialization(F.FirstInitializer):
    EXTRA_WORDS=809
    INSTRUCTION_BUDGET=1000
    imports=Q.IMPORTS
    process=staticmethod(process)
    evidence_notes={"oracle":"Original x86 with Unicorn QEMU32 CPU, independent import contracts and existing x86 walker prefix",
        "vendor_dll_comparison":False,"first_initializer_completed":True,"second_initializer_completed":True,
        "third_initializer_completed":True,"post_initterm_e_original_continuation_executed":True,
        "boundary":"First C++ callback 0x006ED435, before its first instruction"}
    def config(self):return super().config()+"#define SH2_CRT_COMPLETE 1\n"
    def make_case(self,index):
        c=super().make_case(index)
        c["id_flag"]=(index&1)<<21
        c["previous_filter"]=(0, K.FILTER_CALLBACK,0xFFFFFFFF,K.PE_ENTRY)[index%4]
        return c
    def make_vector(self,c,index):
        r,f,cw,m=super().make_vector(c,index);m=bytearray(m);f|=c["id_flag"]
        i=Q.IMPORTS["SetUnhandledExceptionFilter"]
        struct.pack_into("<I",m,int(i["iat"],16)-process()["base"],int(i["token"],16))
        P.write32(process(),m,J.CRT+24,(f&0x200400)|0x202)
        P.write32(process(),m,J.CRT+0x30,c["previous_filter"])
        rng=random.Random(SEED^index)
        for a in range(J.CRT+0x40,J.CRT+0x60,4):P.write32(process(),m,a,rng.getrandbits(32))
        return r,f,cw,bytes(m)
    def verify_imports(self,data,m):
        expected={**J.RANGES,**Q.RANGES,"crt_c_initialization":K.CRT_LOCK_RANGE,
                  "seh_prolog":K.SEH_RANGES["seh_prolog"],**K.CRT_LOCK_THUNKS}
        if set(m["functions"])!=set(expected) or m["imports"]!=Q.IMPORTS:raise ValueError("Unreviewed C initialization closure.")
        for name,(a,n,h) in expected.items():
            f=m["functions"][name]
            if (int(f["address"],16),f["size"],f["sha256"])!=(a,n,h):raise ValueError("Unreviewed C initialization range.")
        old=copy.deepcopy(m);old["imports"]=J.IMPORTS
        old["functions"]={n:f for n,f in old["functions"].items() if n not in Q.RANGES}
        old["functions"]["crt_first_initializer"]=old["functions"].pop("crt_c_initialization")
        super().verify_imports(data,old)
        from tools.contracts import filter_contract
        filter_contract.verify_imports(data,{"imports":K.FILTER_IMPORTS})
        import pefile
        pe=pefile.PE(data=data)
        try:
            for a,n,h in Q.RANGES.values():
                if hashlib.sha256(pe.get_data(a-0x400000,n)).hexdigest()!=h:raise ValueError("C initialization range changed.")
            if struct.unpack("<3I",pe.get_data(0x77BB40-0x400000,12))!=(0xFFFFFFFE,0x6ED9B0,0x6ED9CC):
                raise ValueError("Original exception-scope entry changed.")
        finally:pe.close()
    def preamble(self):
        old=super().preamble()
        old=old.replace("size<0x20u || size>0x100u",
            "(size<0x20u && !(size==12u && scope==0x77bb30u && ret==0x6ed99fu)) || size>0x100u")
        return old+"""uint32_t psychonauts_probe_pushfd(uint32_t);
void psychonauts_probe_popfd(uint32_t,uint32_t);
"""
    def instrument(self,t):
        super().instrument(t)
        lifter=t.lifter;original=lifter.lift_instruction
        def instruction(self,insn):
            if insn.address in (0x6ED9B0,0x6ED9CC):
                return ['RECOMP_TRACE_ESP("C-initialization", "unresolved call 0x%08X");'%insn.address,*original(insn)]
            if not os.environ.get("PSYCHONAUTS_RAW_CPU_PROBE"):
                if insn.address in (0x6ED9F8,0x6EDA03):
                    if insn.mnemonic!="pushfd":raise ValueError("Reviewed flag site changed.")
                    return ["PUSH32(esp,psychonauts_probe_pushfd(0x%xu));"%insn.address]
                if insn.address in (0x6EDA02,0x6EDA0A):
                    if insn.mnemonic!="popfd":raise ValueError("Reviewed flag site changed.")
                    return ["psychonauts_probe_popfd(MEM32(esp),0x%xu); esp += 4;"%insn.address]
            return original(insn)
        lifter.lift_instruction=MethodType(instruction,lifter)
    def oracle_extension(self,u,ids,p):
        from unicorn import x86_const as X
        # Model the Windows process's enabled SSE execution state. QEMU32's
        # CPUID advertises SSE2, but Unicorn does not enable OSFXSR by default.
        u.reg_write(X.UC_X86_REG_CR4,u.reg_read(X.UC_X86_REG_CR4)|0x600)
        u.reg_write(X.UC_X86_REG_CR0,(u.reg_read(X.UC_X86_REG_CR0)&~0xC)|2)
        ref=super().oracle_extension(u,ids,p)
        base_wire=ref.wire;base_code=ref.code_hook;base_memory=ref.memory_access
        base_frontier=ref.frontier_hook;base_snapshot=ref.snapshot
        ref.targets={J.ROOT,J.NEXT,K.FILTER_ENTRY};ref.cpp=False;ref.completed_c=None
        ref.cpuid_events=[];ref.cpu_pending=None;ref.filter_event=[];ref.filter_count=0
        ref.cpu_flags=ref.read(J.CRT+24);ref.registered=ref.read(J.CRT+0x30)
        ref.c_return=[0]*4;ref.cpp_entry=[0]*8;ref.undefined_slots=set();ref.last_epilog=None;ref.epilog_entry=None
        for reg,a in ((X.UC_X86_REG_XMM0,J.CRT+0x40),(X.UC_X86_REG_XMM1,J.CRT+0x50)):
            u.reg_write(reg,int.from_bytes(u.mem_read(a,16),"little"))
        ref.execute_callback=MethodType(lambda self,a:not self.cpp,ref)
        def memory(self,a,n,write):
            if write:
                pc=u.reg_read(X.UC_X86_REG_EIP)
                self.undefined_slots={slot for slot in self.undefined_slots if not(a<slot+4 and slot<a+n)}
                if pc in (0x6ED9F8,0x6EDA03) and n==4:self.undefined_slots.add(a)
                if a==0x79614C and n==4:return True
            return base_memory(a,n,write) or (not write and (a,n)==(0x700018,4))
        ref.memory_access=MethodType(memory,ref)
        def code_hook(self,a):
            return base_code(a)
        ref.code_hook=MethodType(code_hook,ref)
        def frontier(self,a,finish):
            if a==0x6ED9F8 and os.environ.get("PSYCHONAUTS_CRT_STAGE")=="flags-boundary":
                finish(9,a);return True
            if a in (0x6ED9B0,0x6ED9CC):finish(9,a);return True
            if self.cpu_pending is not None:
                leaf,cx,sp,bp=self.cpu_pending
                self.cpuid_events.append([leaf,cx,*[u.reg_read(ids[i]) for i in (0,3,1,2)],sp,bp])
                self.cpu_pending=None
            if a in (0x6EDA0D,0x6EDA20):
                self.cpu_pending=(u.reg_read(ids[0]),u.reg_read(ids[1]),u.reg_read(ids[4]),u.reg_read(ids[5]))
            if a in (0x6EDA03,0x6EDA0B):self.cpu_flags=u.reg_read(X.UC_X86_REG_EFLAGS)
            if a==K.SEH_EPILOG:self.epilog_entry=[u.reg_read(ids[4]),u.reg_read(ids[5])]
            if a==0x6EDBA4:self.last_epilog=[u.reg_read(ids[4]),self.read(u.reg_read(ids[4]))]
            if a==0x6ED514:self.c_return=[self.c_return[0]+1,u.reg_read(ids[0]),u.reg_read(ids[4]),self.read(K.TIB)]
            if a==0xFE000050:
                sp=u.reg_read(ids[4]);ret,arg=struct.unpack("<II",u.mem_read(sp,8))
                if self.filter_count or ret!=0x6EDC17 or arg!=K.FILTER_CALLBACK:
                    self.fault("filter_frame");return True
                previous=self.registered;self.registered=arg;self.filter_count+=1
                self.filter_event=[0,sp,ret,arg,previous,arg,0,u.reg_read(ids[5])]
                u.reg_write(ids[0],previous);u.reg_write(ids[4],sp+8);u.reg_write(X.UC_X86_REG_EIP,ret)
                return True
            return base_frontier(a,finish)
        ref.frontier_hook=MethodType(frontier,ref)
        def start_cpp(self):
            sp=u.reg_read(ids[4]);ret,begin,end=struct.unpack("<3I",u.mem_read(sp,12))
            if (ret,begin,end)!=(0x6ED53D,0x7004DC,0x701EA0) or (self.read(begin),self.read(begin+4))!=(0,0x6ED435):
                self.fault("cpp_prefix_frame");return
            if not self.entry[6] or self.completed!=3:self.fault("incomplete_C_before_CPP");return
            self.completed_c=base_wire();self.cpp=True;self.callback_stop_reason=10
            self.cpp_entry=[sp,ret,begin,end,self.read(L.LOCK_WORD),self.read(L.STATE),self.read(L.ALREADY),u.reg_read(ids[5])]
            self.entry=[sp,ret,begin,end,0,0,0,u.reg_read(ids[5])]
            self.events=[];self.completed=self.entered=self.pending=0;self.targets={0x6ED435}
            # Existing x86 walker reference is equivalent up to the first C++
            # callback entry; no return/nonzero-status logic is allowed here.
            self.entered=1
            u.reg_write(X.UC_X86_REG_EIP,O.REFERENCE)
        ref.start_cpp=MethodType(start_cpp,ref)
        ref.wire=MethodType(lambda self:self.completed_c if self.cpp else base_wire(),ref)
        def snapshot(self):
            snap=base_snapshot()
            words=[len(self.cpuid_events),self.filter_count,self.registered,self.cpu_flags]
            words += [x for row in self.cpuid_events for x in row]+[0]*(16-8*len(self.cpuid_events))
            words += self.filter_event or [0]*8
            words += self.cpp_entry
            for reg in (X.UC_X86_REG_XMM0,X.UC_X86_REG_XMM1):
                words += list(struct.unpack("<4I",u.reg_read(reg).to_bytes(16,"little")))
            words += self.c_return
            snap.update(advance=words,cpp_wire=base_wire()[:44],undefined_flag_slots=sorted(self.undefined_slots),
                        nested_epilog=self.last_epilog,nested_epilog_entry=self.epilog_entry)
            return snap
        ref.snapshot=MethodType(snapshot,ref)
        return ref
    def coverage(self,instructions):
        from tools.contracts.c_initialization_coverage import INACTIVE,EDGES
        return {"not_executed_before_dependencies":sorted(INACTIVE),"required_conditional_edges":EDGES,
                "reason":"Normal pinned image / QEMU32 SSE2 CPU; no exception handler or C++ callback executes."}
    def compare(self,n,o,v,c,index):
        if "error" in n or "error" in o:return ["execution_error"]
        errors=[];regs=o["state"][:8]
        if any(n["registers"][i]!=regs[i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
        a,b=bytearray(n["memory"]),bytearray(o["memory"])
        for slot in o["undefined_flag_slots"]:
            off=P.memory_offset(process(),slot);a[off]&=0xEF;b[off]&=0xEF
        if a!=b:errors.append("complete_defined_memory")
        if n["df"]!=((o["state"][8]>>10)&1):errors.append("df")
        if o["stop"][:2]!=[10,0x6ED435] or o["initializer"][8:12]!=[4,3,1,0] or o["initializer"][4:7]!=[v[0][4]-132,0,1]:
            errors.append("ordered_C_completion")
        if o["advance"][:3]!=[2,1,K.FILTER_CALLBACK] or o["advance"][44:47]!=[1,0,v[0][4]-132]:
            errors.append("CPU_filter_or_real_CRT_return")
        if P.read32(process(),n["memory"],0x79614C)!=1 or P.read32(process(),o["memory"],0x79614C)!=1:
            errors.append("independent_SSE2_result")
        if o["stopped_eip"]!=0x6ED435 or 0x6ED514 not in o["trace"] or 0x6ED538 not in o["trace"]:
            errors.append("original_CRT_continuation")
        for a,value in {**F.expected_data(c),0x79614C:1}.items():
            if P.read32(process(),n["memory"],a)!=value or P.read32(process(),o["memory"],a)!=value:
                errors.append("independent_data_contract");break
        e=v[0][4];s=e-124;b=e-4
        expected_events=L.LockContract.expected(self,v,c)[2]
        expected_events.append([6,s-12,0x6ED53D,0x7004DC,0x701EA0,c["owner"],1,0,s-12,b,0,0])
        if o["events"]!=expected_events:errors.append("original_ordered_imports")
        for slot,target in enumerate((J.ROOT,J.NEXT,K.FILTER_ENTRY),1):
            event=o["initializer"][12+16*slot:28+16*slot]
            if event[:2]!=[0x701EA4+4*slot,target] or event[11:14]!=[1,s-12,0]:
                errors.append("actual_callback_order_or_return")
        if o["cpp_wire"][:4]!=[s-12,0x6ED53D,0x7004DC,0x701EA0] or o["cpp_wire"][8:12]!=[2,0,1,1]:
            errors.append("CPP_live_table_prefix")
        if o["initializer_dispatches"]!=[[a,s-16,O.CALLBACK_RETURN] for a in (J.ROOT,J.NEXT,K.FILTER_ENTRY,0x6ED435)]:
            errors.append("original_dispatch_order")
        rets=o["after_returns"]
        frames=[K.CRT_HANDOFF,e,o["nested_epilog_entry"][0],*o["nested_epilog"],3,3]
        expected=[*regs,n["df"],1,14,7,7,1]+o["startup"]+[0]*32+[
            K.TIB,e-20,b,*frames]+rets[0]
        events=o["events"]
        expected += [len(events),len(rets),len(o["blocks"]),0]
        expected += [x for row in events for x in row]+[0]*(144-12*len(events))
        expected += [x for row in rets for x in row]+[0]*(96-12*len(rets))
        expected += o["blocks"]+[0]*(64-len(o["blocks"]))+o["stop"]+o["initializer"]
        service=o["crt_services"]
        expected += [len(service),o["fp_control"]]+[x for row in service for x in row]+[0]*(64-8*len(service))
        expected += o["advance"]+o["cpp_wire"]
        if len(expected)!=818:raise ValueError("C initialization wire layout.")
        actual=n["registers"]+[n["df"]]+n["extra"]
        # XOR leaves AF undefined. Its saved bit can propagate into the first
        # CPUID's ignored ECX input and the restored CPU-flags observation.
        for offset in (726+3,726+5):
            actual[offset]&=~0x10;expected[offset]&=~0x10
        if actual!=expected:errors.append("native_full_execution_trace")
        return errors


INITIALIZER=CInitialization()
