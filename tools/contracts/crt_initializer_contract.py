"""Fresh original CRT -> reviewed _initterm_e -> first unresolved callback entry."""
import copy
import random
import struct
from tools.contracts import crt_lock_contract as L;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P;from tools.contracts import initterm_oracle as O
SEED=0x5053593C
FIRST=0x6ED6BE
TABLE=0x701EA4
END=0x701EB4
INACTIVE=L.DEPENDENCY_BLOCKED|{
  0x6ED4D3,0x6ED4D8,0x6ED4DE,0x6ED4EC,0x6ED4EE,0x6ED51F,
  0x6ED525,0x6ED52A,0x6ED52C,0x6ED549,0x6ED54B,0x6ED54D,0x6ED54E,0x6ED54F,0x6EDC1A}


class OriginalInitializerBoundary(L.LockContract):
    EXTRA_WORDS=651
    evidence_notes={"oracle":"Original game CRT plus project-owned x86 _initterm_e contract reference",
                    "vendor_dll_comparison":False,"first_initializer_executed":False,
                    "post_initterm_e_original_continuation_executed":False,
                    "boundary":"Actual first callback request at 0x006ED6BE, before its first instruction"}
    def cases(self):
        return [{"mode":"free"},{"mode":"own"},{"mode":"free","owner":0x80000000},
                {"mode":"own","owner":0xFFFFFFFF},{"mode":"free","esp":K.STACK+0x200},
                {"mode":"own","esp":K.STACK+K.STACK_SIZE-16},{"mode":"free","esp":K.ESP+1},
                {"mode":"own","head":K.STACK+0x40,"cookie":0xFFFF0001}]
    def make_case(self,index):
        c=super().make_case(index);rng=random.Random(SEED^index)
        c.update(state=0,mode=rng.choice(("free","own")),owner=K.STACK+K.STACK_SIZE)
        if index<len(self.cases()):c.update(self.cases()[index])
        c["lock"]=0 if c["mode"]=="free" else c["owner"]
        return c
    def verify_imports(self,data,manifest):
        if set(manifest["functions"])!={"crt_init_boundary","seh_prolog",*K.CRT_LOCK_THUNKS}:
            raise ValueError("Unreviewed initializer-boundary functions.")
        renamed=copy.deepcopy(manifest);renamed["functions"]["crt_lock"]=renamed["functions"].pop("crt_init_boundary")
        super().verify_imports(data,renamed)
        import pefile
        pe=pefile.PE(data=data)
        try:
            if struct.unpack("<4I",pe.get_data(TABLE-pe.OPTIONAL_HEADER.ImageBase,16))!=(0,FIRST,0x6EDA45,0x6EDC0C):
                raise ValueError("Original initializer table changed.")
        finally:pe.close()
    def config(self):return super().config()+"#define SH2_CRT_INITTERM 1\n"
    def oracle_extension(self,u,ids,p):
        class OriginalTableReference(O.ReferenceWalker):
            def start(self):
                sp=self.u.reg_read(self.ids[4])
                if (self.read(sp),self.read(sp+4),self.read(sp+8))!=(0x6ED514,TABLE,END) or tuple(
                        self.read(TABLE+4*i) for i in range(4))!=(0,FIRST,0x6EDA45,0x6EDC0C):
                    self.fault("unreviewed_original_initializer_table");return
                super().start()
        return OriginalTableReference(u,ids,p,known_targets={FIRST})
    def coverage(self,instructions):
        decoded={i.address for seq in instructions.values() for i in seq}
        if not INACTIVE<=decoded:raise ValueError("Fresh-state bounded CFG changed.")
        return {"not_executed_before_dependencies":sorted(INACTIVE),
                "required_conditional_edges":[[0x6ED4C6,0x6ED4E0],[0x6ED4C6,0x6ED4C8],
                    [0x6ED4CA,0x6ED4CC],[0x6ED4EA,0x6ED4F6],[0x6ED4FD,0x6ED4FF]],
                "reason":"Fresh state 0, free/same owner only; other profiles stay in Phase 11. Stop before the first initializer instruction."}
    def expected_boundary(self,v,c):
        m,regs,events,rets,stop,writes=super().expected(v,c)
        entry_sp=regs[4];bp=regs[5]
        P.write32(self.process(),m,entry_sp-4,O.CALLBACK_RETURN)
        regs[0]=FIRST;regs[4]=entry_sp-4
        stop[:3]=[7,FIRST,entry_sp-4]
        null=[0]*16;null[0]=TABLE;null[2]=entry_sp;null[12]=entry_sp
        pending=[TABLE+4,FIRST,entry_sp-4,O.CALLBACK_RETURN,FIRST,c["ecx"],c["edx"],
                 int(c["mode"]=="own"),1,L.LOCK_WORD,bp,2,0,0,0,0]
        wire=[entry_sp,0x6ED514,TABLE,END,0,0,0,bp]+[2,0,1,1]+null+pending+[0]*224
        return m,regs,events,rets,stop,writes,wire
    def compare(self,n,o,v,c,index):
        if "error" in n or "error" in o:return ["execution_error"]
        m,regs,events,rets,stop,writes,wire=self.expected_boundary(v,c)
        e=v[0][4];h=e-12;b=e-4;s=e-124;errors=[]
        if set(o["trace"])&INACTIVE or FIRST in o["trace"]:errors.append("unapproved_original_execution")
        if o["state"][:8]!=regs or n["registers"]!=regs:errors.append("independent_register_contract")
        if n["memory"]!=m or o["memory"]!=m:errors.append("independent_memory_contract")
        if n["df"]!=((o["state"][8]>>10)&1) or n["df"]!=((v[1]>>10)&1):errors.append("df")
        if o["events"]!=events or o["stop"]!=stop or o["stopped_eip"]!=FIRST:errors.append("independent_import_or_callback_boundary")
        if o["after_returns"]!=rets or o["api_writes"]!=writes:errors.append("original_api_return_or_writes")
        if o["initializer"]!=wire or o["initializer_dispatches"]!=[[FIRST,s-16,O.CALLBACK_RETURN]]:
            errors.append("independent_walker_dispatch")
        if o["helper_entries"]!=[h] or o["helper_returns"]!=[[s-4,0x6ED48C]]:errors.append("original_helper_return")
        if o["frame_states"]!=[K.SEH_SCOPE,K.SEH_SCOPE^c["cookie"],0xFFFFFFFE,0,0xFFFFFFFE,1]:errors.append("original_frame_states")
        if o["fs_writes"]!=[(K.TIB,4,h-8)] or o["tib_reads"]!=[(K.TIB,4),(K.TIB+24,4),(K.TIB+4,4)]:errors.append("original_tib")
        startup=[0,s-8,0x6ED49E,e-108,c["eax"],c["flags"],c["show"],b]
        if o["startup"]!=startup:errors.append("original_startup")
        expected=[*regs,n["df"],1,2,2,2,1]+startup+[0]*32+[
            K.TIB,h-8,b,K.CRT_HANDOFF,e,h,s-4,0x6ED48C,1,1]+rets[0]
        expected += [len(events),len(rets),len(o["blocks"]),0]
        expected += [x for row in events for x in row]+[0]*(144-12*len(events))
        expected += [x for row in rets for x in row]+[0]*(96-12*len(rets))
        expected += o["blocks"]+[0]*(64-len(o["blocks"]))+stop+wire
        if len(expected)!=660:raise ValueError("Internal initializer-boundary wire size.")
        if n["registers"]+[n["df"]]+n["extra"]!=expected:errors.append("native_walker_frame_order_and_boundary")
        return errors


INITIALIZER=OriginalInitializerBoundary()
