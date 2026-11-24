"""Original CRT CAS/locking execution, stopped before unsupported CRT dependencies."""
import ctypes
import hashlib
import random
import re
import struct
from tools.contracts import startup_info_contract as N;from tools.contracts import seh_contract as H;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P
SEED=0x5053593B
LOCK_WORD=0x796148
STATE=0x796144
ALREADY=0x795E00
IMPORT_TOKENS={int(v["token"],16):name for name,v in K.CRT_LOCK_IMPORTS.items()}
DEPENDENCY_BLOCKED={0x6ED4F3,0x6ED4F4,0x6ED514,0x6ED515,0x6ED516,0x6ED518,0x6ED51A,
                    0x6ED52E,0x6ED533,0x6ED538,0x6ED53D,0x6ED53E,0x6ED53F,0x6EDDDE}



def block_sites(instructions):
    import capstone
    result=set()
    for a,seq in instructions.items():
        result.add(a);end=seq[-1].address+seq[-1].size
        for i in seq:
            if i.group(capstone.CS_GRP_JUMP):
                if i.operands[0].type==capstone.x86.X86_OP_IMM and a<=i.operands[0].imm<end:result.add(i.operands[0].imm)
            if (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP) and i.mnemonic!="jmp") and i.address+i.size<end:
                result.add(i.address+i.size)
    return result


class CountingTrace:
    """Per-address execution counts for long runs; iteration yields each address once."""
    def __init__(self):
        self.counts={};self.total=0;self.last=None
    def append(self,address):
        self.counts[address]=self.counts.get(address,0)+1;self.total+=1;self.last=address
    def __contains__(self,address):return address in self.counts
    def __iter__(self):return iter(self.counts)
    def __len__(self):return self.total
    def __getitem__(self,index):
        if index!=-1 or self.last is None:raise IndexError("CountingTrace only keeps the last address")
        return self.last


class LockContract(N.Continuation):
    EXTRA_WORDS=383
    def cases(self):
        return [{"mode":m,"state":s} for s in (0,1,2) for m in ("free","own","other")]+[
            {"mode":"free","state":0,"owner":0x80000000},{"mode":"own","state":2,"owner":0xFFFFFFFF},
            {"mode":"other","state":2,"owner":1},{"mode":"own","state":0,"esp":K.ESP+1},
            {"mode":"free","state":2,"esp":K.STACK+0x200},
            {"mode":"free","state":1,"esp":K.STACK+K.STACK_SIZE-16},
            {"mode":"free","state":2,"already":0xFFFFFFFF}]
    def make_case(self,index):
        c=super().make_case(index);rng=random.Random(SEED^index)
        c.update(mode=rng.choice(("free","own","other")),state=rng.choice((0,1,2)),
                 owner=K.STACK+K.STACK_SIZE,already=rng.getrandbits(32))
        if index<len(self.cases()):c.update(self.cases()[index])
        c["lock"]=0 if c["mode"]=="free" else c["owner"] if c["mode"]=="own" else (c["owner"]^0xFFFFFFFF or 2)
        return c
    def make_vector(self,case,index):
        r,f,cw,m=super().make_vector(case,index);m=bytearray(m)
        for imp in K.CRT_LOCK_IMPORTS.values():struct.pack_into("<I",m,int(imp["iat"],16)-self.process()["base"],int(imp["token"],16))
        for a,v in ((LOCK_WORD,case["lock"]),(STATE,case["state"]),(ALREADY,case["already"]),(K.TIB+4,case["owner"])):
            P.write32(self.process(),m,a,v)
        return r,f,cw,bytes(m)
    def verify_imports(self,data,manifest):
        expected={"crt_lock":K.CRT_LOCK_RANGE,"seh_prolog":K.SEH_RANGES["seh_prolog"],**K.CRT_LOCK_THUNKS}
        if set(manifest["functions"])!=set(expected) or manifest.get("imports")!=K.CRT_LOCK_IMPORTS:
            raise ValueError("Unreviewed lock dependencies.")
        for name,fn in manifest["functions"].items():
            if (int(fn["address"],16),fn["size"],fn["sha256"])!=expected[name]:raise ValueError("Unreviewed lock range.")
        import pefile
        pe=pefile.PE(data=data)
        try:
            actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
            for name,imp in K.CRT_LOCK_IMPORTS.items():
                if actual.get(int(imp["iat"],16))!=(imp["dll"],name):raise ValueError("Lock IAT mismatch.")
            for a,n,d in expected.values():
                if hashlib.sha256(pe.get_data(a-pe.OPTIONAL_HEADER.ImageBase,n)).hexdigest()!=d:raise ValueError("Lock range changed.")
            if P.read32(self.process(),self.process()["image"]+bytes(K.STACK_SIZE)+self.process()["thread_image"],LOCK_WORD)!=0:
                raise ValueError("Original lock initial value changed.")
        finally:pe.close()
    def config(self):return super().config()+"#define SH2_CRT_LOCK 1\n"
    def instrument(self,translator):
        from tools.pipeline.sh2_compat import trace_import_return
        for site in (0x6ED498,0x6ED4BE,0x6ED4D8,0x6ED54F):trace_import_return(translator,site)
    def instrument_body(self,body,start,ins):
        expected=block_sites({start:ins})
        labels={int(x,16) for x in re.findall(r"(?m)^loc_([0-9A-F]{8}): ;",body)}
        if labels!=expected:raise ValueError("Native trace labels differ from independently decoded CFG blocks: start=%s missing=%s extra=%s"%(hex(start),[hex(a) for a in sorted(expected-labels)],[hex(a) for a in sorted(labels-expected)]))
        return re.sub(r"(?m)^(loc_([0-9A-F]{8}): ;)",lambda m:m[1]+'\n    RECOMP_TRACE_ESP("crt-lock", "block 0x'+m[2]+'");',body)
    def coverage(self,instructions):
        # Exact bytes beyond nonreturning/unimplemented imports remain decoded,
        # but cannot execute. They are never counted as passing instruction coverage.
        skipped=DEPENDENCY_BLOCKED
        decoded={i.address for seq in instructions.values() for i in seq}
        if not skipped<=decoded:raise ValueError("Boundary-limited instruction set changed.")
        edges=[(0x6ED4C6,t) for t in (0x6ED4E0,0x6ED4C8)]+[(0x6ED4CA,t) for t in (0x6ED4D3,0x6ED4CC)]+[
            (0x6ED4EA,t) for t in (0x6ED4EC,0x6ED4F6)]+[(0x6ED4FD,t) for t in (0x6ED4FF,0x6ED51F)]+[
            (0x6ED52C,0x6ED549),(0x6ED54B,0x6ED555),(0x6ED54B,0x6ED54D)]
        return {"not_executed_before_dependencies":sorted(skipped),"required_conditional_edges":[list(e) for e in edges],
                "reason":"_amsg_exit and _initterm_e stop at entry. No fabricated return reaches their continuations or _initterm."}
    def oracle(self,code,instructions,vector,case,index):
        from unicorn import UcError,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
        from unicorn import x86_const as X
        p=self.process();u,ids=P.unicorn_process(p,vector,getattr(self,"imports",K.CRT_LOCK_IMPORTS))
        extension=self.oracle_extension(u,ids,p) if hasattr(self,"oracle_extension") else None
        allowed={i.address for seq in instructions.values() for i in seq}
        trace=CountingTrace() if getattr(self,"compact_trace",False) else [];events=[];returns=[];blocks=[];violations=[];api_writes=[];states=[];tib_reads=[];fs_writes=[]
        stop=[];helper_entries=[];helper_returns=[];startup=[];sleep_count=0
        e=vector[0][4];b=e-4;sites=block_sites(instructions)
        # UC_HOOK_CODE precedes accesses by that instruction. API mem_read/write
        # calls in our callbacks do not fire emulated memory-access hooks.
        active_pc=None
        approved_reads={(K.COOKIE,4),(K.TIB,4),(K.TIB+4,4),(K.TIB+24,4),(STATE,4)}|{(int(i["iat"],16),4) for i in K.CRT_LOCK_IMPORTS.values()}
        def fault(msg):violations.append(msg);u.emu_stop()
        def read(a):return int.from_bytes(u.mem_read(a,4),"little")
        def finish(reason,target):
            stop.extend([reason,target,u.reg_read(ids[4]),u.reg_read(ids[5]),read(LOCK_WORD),read(STATE),read(ALREADY),sleep_count])
            u.emu_stop()
        def returned(site):
            returns.append([site,site+6,u.reg_read(ids[4]),*[u.reg_read(r) for r in ids[:4]],
                            u.reg_read(ids[6]),u.reg_read(ids[7]),u.reg_read(ids[5]),read(K.TIB),1])
        def hook(uc,a,size,_):
            nonlocal sleep_count,active_pc
            active_pc=a
            if extension is not None:
                if extension.code_hook(a):return
                if extension.callback_entry(a):
                    if extension.error:fault(extension.error)
                    elif not hasattr(extension,"execute_callback") or not extension.execute_callback(a):finish(getattr(extension,"callback_stop_reason",7),a);return
                if hasattr(extension,"frontier_hook") and extension.frontier_hook(a,finish):return
            if a in (0x6ED49E,0x6ED4C4,0x6ED4DE,0x6ED555):
                returned({0x6ED49E:0x6ED498,0x6ED4C4:0x6ED4BE,0x6ED4DE:0x6ED4D8,0x6ED555:0x6ED54F}[a])
                # Same-owner branch reaches 555 without an Exchange return.
                if a==0x6ED555 and (not events or events[-1][0]!=3):returns.pop()
            if a in (0x6ED555,0x6ED64D) and not getattr(extension,"continue_crt",False):
                finish(5 if a==0x6ED555 else 6,a);return
            if a in IMPORT_TOKENS:
                sp=uc.reg_read(ids[4]);bp=uc.reg_read(ids[5])
                name=IMPORT_TOKENS[a]
                if name=="GetStartupInfoA":
                    ret,arg=struct.unpack("<II",uc.mem_read(sp,8))
                    if startup or arg!=e-108 or ret!=0x6ED49E or not P.accessible(p["regions"],arg,68,3):fault("startup_frame");return
                    if case["flags"] not in (0,1,256,257) or not 0<=case["show"]<=65535:fault("startup_profile");return
                    info=N.StartupInfo32();info.cb=68;info.dwFlags=case["flags"];info.wShowWindow=case["show"]
                    if case["flags"]&256:info.hStdInput,info.hStdOutput,info.hStdError=case["handles"]
                    uc.mem_write(arg,bytes(info));api_writes.append((arg,68,None))
                    startup.extend([0,sp,ret,arg,case["eax"],case["flags"],case["show"],bp])
                    for r,key in zip(ids[:3],("eax","ecx","edx")):uc.reg_write(r,case[key])
                    uc.reg_write(ids[4],sp+8);uc.reg_write(X.UC_X86_REG_EIP,ret);return
                if name=="InterlockedCompareExchange":
                    ret,dest,val,cmp=struct.unpack("<4I",uc.mem_read(sp,16))
                    if "_bad_pointer" in case:
                        dest=case["_bad_pointer"];uc.mem_write(sp+4,struct.pack("<I",dest))
                    if dest%4 or not P.accessible(p["regions"],dest,4,3):fault("invalid_atomic_pointer");return
                    if ret!=0x6ED4C4 or dest!=LOCK_WORD or val!=read(K.TIB+4) or cmp: fault("cas_frame");return
                    old=read(dest)
                    if old==cmp:uc.mem_write(dest,val.to_bytes(4,"little"));api_writes.append((dest,4,val))
                    events.append([1,sp,ret,dest,val,cmp,old,read(dest),sp+16,bp,int(old==cmp),0])
                    uc.reg_write(ids[0],old);uc.reg_write(ids[4],sp+16);uc.reg_write(X.UC_X86_REG_EIP,ret);return
                if name=="Sleep":
                    ret,ms=struct.unpack("<II",uc.mem_read(sp,8))
                    if ret!=0x6ED4DE or ms!=1000:fault("sleep_frame");return
                    sleep_count+=1
                    events.append([2,sp,ret,ms,read(LOCK_WORD),read(STATE),0,0,sp if sleep_count==4 else sp+8,bp,0,sleep_count])
                    if sleep_count==4:finish(4,a);return
                    uc.reg_write(ids[4],sp+8);uc.reg_write(X.UC_X86_REG_EIP,ret);return
                if name=="InterlockedExchange":
                    ret,dest,val=struct.unpack("<3I",uc.mem_read(sp,12))
                    if ret!=0x6ED555 or dest!=LOCK_WORD or val:fault("exchange_frame");return
                    old=read(dest);uc.mem_write(dest,val.to_bytes(4,"little"));api_writes.append((dest,4,val))
                    events.append([3,sp,ret,dest,val,0,old,read(dest),sp+12,bp,1,0])
                    uc.reg_write(ids[0],old);uc.reg_write(ids[4],sp+12);uc.reg_write(X.UC_X86_REG_EIP,ret);return
                kind={"_initterm_e":4,"_amsg_exit":5,"_initterm":6}[name]
                ret=read(sp);arg=read(sp+4);arg2=0 if kind==5 else read(sp+8)
                if (ret,arg,arg2)!={4:(0x6ED514,0x701EA4,0x701EB4),5:(0x6ED4F3,31,0),6:(0x6ED53D,0x7004DC,0x701EA0)}[kind]:
                    fault("dependency_frame");return
                events.append([kind,sp,ret,arg,arg2,read(LOCK_WORD),read(STATE),0,sp,bp,0,0])
                if kind==4 and extension is not None:
                    extension.start();return
                if kind==6 and extension is not None and hasattr(extension,"start_cpp"):
                    extension.start_cpp();return
                finish({4:1,5:2,6:3}[kind],a);return
            if a not in allowed:fault("unexpected_code");return
            if a in sites:blocks.append(a)
            if a==K.SEH_PROLOG:helper_entries.append(uc.reg_read(ids[4]))
            if a==K.SEH_EPILOG-1:
                sp=uc.reg_read(ids[4]);helper_returns.append([sp,read(sp)])
            trace.append(a)
        def write_hook(uc,access,a,size,value,_):
            if extension is not None and extension.is_reference(active_pc):
                if not (extension.private_access(a,size) or K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE):fault("unexpected_reference_write")
                return
            if extension is not None and hasattr(extension,"memory_access") and extension.memory_access(a,size,True):return
            if a==K.TIB:fs_writes.append((a,size,value))
            elif not (K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE) and (a,size) not in ((STATE,4),(ALREADY,4)):fault("unexpected_original_write@%08x:pc=%08x:size=%d"%(a,uc.reg_read(X.UC_X86_REG_EIP),size))
            if a==b-4:states.append(value)
        def read_hook(uc,access,a,size,value,_):
            if extension is not None and extension.is_reference(active_pc):
                table=extension.entry[2]<=a and a+size<=extension.entry[3]
                if not (extension.private_access(a,size) or table or K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE):fault("unexpected_reference_read")
                return
            if extension is not None and hasattr(extension,"memory_access") and extension.memory_access(a,size,False):return
            if a in (K.TIB,K.TIB+4,K.TIB+24):tib_reads.append((a,size))
            if not (K.STACK<=a and a+size<=K.STACK+K.STACK_SIZE) and (a,size) not in approved_reads:fault("unexpected_original_read@%08x:pc=%08x:size=%d"%(a,uc.reg_read(X.UC_X86_REG_EIP),size))
        u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook);u.hook_add(UC_HOOK_MEM_READ,read_hook)
        try:u.emu_start(K.CRT_HANDOFF,0,count=getattr(self,"INSTRUCTION_BUDGET",400),timeout=getattr(self,"EMULATION_TIMEOUT_US",1000000))
        except UcError as exc:return {"error":"original_execution","details":str(exc),"stopped_eip":u.reg_read(X.UC_X86_REG_EIP),"trace":trace}
        if extension is not None and extension.error:violations.append(extension.error)
        if violations or not stop:return {"error":"original_boundary","details":violations}
        return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
                "memory":P.unicorn_snapshot(u,p,len(vector[3])),"trace":trace,"events":events,"after_returns":returns,
                "blocks":blocks,"stop":stop,"api_writes":api_writes,"startup":startup,"helper_entries":helper_entries,
                "helper_returns":helper_returns,"frame_states":states,"tib_reads":tib_reads,"fs_writes":fs_writes,
                "stopped_eip":u.reg_read(X.UC_X86_REG_EIP),
                **(extension.snapshot() if extension is not None and hasattr(extension,"snapshot") else {}),
                **({"initializer":extension.wire(),"initializer_dispatches":extension.dispatches} if extension is not None else {})}
    def expected(self,v,c):
        p=self.process();r=v[0];e=r[4];h=e-12;b=e-4;s=e-124
        m,_,_=H.frame(v[3],r,h,0x58,0x6ED48C,c["head"])
        for a,val in ((h+4,1),(h-20,0)):P.write32(p,m,a,val)
        offset=P.memory_offset(p,e-108,68,3);m[offset:offset+68]=N.expected_buffer(c)
        events=[];rets=[];writes=[(e-108,68,None)];owner=c["owner"];old=c["lock"];nested=int(c["mode"]=="own")
        def wr(a,val):P.write32(p,m,a,val)
        def ret(site,sp,eax,esi,ebx,edi):
            rets.append([site,site+6,sp,eax,c["ecx"],c["edx"],ebx,esi,edi,b,h-8,1])
        ret(0x6ED498,s,c["eax"],r[6],0,r[7])
        count=4 if c["mode"]=="other" else 1
        for k in range(count):
            for a,val in ((s-4,0),(s-8,owner),(s-12,LOCK_WORD),(s-16,0x6ED4C4)):wr(a,val)
            new=owner if old==0 else old
            events.append([1,s-16,0x6ED4C4,LOCK_WORD,owner,0,old,new,s,b,int(old==0),0])
            if old==0:wr(LOCK_WORD,owner);writes.append((LOCK_WORD,4,owner))
            ret(0x6ED4BE,s,old,owner,0,LOCK_WORD)
            if c["mode"]=="other":
                wr(s-4,1000);wr(s-8,0x6ED4DE)
                events.append([2,s-8,0x6ED4DE,1000,old,c["state"],0,0,s-8 if k==3 else s,b,0,k+1])
                if k<3:ret(0x6ED4D8,s,old,owner,0,LOCK_WORD)
        if c["mode"]=="other":
            regs=[old,c["ecx"],c["edx"],0,s-8,b,owner,LOCK_WORD];reason,target,sleeps=4,0xFE000080,4
        else:
            if c["state"]==0:
                wr(STATE,1);wr(s-4,0x701EB4);wr(s-8,0x701EA4);wr(s-12,0x6ED514)
                events.append([4,s-12,0x6ED514,0x701EA4,0x701EB4,owner,1,0,s-12,b,0,0])
                regs=[0,c["ecx"],c["edx"],nested,s-12,b,1,LOCK_WORD];reason,target,sleeps=1,0xFE0000B0,0
            elif c["state"]==1:
                wr(s-4,31);wr(s-8,0x6ED4F3)
                events.append([5,s-8,0x6ED4F3,31,0,owner,1,0,s-8,b,0,0])
                regs=[1,c["ecx"],c["edx"],nested,s-8,b,1,LOCK_WORD];reason,target,sleeps=2,0xFE0000A0,0
            else:
                wr(ALREADY,1)
                if not nested:
                    wr(s-4,0);wr(s-8,LOCK_WORD);wr(s-12,0x6ED555);wr(LOCK_WORD,0);writes.append((LOCK_WORD,4,0))
                    events.append([3,s-12,0x6ED555,LOCK_WORD,0,0,owner,0,s,b,1,0])
                    ret(0x6ED54F,s,owner,1,0,LOCK_WORD)
                regs=[2 if nested else owner,c["ecx"],c["edx"],nested,s,b,1,LOCK_WORD]
                reason,target,sleeps=5,0x6ED555,0
        stop=[reason,target,regs[4],b,P.read32(p,m,LOCK_WORD),P.read32(p,m,STATE),P.read32(p,m,ALREADY),sleeps]
        return m,regs,events,rets,stop,writes
    def compare(self,n,o,v,c,index):
        if "error" in n or "error" in o:return ["execution_error"]
        m,regs,events,rets,stop,writes=self.expected(v,c);r=v[0];e=r[4];h=e-12;b=e-4;s=e-124
        errors=[]
        if set(o["trace"])&DEPENDENCY_BLOCKED:errors.append("crossed_unsupported_dependency")
        if o["state"][:8]!=regs or n["registers"]!=regs:errors.append("independent_registers")
        if n["df"]!=((o["state"][8]>>10)&1):errors.append("df")
        if n["memory"]!=m or o["memory"]!=m:errors.append("independent_memory")
        if o["events"]!=events or o["stop"]!=stop or o["stopped_eip"]!=stop[1]:errors.append("independent_import_boundary")
        if o["after_returns"]!=rets:errors.append("independent_original_returns")
        if o["api_writes"]!=writes:errors.append("independent_api_write_condition")
        if o["helper_entries"]!=[h] or o["helper_returns"]!=[[s-4,0x6ED48C]]:errors.append("original_helper_return")
        if o["frame_states"]!=[K.SEH_SCOPE,K.SEH_SCOPE^c["cookie"],0xFFFFFFFE,0,0xFFFFFFFE,1]:errors.append("original_frame_states")
        if o["fs_writes"]!=[(K.TIB,4,h-8)] or o["tib_reads"]!=[(K.TIB,4),(K.TIB+24,4),(K.TIB+4,4)]:errors.append("original_tib")
        startup=[0,s-8,0x6ED49E,e-108,c["eax"],c["flags"],c["show"],b]
        if o["startup"]!=startup:errors.append("original_startup")
        callee=2 if stop[0]<=3 else 1
        icalls=1+len(events)-(stop[0]<=3)
        expected=[*regs,n["df"],1,callee,2,icalls,1]+startup+[0]*32+[
            K.TIB,h-8,b,K.CRT_HANDOFF,e,h,s-4,0x6ED48C,1,1]+rets[0]
        expected += [len(events),len(rets),len(o["blocks"]),stop[7]]
        expected += [x for row in events for x in row]+[0]*(144-12*len(events))
        expected += [x for row in rets for x in row]+[0]*(96-12*len(rets))
        expected += o["blocks"]+[0]*(64-len(o["blocks"]))+stop
        actual=n["registers"]+[n["df"]]+n["extra"]
        if len(expected)!=392:raise ValueError("Internal lock wire size.")
        if actual!=expected:errors.append("native_control_flow_returns_or_boundary")
        return errors


LOCK=LockContract()
