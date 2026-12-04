"""Independent project-owned x86 reference; not vendor MSVCR90 machine code."""
from functools import lru_cache
from pathlib import Path
import struct
from tools.validation import validate_recomp as V;from tools.contracts import guest_process as P
REFERENCE=0xFE100000
PRIVATE=0x03002000
CALL=0xFFFFFFEE
CALLBACK_RETURN=0xFFFFFFF0
BUILD=V.ROOT/"build/fixtures/initializer-reference"


@lru_cache(maxsize=1)
def reference_image():
    BUILD.mkdir(parents=True,exist_ok=True)
    V.command(["as","--32","-o",BUILD/"oracle.o",V.ROOT/"tests/recomp/initterm_oracle.S"],BUILD)
    V.command(["ld","-m","elf_i386","--section-start=.reference="+hex(REFERENCE),
               "--section-start=.return_stub="+hex(CALL),"-e","walker_reference",
               "-o",BUILD/"oracle.elf",BUILD/"oracle.o"],BUILD)
    code={}
    for section,address in ((".reference",REFERENCE),(".return_stub",CALL)):
        path=BUILD/(section[1:]+".bin")
        V.command(["objcopy","-O","binary","--only-section="+section,BUILD/"oracle.elf",path],BUILD)
        code[address]=path.read_bytes()
    symbols={}
    for line in V.command(["nm","-n",BUILD/"oracle.elf"],BUILD).splitlines():
        f=line.split()
        if len(f)==3:symbols[f[2]]=int(f[0],16)
    if symbols["walker_callback_return"]!=CALLBACK_RETURN:raise ValueError("Reference CALL return changed.")
    return code,symbols


def valid_table(process,begin,end):
    return (begin%4==0 and end%4==0 and begin<=end and end-begin<=64 and
            (begin==end or P.accessible(process["regions"],begin,end-begin,P.R)))


class ReferenceWalker:
    def __init__(self,u,ids,process,*,known_targets):
        self.u=u;self.ids=ids;self.p=process;self.targets=set(known_targets)
        self.code,self.symbols=reference_image()
        self.reference_addresses=frozenset(a for start,raw in self.code.items() for a in range(start,start+len(raw)))
        for address,raw in self.code.items():
            page=address&~4095;u.mem_map(page,4096);u.mem_write(address,raw);u.mem_protect(page,4096,P.R|P.X)
        u.mem_map(PRIVATE,4096)
        self.max_slots=16
        self.entry=[0]*8;self.events=[];self.completed=0;self.entered=0;self.pending=0
        self.dispatches=[];self.visited=[];self.error=None;self.saved=[];self.ref_trace=[]
    def read(self,a):return int.from_bytes(self.u.mem_read(a,4),"little")
    def registers(self):return [self.u.reg_read(r) for r in self.ids]
    def fault(self,reason):self.error=reason;self.u.emu_stop()
    def is_reference(self,a):return a in self.reference_addresses
    def private_access(self,a,n):return PRIVATE<=a and a+n<=PRIVATE+12
    def start(self):
        from unicorn import x86_const as X
        r=self.registers();sp=r[4];self.entered+=1
        if self.entered!=1 or not P.accessible(self.p["regions"],sp,12,P.R):
            self.fault("invalid_walker_frame");return
        ret,begin,end=struct.unpack("<III",self.u.mem_read(sp,12))
        self.entry=[sp,ret,begin,end,0,0,0,r[5]]
        if not valid_table(self.p,begin,end):self.fault("invalid_initializer_table");return
        self.u.reg_write(X.UC_X86_REG_EIP,REFERENCE)
    def code_hook(self,a):
        """Return True for oracle-private reference code, False for guest callbacks."""
        if not self.is_reference(a):return False
        from unicorn import x86_const as X
        self.ref_trace.append(a);r=self.registers();sp=r[4]
        if a==self.symbols["walker_selected"]:
            slot=self.read(PRIVATE);target=r[0];self.visited.append(slot)
            if len(self.events)==self.max_slots:self.fault("walker_visit_budget");return True
            e=[0]*16;e[0]=slot;e[1]=target
            if target:
                if not P.accessible(self.p["regions"],target,1,P.X) or (target not in self.targets and not getattr(self,"allow_unresolved_targets",False)):
                    self.fault("unresolved_initializer");return True
                e[2]=sp-4;e[3]=CALLBACK_RETURN;e[4]=target
                e[5:11]=[r[1],r[2],r[3],r[6],r[7],r[5]];e[11]=2
                self.pending=1;self.saved=r[:]
            else:e[2]=sp;e[12]=sp
            self.events.append(e)
        elif a==CALLBACK_RETURN:
            if not self.pending or sp!=self.entry[0] or self.read(sp-4)!=CALLBACK_RETURN:
                self.fault("callback_cleanup");return True
            if any(r[i]!=self.saved[i] for i in (3,5,6,7)):
                self.fault("callback_nonvolatile");return True
            e=self.events[-1];e[11]=1;e[12:16]=[sp,r[0],r[1],r[2]]
            self.completed+=1;self.pending=0
        elif a==self.symbols["walker_return"]:
            if self.pending:self.fault("pending_callback_return");return True
            self.entry[4:7]=[sp+4,r[0],1]
        return True
    def callback_entry(self,a):
        if not self.pending or a!=self.events[-1][1]:return False
        r=self.registers();e=self.events[-1]
        if r[4]!=e[2] or self.read(r[4])!=CALLBACK_RETURN:self.fault("callback_call_frame");return True
        self.dispatches.append([a,r[4],self.read(r[4])])
        return True
    def wire(self):
        return self.entry+[len(self.events),self.completed,self.entered,self.pending]+[
            x for row in self.events for x in row]+[0]*(16*self.max_slots-16*len(self.events))
