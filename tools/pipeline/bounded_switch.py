"""Closed MSVC stack-slot switches; reuse SH2's bounded table reader.

Only contiguous unsigned-guard/MOV[/MOVZX]/JMP patterns are admitted. EBP or
ESP slots must match exactly; no instruction can change the address between
comparison and reload. With REGISTER_SELECTORS (the optimised code of the game's
sound DLLs, roadmap M6; tools/pipeline/regenerate_dll.py sets it) also the register
forms: CMP reg,imm / JA / JMP [reg*4+table], and the two-level CMP reg,imm / JA /
MOVZX reg2,byte [reg+selector] / JMP [reg2*4+table]. Every
selector and target is bounded, read-only, hashed, and independently rechecked
by the strict catalog. This adds metadata, never translates an instruction.
"""
import hashlib
from types import SimpleNamespace
from tools.validation import validate_sh2_backend as S;from tools.pipeline import prepare_executable as P
REGISTER_SELECTORS=False
def recover(ins,pe,xbe_path):
    import capstone as C
    result={};starts={i.address for i in ins}
    def mem(o):return(o.mem.base,o.mem.index,o.mem.scale,o.mem.disp,o.mem.segment)
    def readonly(a,n):
        return any(pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress<=a and a+n<=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x40000000 and not s.Characteristics&0x80000000 for s in pe.sections)
    ft=None
    for n,i in enumerate(ins):
        if not(i.mnemonic=="jmp"and i.operands[0].type==C.x86.X86_OP_MEM and i.operands[0].mem.index and not i.operands[0].mem.base):continue
        op=i.operands[0]
        def register_guard(cmp,ja,selector):
            return(cmp.mnemonic=="cmp"and cmp.operands[0].type==C.x86.X86_OP_REG and cmp.operands[0].size==4 and cmp.operands[0].reg==selector
                and cmp.operands[1].type==C.x86.X86_OP_IMM and 0<=cmp.operands[1].imm<256
                and ja.mnemonic=="ja"and ja.operands[0].type==C.x86.X86_OP_IMM and ja.operands[0].imm in starts)
        register=None
        if REGISTER_SELECTORS and n>=2 and register_guard(ins[n-2],ins[n-1],op.mem.index):
            register=(ins[n-2],ins[n-1],None);guard_start=n-2
        elif(REGISTER_SELECTORS and n>=3 and ins[n-1].mnemonic=="movzx"and ins[n-1].operands[0].type==C.x86.X86_OP_REG
             and ins[n-1].operands[0].reg==op.mem.index and ins[n-1].operands[1].type==C.x86.X86_OP_MEM and ins[n-1].operands[1].size==1
             and ins[n-1].operands[1].mem.base and not ins[n-1].operands[1].mem.index and not ins[n-1].operands[1].mem.segment
             and register_guard(ins[n-3],ins[n-2],ins[n-1].operands[1].mem.base)):
            register=(ins[n-3],ins[n-2],ins[n-1]);guard_start=n-3
        if register:
            cmp,ja,zx=register;direct=zx is None
            if op.mem.scale!=4 or op.mem.segment:raise ValueError("Unsupported indirect-jump pattern")
        if not register and n<3:raise ValueError("Switch lacks a bounded unsigned guard")
        if not register:
         direct=ins[n-1].mnemonic=="mov" and ins[n-1].operands[0].type==C.x86.X86_OP_REG and ins[n-1].operands[0].reg==i.operands[0].mem.index
         if direct:
            cmp,ja,mov=ins[n-3:n];zx=None;guard_start=n-3
         else:
            if n<4:raise ValueError("Switch lacks selector proof")
            cmp,ja,mov,zx=ins[n-4:n];guard_start=n-4
        if not register and not(cmp.mnemonic=="cmp"and cmp.operands[0].type==C.x86.X86_OP_MEM and cmp.operands[1].type==C.x86.X86_OP_IMM
            and cmp.operands[0].size==4 and cmp.operands[0].mem.base in(C.x86.X86_REG_EBP,C.x86.X86_REG_ESP) and not cmp.operands[0].mem.index and not cmp.operands[0].mem.segment and 0<=cmp.operands[1].imm<256 and ja.mnemonic=="ja"and ja.operands[0].type==C.x86.X86_OP_IMM and ja.operands[0].imm in starts
            and mov.mnemonic=="mov"and mov.operands[0].type==C.x86.X86_OP_REG and mov.operands[1].type==C.x86.X86_OP_MEM
            and mov.operands[0].size==4 and mov.operands[1].size==4 and mem(mov.operands[1])==mem(cmp.operands[0])and op.mem.scale==4 and not op.mem.segment):
            raise ValueError("Unsupported indirect-jump pattern")
        if not register and not direct and not(zx.mnemonic=="movzx"and zx.operands[0].type==C.x86.X86_OP_REG
            and zx.operands[1].type==C.x86.X86_OP_MEM and zx.operands[1].size==1 and zx.operands[1].mem.base==mov.operands[0].reg
            and not zx.operands[1].mem.index and not zx.operands[1].mem.segment and op.mem.index==zx.operands[0].reg):
            raise ValueError("Unsupported two-level selector")
        middle={j.address for j in(ins[guard_start+1:n+1])}
        if any(j.group(C.CS_GRP_JUMP)and j.operands[0].type==C.x86.X86_OP_IMM and j.operands[0].imm in middle for j in ins):
            raise ValueError("Switch guard can be bypassed")
        table=op.mem.disp&0xffffffff;selector=(zx.operands[1].mem.disp&0xffffffff)if zx else 0;count=cmp.operands[1].imm+1
        if not readonly(table,4)or(selector and not readonly(selector,count)):raise ValueError("Switch metadata is writable or not file-backed")
        if ft is None:
            P.configure(xbe_path);_,backend=S.load_backend()
            raw=Path(xbe_path).read_bytes()
            ft=(backend.FunctionTranslator,SimpleNamespace(xbe_data=raw))
        targets=ft[0]._read_bounded_jump_table(ft[1],table,ins[0].address,table+4*(count if direct else 256))
        if not 1<=len(targets)<=256 or not set(targets)<=starts:raise ValueError("Switch escapes original function")
        raw=pe.get_data(table-pe.OPTIONAL_HEADER.ImageBase,4*len(targets))
        select=pe.get_data(selector-pe.OPTIONAL_HEADER.ImageBase,count)if selector else bytes(range(count))
        if not readonly(table,len(raw))or len(raw)!=4*len(targets)or len(select)!=count or max(select)>=len(targets):
            raise ValueError("Unbounded switch selector")
        import struct
        if list(struct.unpack("<"+"I"*len(targets),raw))!=targets:raise ValueError("Biased/invalid first table slot is unsupported")
        if set(select)!=set(range(len(targets))):raise ValueError("Switch contains unproved unused arms")
        result[i.address]=dict(table=table,targets=targets,selector=selector,selector_count=count if selector else 0,
            table_sha256=hashlib.sha256(raw).hexdigest(),selector_sha256=hashlib.sha256(select).hexdigest())
    return result
from pathlib import Path
