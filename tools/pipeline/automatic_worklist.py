"""Bounded deterministic dependency discovery over the pinned SH2 PE adapter.
No instruction translation is implemented here; existing SH2 components do that.
"""
import csv
import hashlib
import heapq
import io
import json
from pathlib import Path
from tools.validation import validate_real_function as R;from tools.validation import validate_sh2_backend as S
from tools.pipeline import prepare_executable as P;from tools.pipeline import audit_initializers as A

def register_imports(ins,iat_slots):
    """Forward must-analysis: retain only IAT-register bindings equal at all joins."""
    import capstone as C
    if not ins:return {}
    aliases={alias:reg for reg,names in {
        "eax":("eax","ax","al","ah"),"ebx":("ebx","bx","bl","bh"),
        "ecx":("ecx","cx","cl","ch"),"edx":("edx","dx","dl","dh"),
        "esi":("esi","si"),"edi":("edi","di"),"ebp":("ebp","bp"),"esp":("esp","sp")}.items() for alias in names}
    by={i.address:i for i in ins};states={ins[0].address:{}};todo=[ins[0].address]
    while todo:
        a=heapq.heappop(todo);i=by[a];before=states[a];after=dict(before)
        for reg in i.regs_access()[1]:after.pop(aliases.get(i.reg_name(reg),i.reg_name(reg)),None)
        ops=i.operands
        if i.mnemonic=="mov" and len(ops)==2 and ops[0].type==C.x86.X86_OP_REG:
            reg=i.reg_name(ops[0].reg);src=ops[1]
            if ops[0].size!=4:reg=None
            if reg and src.type==C.x86.X86_OP_MEM and not src.mem.base and not src.mem.index and not src.mem.segment and src.mem.disp in iat_slots:
                after[reg]=src.mem.disp
            elif reg and src.type==C.x86.X86_OP_REG and i.reg_name(src.reg) in before:
                after[reg]=before[i.reg_name(src.reg)]
        if i.group(C.CS_GRP_CALL):
            for reg in ("eax","ecx","edx"):after.pop(reg,None)
        nxt=a+i.size;succ=[]
        if not i.group(C.CS_GRP_RET):
            if i.group(C.CS_GRP_JUMP):
                if ops[0].type==C.x86.X86_OP_IMM:succ.append(ops[0].imm)
                if i.mnemonic!="jmp":succ.append(nxt)
            else:succ.append(nxt)
        for target in sorted(set(succ)&by.keys()):
            old=states.get(target)
            merged=after if old is None else {r:v for r,v in old.items() if after.get(r)==v}
            if old is None or merged!=old:
                states[target]=dict(merged);heapq.heappush(todo,target)
    result={}
    for i in ins:
        if i.group(C.CS_GRP_CALL) and i.operands[0].type==C.x86.X86_OP_REG:
            reg=i.reg_name(i.operands[0].reg);slot=states.get(i.address,{}).get(reg)
            if slot is not None:result[i.address]=(reg,slot)
    return result



def seh3_scope(ins,pe,base):
    """Admit only a proven single-level inline x86 SEH record; not delivery."""
    import capstone as C
    if len(ins)<9:return None
    def reg(op,name):return op.type==C.x86.X86_OP_REG and ins[0].reg_name(op.reg)==name
    def fs0(op):return op.type==C.x86.X86_OP_MEM and op.mem.segment==C.x86.X86_REG_FS and not op.mem.base and not op.mem.index and op.mem.disp==0
    a=ins
    if not (a[0].mnemonic=="push" and reg(a[0].operands[0],"ebp") and
            a[1].mnemonic=="mov" and reg(a[1].operands[0],"ebp") and reg(a[1].operands[1],"esp") and
            all(i.mnemonic=="push" and i.operands[0].type==C.x86.X86_OP_IMM for i in a[2:5]) and
            a[2].operands[0].imm&0xffffffff==0xffffffff and
            a[5].mnemonic=="mov" and reg(a[5].operands[0],"eax") and fs0(a[5].operands[1]) and
            a[6].mnemonic=="push" and reg(a[6].operands[0],"eax") and
            a[7].mnemonic=="mov" and fs0(a[7].operands[0]) and reg(a[7].operands[1],"esp")):return None
    table=a[3].operands[0].imm&0xffffffff;handler=a[4].operands[0].imm&0xffffffff
    if not any(base+s.VirtualAddress<=table and table+12<=base+s.VirtualAddress+s.SizeOfRawData and
               s.Characteristics&0x40000000 and not s.Characteristics&0xa0000000 for s in pe.sections):return None
    if not any(base+s.VirtualAddress<=handler<base+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x20000000 for s in pe.sections):return None
    data=pe.get_data(table-base,12);words=[int.from_bytes(data[n:n+4],"little") for n in (0,4,8)]
    starts={i.address for i in ins}
    if len(data)!=12 or words[0]!=0xffffffff or len(set(words[1:]))!=2 or not set(words[1:])<=starts-{ins[0].address}:return None
    levels=[]
    for i in ins:
        if i.mnemonic!="mov" or len(i.operands)!=2:continue
        dest,src=i.operands
        if dest.type==C.x86.X86_OP_MEM and dest.mem.base==C.x86.X86_REG_EBP and not dest.mem.index and dest.mem.disp==-4:
            if src.type!=C.x86.X86_OP_IMM or dest.size!=4:return None
            levels.append(src.imm&0xffffffff)
    if not levels or 0 not in levels or not set(levels)<={0,0xffffffff}:return None
    return {"table":table,"registration_handler":handler,"entries":words[1:]}


def seh4_scope(ins,pe,base):
    """Prove helper-based, non-nested SEH4 records; never deliver exceptions."""
    import capstone as C
    from tools.contracts import startup_spec as K
    if len(ins)<4 or [i.mnemonic for i in ins[:3]]!=["push","push","call"]:return None
    if any(i.operands[0].type!=C.x86.X86_OP_IMM for i in ins[:3]):return None
    frame,table,helper=[i.operands[0].imm&0xffffffff for i in ins[:3]]
    if helper!=K.SEH_PROLOG or not 0<frame<=4096:return None
    zeros=set();levels=[]
    for i in ins:
        if i.mnemonic=="mov" and len(i.operands)==2:
            dest,src=i.operands
            if dest.type==C.x86.X86_OP_MEM and dest.mem.base==C.x86.X86_REG_EBP and not dest.mem.index and dest.mem.disp==-4:
                if src.type==C.x86.X86_OP_IMM:levels.append(src.imm&0xffffffff)
                elif src.type==C.x86.X86_OP_REG and src.reg in zeros:levels.append(0)
                else:return None
        for r in i.regs_access()[1]:zeros.discard(r)
        if i.mnemonic=="xor" and len(i.operands)==2 and all(o.type==C.x86.X86_OP_REG for o in i.operands) and i.operands[0].reg==i.operands[1].reg:
            zeros.add(i.operands[0].reg)
    active=[v for v in levels if v!=0xfffffffe]
    if not active or max(active)>3:return None
    count=max(active)+1;size=16+12*count
    if not any(base+sec.VirtualAddress<=table and table+size<=base+sec.VirtualAddress+sec.SizeOfRawData and sec.Characteristics&0x40000000 and not sec.Characteristics&0xa0000000 for sec in pe.sections):return None
    raw=pe.get_data(table-base,size)
    if len(raw)!=size:return None
    words=[int.from_bytes(raw[i:i+4],"little") for i in range(0,size,4)]
    signed=words[2] if words[2]<0x80000000 else words[2]-(1<<32)
    if words[:2]!=[0xfffffffe,0] or words[3] or not -frame-32<=signed<=-16:return None
    entries=[]
    for n in range(count):
        parent,filter_,handler=words[4+3*n:7+3*n]
        if parent!=0xfffffffe:return None
        entries.extend((filter_,handler))
    if len(set(entries))!=len(entries) or not set(entries)<={i.address for i in ins}-{ins[0].address}:return None
    return {"table":table,"registration_helper":helper,"records":count,"entries":entries}

def cxx_scope(ins,pe,base):
    """Recognize a bounded EH3 catch-all layout, guarding every exceptional entry.

    This admits compiler continuation thunks as code, not exception delivery.
    Handler identity, read-only metadata and instruction boundaries are proven.
    """
    import capstone as C,struct
    if len(ins)<8:return None
    def imm(i):return i.operands[0].imm&0xffffffff if i.operands and i.operands[0].type==C.x86.X86_OP_IMM else None
    if [i.mnemonic for i in ins[:6]]!=["push","mov","push","push","mov","push"]:return None
    if ins[0].op_str!="ebp" or ins[1].op_str!="ebp, esp" or imm(ins[2])!=0xffffffff:return None
    if ins[4].op_str!="eax, dword ptr fs:[0]" or ins[5].op_str!="eax" or ins[6].op_str!="dword ptr fs:[0], esp":return None
    handler=imm(ins[3])
    def readonly(a,n):
        return any(base+x.VirtualAddress<=a and a+n<=base+x.VirtualAddress+x.SizeOfRawData and x.Characteristics&0x40000000 and not x.Characteristics&0xa0000000 for x in pe.sections)
    def words(a,n):
        if not readonly(a,n*4):return None
        b=pe.get_data(a-base,n*4)
        return struct.unpack("<"+"I"*n,b) if len(b)==n*4 else None
    md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
    h=list(md.disasm(pe.get_data(handler-base,10),handler))
    if len(h)!=2 or h[0].mnemonic!="mov" or h[0].operands[0].reg!=C.x86.X86_REG_EAX or h[0].operands[1].type!=C.x86.X86_OP_IMM or h[1].mnemonic!="jmp" or imm(h[1]) is None:return None
    thunk=list(md.disasm(pe.get_data(imm(h[1])-base,6),imm(h[1])))
    if len(thunk)!=1 or thunk[0].mnemonic!="jmp" or thunk[0].operands[0].type!=C.x86.X86_OP_MEM:return None
    slot=thunk[0].operands[0].mem.disp
    if not any(d.dll.lower()==b"msvcr90.dll" and i.address==slot and i.name==b"__CxxFrameHandler3" for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports):return None
    table=h[0].operands[1].imm;f=words(table,9)
    if not f or f[:2]!=(0x19930522,2) or f[3]!=1 or any(f[5:]):return None
    if words(f[2],4)!=(0xffffffff,0,0xffffffff,0):return None
    tr=words(f[4],5)
    if not tr or tr[:4]!=(0,0,1,1):return None
    catch=words(tr[4],4);starts={i.address for i in ins}
    if not catch or catch[:3]!=(0,0,0) or catch[3] not in starts:return None
    # Catch funclets return an in-function continuation in EAX. A compiler
    # continuation thunk has this exact two-instruction form as well.
    entries={catch[3]};thunks=[]
    for i,j in zip(ins,ins[1:]):
        if i.mnemonic=="mov" and len(i.operands)==2 and i.operands[0].type==C.x86.X86_OP_REG and i.operands[0].reg==C.x86.X86_REG_EAX and i.operands[1].type==C.x86.X86_OP_IMM and j.mnemonic=="ret":
            target=i.operands[1].imm
            if target not in starts:return None
            thunks.append(i.address);entries.update((i.address,target))
    if len(thunks)!=2:return None
    normal=set();pending=[ins[0].address];by={i.address:i for i in ins}
    while pending:
        a=pending.pop()
        if a in normal or a not in by:continue
        normal.add(a);i=by[a]
        if i.group(C.CS_GRP_RET):continue
        if i.group(C.CS_GRP_JUMP):
            if imm(i) is not None:pending.append(imm(i))
            if i.mnemonic=="jmp":continue
        pending.append(a+i.size)
    entries-=normal
    return {"table":table,"registration_handler":handler,"catch_all":catch[3],
            "continuation_thunks":thunks,"entries":sorted(entries)}


def discover(seeds,*,destination,base_functions=None,pointer_sources=None,max_functions=48,max_bytes=16384,max_instructions=4096,defer_new_calls=False,expanded_budget=False):
    import pefile,capstone as C
    if not seeds or any(type(a) is not int or not 0<a<2**32 for a in seeds):raise ValueError("Invalid seed list.")
    if not all(type(x) is int for x in (max_functions,max_bytes,max_instructions)):raise ValueError("Budgets must be integers.")
    if type(expanded_budget)is not bool:raise ValueError("Invalid expanded discovery profile")
    if not(1<=max_functions<=(4096 if expanded_budget else 2048) and 1<=max_bytes<=(524288 if expanded_budget else 131072) and 1<=max_instructions<=(131072 if expanded_budget else 32768)):raise ValueError("Invalid discovery budget.")
    destination=Path(destination).resolve()
    if not destination.is_relative_to((R.ROOT/"build").resolve()):raise ValueError("Worklist output must stay under build/.")
    destination.mkdir(parents=True,exist_ok=True)
    from tools.validation import validate_recomp as V
    for repo,pin in ((R.DECOMP,R.MAP_REVISION),(S.SH2,S.PIN)):
        if V.command(["git","-C",repo,"rev-parse","HEAD"],V.ROOT).strip()!=pin:raise ValueError("Reference revision changed.")
    data=R.verify_input();pe=pefile.PE(data=data);base=pe.OPTIONAL_HEADER.ImageBase
    P.prepare_file(R.EXE,destination/"Psychonauts.xbe")
    mappings={}
    for r in csv.DictReader(io.StringIO((R.DECOMP/"engine/functions.csv").read_text())):
        a=int(r["address"],16);mappings.setdefault(a,[]).append(r)
    known=base_functions or {};pointers=pointer_sources or {}
    iat={i.address:{"dll":d.dll.decode(),"name":i.name.decode() if i.name else "#"+str(i.ordinal)}
         for d in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for i in d.imports}
    md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
    seed_set=set(seeds)
    todo=sorted(set(seeds));heapq.heapify(todo);queued=set(todo);nodes={};frontiers=[];edges=[];reused=set()
    total_bytes=total_ins=0
    try:
        while todo:
            a=heapq.heappop(todo)
            if a in known:reused.add(a);continue
            if a in nodes:continue
            if len(nodes)>=max_functions:
                frontiers.append({"target":hex(a),"reason":"function_budget"});continue
            rows=mappings.get(a,[])
            sizes={int(r["size"]) for r in rows}
            if len(sizes)>1:raise ValueError("Conflicting mapped boundaries.")
            if any(start<a<start+int(r["size"]) for start,rs in mappings.items() for r in rs):
                raise ValueError("Candidate lies inside a mapped function.")
            origin="pinned_decomp"
            if rows:n=next(iter(sizes));mapping_name=rows[0]["name"]
            elif a in pointers:
                slot=pointers[a]
                if int.from_bytes(pe.get_data(slot-base,4),"little")!=a:raise ValueError("Seed pointer provenance changed.")
                ceiling=min([a+512,*[b for b in mappings if b>a]])
                recovered=A.recover(destination/"Psychonauts.xbe",a,ceiling)
                if not recovered["structural_boundary_closed"]:raise ValueError("Uncertain recovered seed boundary.")
                n=recovered["size"];origin="bounded_pointer_recovery";mapping_name=None
            else:
                frontiers.append({"target":hex(a),"reason":"missing_trusted_boundary"});continue
            if not 0<n<=65536:raise ValueError("Invalid mapped function size.")
            raw=pe.get_data(a-base,n);ins=list(md.disasm(raw,a))
            if len(raw)!=n or not ins or sum(i.size for i in ins)!=n:raise ValueError("Incomplete instruction decode.")
            tail=ins[-1]
            import_tail=(len(ins)==1 and tail.mnemonic=="jmp" and tail.operands[0].type==C.x86.X86_OP_MEM
                         and not tail.operands[0].mem.base and not tail.operands[0].mem.index and tail.operands[0].mem.disp in iat)
            closed_backedge=(tail.mnemonic=="jmp" and tail.operands[0].type==C.x86.X86_OP_IMM and
                             a<=tail.operands[0].imm<a+n and any(i.group(C.CS_GRP_RET)for i in ins))
            # Expanded profile only: one direct jmp leaving the function is a tail-call thunk.
            direct_thunk=(expanded_budget and len(ins)==1 and tail.mnemonic=="jmp"
                          and tail.operands[0].type==C.x86.X86_OP_IMM and not a<=tail.operands[0].imm<a+n)
            if not tail.group(C.CS_GRP_RET) and not import_tail and not closed_backedge and not direct_thunk:raise ValueError("Uncertain terminal boundary.")
            starts={i.address for i in ins}
            switches={}
            if any(i.mnemonic=="jmp"and i.operands[0].type==C.x86.X86_OP_MEM and i.operands[0].mem.index for i in ins):
                from tools.pipeline.bounded_switch import recover
                switches=recover(ins,pe,destination/"Psychonauts.xbe")
            for i in ins:
                if i.group(C.CS_GRP_JUMP) and not import_tail and not direct_thunk:
                    if i.address not in switches and (i.operands[0].type!=C.x86.X86_OP_IMM or i.operands[0].imm not in starts):
                        raise ValueError("Unresolved external branch/boundary.")
            if total_bytes+n>max_bytes or total_ins+len(ins)>max_instructions:
                frontiers.append({"target":hex(a),"reason":"byte_or_instruction_budget"});continue
            if any(max(a,b)<min(a+n,b+f["size"]) for b,f in nodes.items()):raise ValueError("Overlapping candidate boundaries.")
            regions=[s for s in pe.sections if base+s.VirtualAddress<=a and a+n<=base+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x20000000]
            if len(regions)!=1:raise ValueError("Candidate not file-backed executable code.")
            binds=register_imports(ins,iat);calls=[];imports=[];unknown=[];absolute=[];deferred=[]
            if direct_thunk:
                target=tail.operands[0].imm;edges.append((a,target))
                if target not in queued:queued.add(target);heapq.heappush(todo,target)
            for i in ins:
                op=i.operands[0] if i.operands else None
                if i.group(C.CS_GRP_CALL):
                    if op.type==C.x86.X86_OP_IMM:
                        target=op.imm;calls.append(target);edges.append((a,target))
                        if defer_new_calls and target not in known and target not in seed_set:
                            deferred.append({"site":i.address,"target":target})
                        elif target not in queued:queued.add(target);heapq.heappush(todo,target)
                    else:
                        slot=(op.mem.disp if op.type==C.x86.X86_OP_MEM and not op.mem.base and not op.mem.index and not op.mem.segment else binds.get(i.address,(None,None))[1])
                        if slot in iat:imports.append({"site":i.address,"iat":slot,"register":binds.get(i.address,(None,None))[0],**iat[slot]})
                        else:unknown.append(i.address)
                if i.mnemonic=="jmp" and op.type==C.x86.X86_OP_MEM and not op.mem.base and not op.mem.index and not op.mem.segment and op.mem.disp in iat:
                    imports.append({"site":i.address,"iat":op.mem.disp,"register":None,**iat[op.mem.disp]})
                for op in i.operands:
                    if op.type==C.x86.X86_OP_MEM and not op.mem.base and not op.mem.index and not op.mem.segment:
                        absolute.append({"address":op.mem.disp&0xFFFFFFFF,"size":op.size,"read":bool(op.access&C.CS_AC_READ) and i.mnemonic not in ("fst","fstp"),"write":bool(op.access&C.CS_AC_WRITE) or i.mnemonic in ("fst","fstp")})
            scope=seh3_scope(ins,pe,base) or ((seh4_scope(ins,pe,base) or cxx_scope(ins,pe,base)) if defer_new_calls else None)
            nodes[a]={"address":a,"size":n,"sha256":hashlib.sha256(raw).hexdigest(),"instructions":len(ins),
                      "boundary_source":origin,"mapping_name":mapping_name,"calls":sorted(set(calls)),"tail_target":tail.operands[0].imm if direct_thunk else None,
                      "closed_switches":switches,"imports":imports,"deferred_calls":deferred,"indirect_unresolved":unknown,"absolute_memory":absolute,
                      "seh_scope":scope,"exception_entries":scope["entries"] if scope else [],
                      "instruction_frontiers":[{"address":i.address,"mnemonic":i.mnemonic} for i in ins if i.mnemonic=="rdtsc"]}
            total_bytes+=n;total_ins+=len(ins)
        # Reachability cycle report uses DFS colors, not duplicate-as-cycle guesses.
        colors={};cycles=[]
        def visit(a):
            colors[a]=1
            for b in nodes[a]["calls"]:
                if b not in nodes:continue
                if colors.get(b)==1:cycles.append([hex(a),hex(b)])
                elif not colors.get(b):visit(b)
            colors[a]=2
        for a in sorted(nodes):
            if not colors.get(a):visit(a)
        report={"seeds":[hex(a) for a in sorted(set(seeds))],"functions":[nodes[a] for a in sorted(nodes)],
            "frontiers":sorted(frontiers,key=lambda f:int(f["target"],16)),"reused_functions":[hex(a) for a in sorted(reused)],
            "cycles":cycles,"duplicate_edges":len(edges)-len(set(edges)),"bytes":total_bytes,"instructions":total_ins,
            "budgets":{"functions":max_functions,"bytes":max_bytes,"instructions":max_instructions},
            "input_sha256":hashlib.sha256(data).hexdigest(),"decomp_revision":R.MAP_REVISION,"sh2_revision":S.PIN,
            "discovered":len(nodes),"translated":0,"compiled":0,"executed":0,"returned":0}
        (destination/"worklist.json").write_text(json.dumps(report,indent=2)+"\n")
        return report
    except ValueError as exc:
        (destination/"worklist-error.json").write_text(json.dumps({
            "target":hex(a),"reason":str(exc),"accepted_addresses":[hex(x) for x in sorted(nodes)],
            "bytes":total_bytes,"instructions":total_ins},indent=2)+"\n")
        raise ValueError("Rejected candidate 0x%08x: %s"%(a,exc)) from exc
    finally:pe.close()
