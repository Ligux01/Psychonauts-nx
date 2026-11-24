"""Reviewed Lua API input/oracle contract; translation stays in validate_manifest."""
import random
import struct
from tools.validation import validate_recomp as V

ENTRY, INDEX, TAG, VALUE = 0x006AF280, 0x006AF0C0, 0x006B2270, 0x006B2230
SEED = 0x50535936
FUNCTIONS = {ENTRY:2, INDEX:2, TAG:1, VALUE:2}
MASK = 0xFFFFFFFF


def cases():
    result = [{"index":index,"type":kind,"tag":tag}
              for index in (1,0,-1,4,5,-3)
              for kind,tag in ((0,0),(4,MASK),(3,0x80000000))]
    result += [{"index":index,"type":kind,"tag":0x76543210}
               for index,kind in ((6,0),(0x7FFFFFFF,4),(0x80000000,0),
                                  (0x20000001,4),(0x40000001,3),(0x10000000,0))]
    result += [
        {"index":1,"type":0,"tag":1,"state":0x14001,"base":0x15013},
        {"index":-1,"type":4,"tag":2,"payload":V.ARENA-8},
        {"index":5,"type":0,"tag":3,"state":V.ARENA-20},
        {"index":1,"type":4,"tag":4,"esp":0x10030},
        {"index":-1,"type":0,"tag":5,"esp":V.ARENA-12},
        {"index":0,"type":MASK,"tag":6,"esp":0x16801}]
    return result


def make_case(index):
    edges=cases()
    if index<len(edges):return dict(edges[index])
    rng=random.Random(SEED^index)
    return {"index":rng.choice((-3,-2,-1,0,1,2,3,4,5,6,0x7FFFFFFF,0x80000000,0x20000001)),
            "type":rng.choice((0,4,rng.getrandbits(32))),"tag":rng.getrandbits(32),
            "state":0x14000+rng.randrange(16),"base":0x15010+rng.randrange(16),
            "payload":0x15800+rng.randrange(16)}


def selected_slot(base,top,index):
    index &= MASK
    negative=bool(index&0x80000000)
    slot=((top+8*index) if negative else (base+8*(index-1)))&MASK
    return slot if negative or slot<top else None


def make_vector(case,index):
    rng=random.Random(SEED^index^0xC011)
    state=case.get("state",0x14000);base=case.get("base",0x15010);top=base+32
    payload=case.get("payload",0x15800);esp=case.get("esp",V.ESP)
    slot=selected_slot(base,top,case["index"])
    ranges=[(state,state+20),(esp-48,esp+12),(payload,payload+8)]
    if slot is not None:ranges.append((slot,slot+8))
    if (any(a<0 or b>V.ARENA for a,b in ranges) or
        any(max(a,c)<min(b,d) for i,(a,b) in enumerate(ranges) for c,d in ranges[i+1:])):
        raise ValueError("Lua tag contract ranges overlap or exceed arena.")
    memory=bytearray(rng.randbytes(V.ARENA))
    struct.pack_into("<I",memory,state,top);struct.pack_into("<I",memory,state+16,base)
    if slot is not None:
        struct.pack_into("<II",memory,slot,case["type"],payload if case["type"] in (0,4) else rng.getrandbits(32))
    struct.pack_into("<II",memory,payload,case["tag"],case["tag"])
    struct.pack_into("<III",memory,esp,V.STOP,state,case["index"]&MASK)
    regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=esp
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(memory)


def postcondition(vector):
    regs,flags,cw,memory=vector;esp=regs[4]
    state,index=struct.unpack_from("<II",memory,esp+4)
    top=struct.unpack_from("<I",memory,state)[0];base=struct.unpack_from("<I",memory,state+16)[0]
    slot=selected_slot(base,top,index)
    if slot is None:return 0xFFFFFFFE,None,[ENTRY,INDEX] # Lua 4 LUA_NOTAG is -2, not LUA_TNONE (-1).
    kind,pointer=struct.unpack_from("<II",memory,slot)
    result=struct.unpack_from("<I",memory,pointer+(4 if kind==4 else 0))[0] if kind in (0,4) else kind
    return result,slot,[ENTRY,INDEX,TAG,VALUE]


def oracle(code,instructions,vector):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC)
    from unicorn import x86_const as X
    regs,flags,cw,memory=vector;esp=regs[4]
    result,slot,expected_entries=postcondition(vector)
    state,index=struct.unpack_from("<II",memory,esp+4)
    reads={(state,4),(state+16,4)}
    if slot is not None:
        reads.add((slot,4))
        kind,pointer=struct.unpack_from("<II",memory,slot)
        if kind in (0,4):reads.update(((slot+4,4),(pointer+(4 if kind==4 else 0),4)))
    addresses={i.address for values in instructions.values() for i in values}
    calls={i.address:(i.address+i.size,i.operands[0].imm) for values in instructions.values() for i in values if i.mnemonic=="call"}
    returns={i.address for values in instructions.values() for i in values if i.mnemonic=="ret"}
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,memory)
    pages={a&~4095 for start,raw in code.items() for a in range(start,start+len(raw))}
    for page in sorted(pages):u.mem_map(page,4096)
    for start,raw in code.items():u.mem_write(start,raw)
    for page in sorted(pages):u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_EXEC)
    ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):u.reg_write(reg,value)
    u.reg_write(X.UC_X86_REG_EFLAGS,flags);u.reg_write(X.UC_X86_REG_FPCW,cw)
    u.reg_write(X.UC_X86_REG_FPSW,0);u.reg_write(X.UC_X86_REG_FPTAG,0xFFFF)
    trace=[];entries=[];events=[];violations=[];nesting=[];active=[]
    def event(phase,va):
        current=u.reg_read(X.UC_X86_REG_ESP)
        values=[u.reg_read(ids[i]) for i in (0,1,2,3,6,7)]
        words=struct.unpack("<III",u.mem_read(current,12))
        return [phase,va,current]+values+list(words)+[u.reg_read(X.UC_X86_REG_EBP) if phase==0 else 0,0,0,0]
    def hook_code(uc,address,size,_):
        trace.append(address)
        if address not in addresses:violations.append("unapproved_code");uc.emu_stop();return
        if address in FUNCTIONS:
            entries.append(address);events.append(event(0,address))
            current=uc.reg_read(X.UC_X86_REG_ESP)
            argc=FUNCTIONS[address];args=struct.unpack("<"+"I"*argc,uc.mem_read(current+4,4*argc))
            expected_args={ENTRY:(state,index),INDEX:(state,index),TAG:(slot,),
                           VALUE:((struct.unpack_from("<I",memory,slot)[0] if slot is not None else 0),
                                  ((slot+4)&MASK if slot is not None else 0))}[address]
            if args!=expected_args:violations.append("argument_contract");uc.emu_stop()
            active.append((address,current,[uc.reg_read(ids[i]) for i in (3,5,6,7)]))
        if address in calls:
            return_va,target=calls[address];nesting.append(return_va)
            if target not in FUNCTIONS:violations.append("unresolved_call");uc.emu_stop()
        if address in returns:
            if not active:violations.append("unmatched_return");uc.emu_stop();return
            va,entry_esp,preserved=active.pop()
            current=uc.reg_read(X.UC_X86_REG_ESP)
            destination=struct.unpack("<I",uc.mem_read(current,4))[0]
            if (current!=entry_esp or destination!=(nesting.pop() if nesting else V.STOP) or
                [uc.reg_read(ids[i]) for i in (3,5,6,7)]!=preserved):
                violations.append("return_frame_or_callee_saved");uc.emu_stop()
            events.append(event(1,va))
    def hook_read(uc,access,address,size,value,_):
        if not (esp-48<=address and address+size<=esp+12) and (address,size) not in reads:
            violations.append("unapproved_read");uc.emu_stop()
    def hook_write(uc,access,address,size,value,_):
        if not (esp-48<=address and address+size<=esp):
            violations.append("unapproved_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook_code);u.hook_add(UC_HOOK_MEM_READ,hook_read);u.hook_add(UC_HOOK_MEM_WRITE,hook_write)
    try:u.emu_start(ENTRY,V.STOP,count=160,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution"}
    if violations or nesting or active or entries!=expected_entries or u.reg_read(X.UC_X86_REG_EIP)!=V.STOP:
        return {"error":"oracle_contract","violations":violations,"entries":entries}
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":bytes(u.mem_read(0,V.ARENA)),"trace":trace,"entries":entries,"events":events}


def compare(native,original,vector):
    if "error" in native or "error" in original:return ["execution_error"]
    errors=[];result,slot,entries=postcondition(vector);esp=vector[0][4]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
    if native["memory"]!=original["memory"]:errors.append("memory")
    for regs,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if regs[0]!=result:errors.append("return_contract")
        if regs[4]!=esp+4 or any(regs[i]!=vector[0][i] for i in (3,6,7)):errors.append("stack_or_callee_saved")
        if arena[:esp-48]!=vector[3][:esp-48] or arena[esp:]!=vector[3][esp:]:errors.append("write_contract")
        if struct.unpack_from("<I",arena,esp-4)[0]!=vector[0][5]:errors.append("saved_root_frame")
    events=original["events"];expected=[1,len(entries)-1,3 if slot is not None else 2,0,len(events)]
    expected += [word for e in events for word in e]
    expected += [0]*(128-16*len(events))
    if native.get("extra")!=expected:errors.append("native_graph_events")
    return errors
