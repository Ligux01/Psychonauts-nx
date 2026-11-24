"""Reviewed input/oracle contract only; manifest runner owns all translation/build work."""
import random
import struct
from tools.validation import validate_recomp as V

ENTRY,CALLEE,RETURN_VA=0x006C0090,0x006C00C0,0x006C00A5
SEED=0x50535950
OFFSETS=(4,12,20,48,52)


def cases():
    result=[{"counts":[0]*5,"pc":0,"blocks":0}]
    for field in range(6):
        row={"counts":[0]*5,"pc":0,"blocks":0}
        if field<5:row["counts"][field]=1
        else:row["pc"]=1
        result.append(row)
    result.extend({"counts":[a,b,a,b,a],"pc":b,"blocks":a} for a,b in V.EDGES)
    result.extend([
        {"counts":[1,2,3,4,5],"pc":6,"blocks":7,"state":V.ARENA-108,"proto":0x12000},
        {"counts":[1,2,3,4,5],"pc":6,"blocks":7,"state":0x14001,"proto":0x15003},
        {"counts":[1,2,3,4,5],"pc":6,"blocks":7,"proto":V.ARENA-68},
        {"counts":[1,2,3,4,5],"pc":6,"blocks":7,"esp":0x10010},
        {"counts":[1,2,3,4,5],"pc":6,"blocks":7,"esp":V.ARENA-16}])
    return result


def make_case(index):
    edges=cases()
    if index<len(edges):return dict(edges[index],counts=list(edges[index]["counts"]))
    rng=random.Random(SEED^index)
    return {"counts":[rng.randrange(1001) if index%2 else rng.getrandbits(32) for _ in OFFSETS],
            "pc":rng.randrange(1001) if index%2 else rng.getrandbits(32),
            "blocks":rng.randrange(1<<20) if index%2 else rng.getrandbits(32)}


def make_vector(case,index):
    rng=random.Random(SEED^index^0xA110C)
    state=case.get("state",V.SCRATCH);proto=case.get("proto",0x15000);esp=case.get("esp",V.ESP)
    ranges=[(state,state+108),(proto,proto+68),(esp-16,esp+16)]
    if (any(a<0 or b>V.ARENA for a,b in ranges) or
        any(max(a,c)<min(b,d) for i,(a,b) in enumerate(ranges) for c,d in ranges[i+1:])):
        raise ValueError("Prototype contract ranges overlap or exceed arena.")
    memory=bytearray(rng.randbytes(V.ARENA))
    for offset,value in zip(OFFSETS,case["counts"]):struct.pack_into("<I",memory,proto+offset,value)
    struct.pack_into("<I",memory,state+104,case["blocks"])
    struct.pack_into("<4I",memory,esp,V.STOP,state,proto,case["pc"])
    regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=esp
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(memory)


def expected(vector):
    regs,flags,cw,memory=vector;esp=regs[4]
    state,proto,pc=struct.unpack_from("<3I",memory,esp+4)
    counts=[struct.unpack_from("<I",memory,proto+offset)[0] for offset in OFFSETS]
    # Independent postcondition corroborated by source layout and x86 field impulses.
    size=(68+4*sum(counts[:4])+12*counts[4]+2*pc)&0xFFFFFFFF
    blocks=(struct.unpack_from("<I",memory,state+104)[0]+size)&0xFFFFFFFF
    final=bytearray(memory)
    for offset,value in ((-4,regs[5]),(-8,proto),(-12,RETURN_VA),(-16,esp-4)):
        struct.pack_into("<I",final,esp+offset,value)
    struct.pack_into("<I",final,proto+28,pc);struct.pack_into("<I",final,state+104,blocks)
    return bytes(final),blocks


def oracle(code,instructions,vector):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC)
    from unicorn import x86_const as X
    regs,flags,cw,memory=vector;esp=regs[4]
    state,proto,pc=struct.unpack_from("<3I",memory,esp+4)
    reads={(esp+offset,4) for offset in (0,4,8,12,-4,-8,-12,-16)}
    reads.update((proto+offset,4) for offset in (*OFFSETS,28));reads.add((state+104,4))
    required_writes=[(esp-4,4),(proto+28,4),(esp-8,4),(esp-12,4),(esp-16,4),(state+104,4)]
    addresses={i.address for values in instructions.values() for i in values}
    calls={i.address:i.address+i.size for values in instructions.values() for i in values if i.mnemonic=="call"}
    returns={i.address for values in instructions.values() for i in values if i.mnemonic=="ret"}
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,memory)
    for page in sorted({a&~4095 for a in code}):u.mem_map(page,4096)
    for start,raw in code.items():u.mem_write(start,raw)
    for page in sorted({a&~4095 for a in code}):u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_EXEC)
    ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):u.reg_write(reg,value)
    u.reg_write(X.UC_X86_REG_EFLAGS,flags);u.reg_write(X.UC_X86_REG_FPCW,cw)
    u.reg_write(X.UC_X86_REG_FPSW,0);u.reg_write(X.UC_X86_REG_FPTAG,0xFFFF)
    trace=[];entries=[];writes=[];violations=[];nesting=[]
    def code_hook(uc,address,size,_):
        trace.append(address)
        if address not in addresses:violations.append("unapproved_code");uc.emu_stop();return
        if address in (ENTRY,CALLEE):entries.append(address)
        if address==CALLEE:
            current=uc.reg_read(X.UC_X86_REG_ESP)
            if (current!=esp-12 or uc.reg_read(X.UC_X86_REG_EBP)!=esp-4 or
                struct.unpack("<I",uc.mem_read(current+4,4))[0]!=proto):
                violations.append("callee_argument_or_frame");uc.emu_stop()
        if address in calls:nesting.append(calls[address])
        if address in returns:
            destination=struct.unpack("<I",uc.mem_read(uc.reg_read(X.UC_X86_REG_ESP),4))[0]
            if destination!=(nesting.pop() if nesting else V.STOP):
                violations.append("return_chain");uc.emu_stop()
    def read_hook(uc,access,address,size,value,_):
        if (address,size) not in reads:violations.append("unapproved_read");uc.emu_stop()
    def write_hook(uc,access,address,size,value,_):
        writes.append((address,size))
        if writes!=required_writes[:len(writes)]:violations.append("unapproved_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,code_hook);u.hook_add(UC_HOOK_MEM_READ,read_hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook)
    try:u.emu_start(ENTRY,V.STOP,count=100,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution"}
    if violations or nesting or writes!=required_writes or entries!=[ENTRY,CALLEE] or u.reg_read(X.UC_X86_REG_EIP)!=V.STOP:
        return {"error":"oracle_contract","violations":violations,"writes":len(writes)}
    return {"state":[u.reg_read(reg) for reg in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":bytes(u.mem_read(0,V.ARENA)),"trace":trace,"entries":entries}


def compare(native,original,vector):
    if "error" in native or "error" in original:return ["execution_error"]
    errors=[]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
    if native["memory"]!=original["memory"]:errors.append("memory")
    memory,blocks=expected(vector)
    for registers,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if registers[4]!=vector[0][4]+4:errors.append("return_stack")
        if any(registers[i]!=vector[0][i] for i in (3,6,7)):errors.append("callee_saved")
        if arena!=memory:errors.append("stack_or_application_write_contract")
    if native["extra"]!=[1,1,2,0]:errors.append("native_call_trace")
    return errors
