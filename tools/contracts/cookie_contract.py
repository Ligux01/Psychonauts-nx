"""Deterministic service replay and independent original-x86 cookie oracle."""
import functools
import hashlib
import random
import struct
from tools.contracts import startup_spec as K
from tools.contracts import guest_process as P
from tools.validation import validate_real_function as R
from tools.validation import validate_recomp as V


@functools.lru_cache(maxsize=1)
def process():return P.layout(R.verify_input())


def verify_imports(data,manifest):
    import capstone
    import pefile
    if manifest["imports"]!=K.IMPORTS:raise ValueError("Unreviewed import contracts.")
    pe=pefile.PE(data=data)
    try:
        base=pe.OPTIONAL_HEADER.ImageBase
        raw=pe.get_data(K.ENTRY-base,K.SIZE)
        if hashlib.sha256(raw).hexdigest()!=K.DIGEST:raise ValueError("Cookie helper changed.")
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        ins=list(md.disasm(raw,K.ENTRY))
        if len(ins)!=53 or sum(i.size for i in ins)!=K.SIZE or ins[-1].mnemonic!="ret":
            raise ValueError("Incomplete helper boundary.")
        actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
        calls=[i for i in ins if i.group(capstone.CS_GRP_CALL)]
        if len(calls)!=5:raise ValueError("Unexpected helper dependency.")
        for i,imp in zip(calls,K.IMPORTS.values()):
            op=i.operands[0]
            if (i.address!=int(imp["site"],16) or i.size!=6 or
                op.type!=capstone.x86.X86_OP_MEM or op.mem.base or op.mem.index or op.mem.segment or
                op.mem.disp!=int(imp["iat"],16) or actual.get(op.mem.disp)!=(imp["dll"],next(n for n,v in K.IMPORTS.items() if v==imp))):
                raise ValueError("IAT call contract mismatch.")
        entry=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
        entry_ins=list(md.disasm(pe.get_data(entry-base,10),entry))
        if (len(entry_ins)!=2 or entry_ins[0].mnemonic!="call" or entry_ins[0].operands[0].imm!=K.ENTRY or
            entry_ins[0].address+entry_ins[0].size!=K.RETURN):
            raise ValueError("Original entry-to-helper link changed.")
        return ins
    finally:pe.close()


def cases():
    rows=[{"cookie":c,"candidate":v} for c in (K.DEFAULT_COOKIE,0,0x1234,0x12345678)
          for v in (0,1,K.DEFAULT_COOKIE,0x12345678,0xFFFF)]
    rows += [{"cookie":c,"candidate":1} for c in (1,0xFFFF,0x10000,0xFFFFFFFF)]
    rows += [{"cookie":K.DEFAULT_COOKIE,"candidate":0x80000000,"esp":e}
             for e in (K.STACK+64,K.STACK+K.STACK_SIZE-4,K.ESP+1,K.ESP-4)]
    return rows


def make_case(index):
    edges=cases()
    if index<len(edges):return dict(edges[index])
    rng=random.Random(K.SEED^index)
    return {"cookie":rng.choice((K.DEFAULT_COOKIE,rng.randrange(0x10000),rng.getrandbits(32))),
            "candidate":rng.choice((0,1,0xFFFF,K.DEFAULT_COOKIE,rng.getrandbits(32)))}


def services(case,index):
    rng=random.Random(K.SEED^index^0xB12D6E)
    words=[rng.getrandbits(32) for _ in range(8)]
    words[5]=case["candidate"]^words[0]^words[1]^words[2]^words[3]^words[4]^words[6]
    return words


def make_vector(case,index):
    rng=random.Random(K.SEED^index^0xA110C)
    regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=case.get("esp",K.ESP)
    p=process()
    memory=bytearray(P.initialize(p,regs,rng.randbytes(K.STACK_SIZE),K.IMPORTS))
    P.write32(p,memory,K.COOKIE,case["cookie"])
    P.write32(p,memory,K.COMPLEMENT,rng.getrandbits(32))
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(memory)


def expected_cookie(vector,words):
    initial=P.read32(process(),vector[3],K.COOKIE)
    if initial!=K.DEFAULT_COOKIE and initial&0xFFFF0000:return initial,0
    value=0
    for word in words[:7]:value^=word
    if value==K.DEFAULT_COOKIE:value=K.DEFAULT_COOKIE+1
    elif not value&0xFFFF0000:value|=value<<16
    return value&0xFFFFFFFF,5


def oracle(code,instructions,vector,case,index,*,start=K.ENTRY,stop=K.RETURN):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE)
    from unicorn import x86_const as X
    p=process();regs,flags,cw,memory=vector;esp=regs[4];words=services(case,index)
    u,ids=P.unicorn_process(p,vector,K.IMPORTS)
    addresses={i.address for v in instructions.values() for i in v}
    trace=[];events=[];violations=[];writes=[];function_events=[]
    tokens={int(imp["token"],16):(number,imp) for number,imp in enumerate(K.IMPORTS.values())}
    slots={int(imp["iat"],16) for imp in K.IMPORTS.values()}
    def checked_write(address,values):
        size=4*len(values)
        if not P.accessible(p["regions"],address,size,P.W) or not esp-48<=address or address+size>esp:
            violations.append("import_output_buffer");u.emu_stop();return
        u.mem_write(address,struct.pack("<"+"I"*len(values),*values))
        writes.extend((address+4*i,4) for i in range(len(values)))
    def hook_code(uc,address,size,_):
        if address in tokens:
            number,imp=tokens[address];current=uc.reg_read(ids[4]);argc=imp["stack_arguments"]
            if number!=len(events):violations.append("import_order");uc.emu_stop();return
            ret=struct.unpack("<I",uc.mem_read(current,4))[0]
            arg=struct.unpack("<I",uc.mem_read(current+4,4))[0] if argc else 0
            if ret!=int(imp["site"],16)+6:violations.append("import_return_address");uc.emu_stop();return
            lo,hi=(words[0:2] if number==0 else words[5:7]) if argc else (0,0)
            value=words[7] if number==0 else 1 if number==4 else words[number+1]
            if argc:checked_write(arg,(lo,hi))
            events.append([number,current,ret,arg,value,lo,hi,uc.reg_read(ids[5])])
            uc.reg_write(ids[0],value);uc.reg_write(ids[4],current+4+4*argc);uc.reg_write(X.UC_X86_REG_EIP,ret)
            return
        if address not in addresses:violations.append("unexpected_code");uc.emu_stop();return
        if address in code or address==K.ENTRY+K.SIZE-1:
            function_events.append({"va":address,"esp":uc.reg_read(ids[4]),"ebp":uc.reg_read(ids[5]),
                                    "return_va":struct.unpack("<I",uc.mem_read(uc.reg_read(ids[4]),4))[0]})
        trace.append(address)
    def hook_read(uc,access,address,size,value,_):
        if not P.accessible(p["regions"],address,size,P.R):
            violations.append("memory_permission");uc.emu_stop()
        elif not (esp-48<=address and address+size<=esp+4) and not (size==4 and address in slots|{K.COOKIE,K.COMPLEMENT}):
            violations.append("unexpected_read");uc.emu_stop()
    def hook_write(uc,access,address,size,value,_):
        writes.append((address,size))
        if not P.accessible(p["regions"],address,size,P.W) or not (
            esp-48<=address and address+size<=esp or size==4 and address in (K.COOKIE,K.COMPLEMENT)):
            violations.append("unexpected_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook_code);u.hook_add(UC_HOOK_MEM_READ,hook_read);u.hook_add(UC_HOOK_MEM_WRITE,hook_write)
    try:u.emu_start(start,stop,count=200,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution","violations":violations}
    if violations or u.reg_read(X.UC_X86_REG_EIP)!=stop:
        return {"error":"oracle_contract","violations":violations}
    final=P.unicorn_snapshot(u,p,len(memory))
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":bytes(final),"trace":trace,"events":events,"writes":writes,"function_events":function_events,"stopped_eip":u.reg_read(X.UC_X86_REG_EIP)}


def compare(native,original,vector,case,index):
    if "error" in native or "error" in original:return ["execution_error"]
    p=process();esp=vector[0][4];words=services(case,index);cookie,count=expected_cookie(vector,words)
    errors=[]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
    if native["memory"]!=original["memory"]:errors.append("memory")
    for regs,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if regs[4]!=esp+4 or any(regs[i]!=vector[0][i] for i in (3,6,7)):errors.append("stack_or_callee_saved")
        if P.read32(p,arena,K.COOKIE)!=cookie or P.read32(p,arena,K.COMPLEMENT)!=(~cookie&0xFFFFFFFF):errors.append("cookie_postcondition")
        expected_image=bytearray(vector[3][:p["size"]])
        struct.pack_into("<II",expected_image,K.COOKIE-p["base"],cookie,~cookie&0xFFFFFFFF)
        if arena[:p["size"]]!=expected_image:errors.append("unexpected_image_write")
        below=p["size"]+esp-K.STACK-48;above=p["size"]+esp-K.STACK
        if arena[p["size"]:below]!=vector[3][p["size"]:below] or arena[above:]!=vector[3][above:]:errors.append("unexpected_stack_write")
        if P.read32(p,arena,esp-4)!=vector[0][5]:errors.append("saved_root_frame")
    events=original["events"]
    if len(events)!=count:errors.append("import_count")
    expected=[1,0,1,count,count]+[v for event in events for v in event]+[0]*(40-8*len(events))
    if native["extra"]!=expected:errors.append("import_trace")
    return errors
