"""One original CRT initializer; deterministic process-level filter registration only."""
import hashlib
import random
import struct
from tools.contracts import cookie_contract as T;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P
from tools.validation import validate_recomp as V
process=T.process
EXTRA_WORDS=47
SEED=0x50535938


def verify_imports(data,manifest):
    import pefile,capstone
    if manifest["imports"]!=K.FILTER_IMPORTS:raise ValueError("Unreviewed filter import.")
    pe=pefile.PE(data=data)
    try:
        base=pe.OPTIONAL_HEADER.ImageBase;raw=pe.get_data(K.FILTER_ENTRY-base,K.FILTER_SIZE)
        if hashlib.sha256(raw).hexdigest()!=K.FILTER_DIGEST:raise ValueError("Filter initializer changed.")
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True;ins=list(md.disasm(raw,K.FILTER_ENTRY))
        if [i.mnemonic for i in ins]!=["push","call","xor","ret"] or sum(i.size for i in ins)!=14:
            raise ValueError("Unreviewed initializer body.")
        if (ins[0].operands[0].type!=capstone.x86.X86_OP_IMM or ins[0].operands[0].imm!=K.FILTER_CALLBACK or
            ins[1].address!=0x6EDC11 or ins[1].size!=6 or ins[1].operands[0].type!=capstone.x86.X86_OP_MEM or
            ins[1].operands[0].mem.disp!=0x700018 or ins[1].operands[0].mem.base or ins[1].operands[0].mem.index or ins[1].operands[0].mem.segment or
            [op.reg for op in ins[2].operands]!=[capstone.x86.X86_REG_EAX]*2 or ins[-1].operands):
            raise ValueError("Initializer ABI/dependency contract changed.")
        actual={i.address:(d.dll.decode(),i.name.decode() if i.name else None) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
        if actual.get(0x700018)!=("KERNEL32.dll","SetUnhandledExceptionFilter"):raise ValueError("Filter IAT mismatch.")
        if struct.unpack("<I",pe.get_data(K.FILTER_POINTER_SLOT-base,4))[0]!=K.FILTER_ENTRY:
            raise ValueError("Initializer table reference changed.")
        if not P.accessible(process()["regions"],K.FILTER_CALLBACK,1,P.X):raise ValueError("Callback is not an executable guest address.")
    finally:pe.close()


def config():return "#define SH2_FILTER_FIXTURE 1\n#define PROCESS_FILTER_CALLBACK 0x%xu\n"%K.FILTER_CALLBACK


def cases():
    return [{"previous":v} for v in (0,K.FILTER_CALLBACK,K.PE_ENTRY,0xFFFFFFFF,1,0x80000000)] + [
        {"previous":0,"esp":K.STACK+64},{"previous":K.PE_ENTRY,"esp":K.STACK+K.STACK_SIZE-4},
        {"previous":K.FILTER_CALLBACK,"esp":K.ESP+1}]


def make_case(index):
    edges=cases()
    if index<len(edges):return dict(edges[index])
    rng=random.Random(SEED^index);return {"previous":rng.choice((0,K.FILTER_CALLBACK,K.PE_ENTRY,rng.getrandbits(32)))}


def services(case,index):
    rng=random.Random(SEED^index^0xA91);return [case["previous"]]+[rng.getrandbits(32) for _ in range(7)]


def make_vector(case,index):
    rng=random.Random(SEED^index^0xDA7A)
    regs=[rng.getrandbits(32) for _ in range(8)];regs[4]=case.get("esp",K.ESP)
    memory=P.initialize(process(),regs,rng.randbytes(K.STACK_SIZE),K.FILTER_IMPORTS)
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,memory


def oracle(code,instructions,vector,case,index):
    from unicorn import UcError,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as X
    p=process();regs,flags,cw,memory=vector;esp=regs[4]
    u,ids=P.unicorn_process(p,vector,K.FILTER_IMPORTS)
    trace=[];events=[];writes=[];violations=[];registered=case["previous"]
    addresses={i.address for values in instructions.values() for i in values}
    def code_hook(uc,address,size,_):
        nonlocal registered
        if address==0xFE000050:
            current=uc.reg_read(ids[4]);ret,arg=struct.unpack("<II",uc.mem_read(current,8))
            if events or current!=esp-8 or ret!=0x6EDC17 or arg!=K.FILTER_CALLBACK:
                violations.append("filter_call_frame");uc.emu_stop();return
            previous=registered;registered=arg
            events.append([0,current,ret,arg,previous,registered,0,uc.reg_read(ids[5])])
            uc.reg_write(ids[0],previous);uc.reg_write(ids[4],current+8);uc.reg_write(X.UC_X86_REG_EIP,ret)
            return
        if address not in addresses:violations.append("unexpected_code_or_callback");uc.emu_stop();return
        trace.append(address)
    def read_hook(uc,access,address,size,value,_):
        if not (esp-8<=address and address+size<=esp+4) and (address,size)!=(0x700018,4):
            violations.append("unexpected_read");uc.emu_stop()
    def write_hook(uc,access,address,size,value,_):
        writes.append((address,size))
        if writes!=[(esp-4,4),(esp-8,4)][:len(writes)]:violations.append("unexpected_write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,code_hook);u.hook_add(UC_HOOK_MEM_READ,read_hook);u.hook_add(UC_HOOK_MEM_WRITE,write_hook)
    try:u.emu_start(K.FILTER_ENTRY,K.RETURN,count=20,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution"}
    if violations or writes!=[(esp-4,4),(esp-8,4)] or len(events)!=1 or u.reg_read(X.UC_X86_REG_EIP)!=K.RETURN:
        return {"error":"filter_oracle_contract","violations":violations}
    return {"state":[u.reg_read(r) for r in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)],
            "memory":P.unicorn_snapshot(u,p,len(memory)),"trace":trace,"events":events,
            "registered":registered,"registrations":len(events)}


def compare(native,original,vector,case,index):
    if "error" in native or "error" in original:return ["execution_error"]
    p=process();esp=vector[0][4];errors=[]
    if native["registers"]!=original["state"][:8]:errors.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
    final=bytearray(vector[3]);P.write32(p,final,esp-4,K.FILTER_CALLBACK);P.write32(p,final,esp-8,0x6EDC17)
    for regs,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if arena!=final:errors.append("exact_memory_contract")
        if regs[0]!=0 or regs[4]!=esp+4 or any(regs[i]!=vector[0][i] for i in (1,2,3,5,6,7)):
            errors.append("return_or_preservation")
    event=[0,esp-8,0x6EDC17,K.FILTER_CALLBACK,case["previous"],K.FILTER_CALLBACK,0,vector[0][5]]
    if original["events"]!=[event] or original["registered"]!=K.FILTER_CALLBACK or original["registrations"]!=1:
        errors.append("oracle_registration")
    expected=[1,0,1,1,1]+event+[0]*32+[K.FILTER_CALLBACK,1]
    if native["extra"]!=expected:errors.append("native_registration_or_import_trace")
    return errors
