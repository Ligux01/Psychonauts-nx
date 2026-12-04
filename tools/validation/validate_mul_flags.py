"""Original synthetic MUL32 bytes -> pinned SH2 -> native/ARM64 vs Unicorn."""
import json,os,random,re,struct
from tools.validation import validate_recomp as V;from tools.validation import validate_sh2_backend as S;from tools.validation import validate_sh2_calls as C;from tools.pipeline import prepare_executable as P
from tools.pipeline.arm64_audit import target_settings,binary_name
BUILD=V.ROOT/'build/test-work/mul-flags'
def build(target='native',adapt=True):
    BUILD.mkdir(parents=True,exist_ok=True)
    V.command(['as','--32','-o',BUILD/'fixture.o',V.ROOT/'tests/recomp/mul_flags.S'],BUILD)
    V.command(['ld','-m','elf_i386','-Ttext',hex(V.CODE),'-e','mul_edx','-o',BUILD/'fixture.elf',BUILD/'fixture.o'],BUILD)
    V.command(['objcopy','-O','binary','-j','.text',BUILD/'fixture.elf',BUILD/'fixture.bin'],BUILD)
    functions={}
    for line in V.command(['nm','-S','--defined-only',BUILD/'fixture.elf'],BUILD).splitlines():
        f=line.split()
        if len(f)==4 and f[3].startswith('mul_'):functions[f[3]]=(int(f[0],16),int(f[1],16))
    raw=(BUILD/'fixture.bin').read_bytes();V.write_synthetic_pe(raw,BUILD/'fixture.exe')
    P.prepare_file(BUILD/'fixture.exe',BUILD/'fixture.xbe');_,xbe=P.configure(BUILD/'fixture.xbe');_,backend=S.load_backend()
    db={a:dict(start=hex(a),end=a+n,size=n,_addr=a,name=name) for name,(a,n) in functions.items()}
    ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db),mul32_flags=adapt)
    bodies=[]
    for a,info in sorted(db.items()):
        body=ft.translate_function(a,info)
        if not body or 'RECOMP_UNIMPL' in body:raise ValueError('Unsupported MUL fixture '+str(info)+' '+str(body)+' '+str(ft.lifter.unimplemented))
        bodies.append((a,re.search(r'void\s+(\w+)\(void\)',body).group(1),body))
    out=BUILD/('adapted' if adapt else 'raw');out.mkdir(exist_ok=True)
    config=(f'#define CALLER_DIRECT 0u\n#define CALLER_INDIRECT 0u\n#define IS_CALLER_VA(va) ((va)>=0x{V.CODE:x}u && (va)<0x{V.CODE+len(raw):x}u)\n'
            '#define IS_CALLEE_VA(va) 0\n#define EXPECTED_DEPTH 1\n#define EXPECTED_CALLEE_ENTRIES 0\n'
            f'#define CODE_LO 0x{V.CODE:x}u\n#define CODE_HI 0x{V.CODE+len(raw):x}u\n')
    C.compile_group(bodies,backend,out,config,target=target)
    return raw,functions,out

def vector(raw,index):
    rng=random.Random(0x23A6^index);regs=[rng.getrandbits(32) for _ in range(8)]
    a,b=V.EDGES[index] if index<len(V.EDGES) else (rng.getrandbits(32),rng.getrandbits(32))
    regs[0]=a;regs[2]=b;regs[1]=b;regs[4]=V.ESP;regs[7]=V.SCRATCH
    regs[6]=(0,0x7fffffff,0x80000000,0xffffffff)[index%4]
    memory=bytearray(rng.randbytes(V.ARENA));memory[V.CODE:V.CODE+len(raw)]=raw
    struct.pack_into('<I',memory,V.ESP,V.STOP);struct.pack_into('<I',memory,V.SCRATCH+8,b)
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37f,bytes(memory)

def oracle(entry,v):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn import x86_const as X
    import capstone
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,v[3])
    ids=[getattr(X,'UC_X86_REG_'+n) for n in ('EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI')]
    for r,n in zip(ids,v[0]):u.reg_write(r,n)
    u.reg_write(X.UC_X86_REG_EFLAGS,v[1]);observed=[];pending=None
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    def hook(uc,a,size,_):
        nonlocal pending
        if pending is not None:
            flags=uc.reg_read(X.UC_X86_REG_EFLAGS);high=uc.reg_read(ids[2]);expected=int(high!=0)
            if (flags&1)!=expected or ((flags>>11)&1)!=expected:raise AssertionError('Independent x86 MUL flag contract')
            observed.append((pending,high,flags&0x801));pending=None
        ins=next(md.disasm(bytes(uc.mem_read(a,size)),a))
        if ins.mnemonic=='mul':pending=a
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(entry,V.STOP,count=100,timeout=1000000)
    if u.reg_read(X.UC_X86_REG_EIP)!=V.STOP or not observed:raise AssertionError('MUL fixture did not return')
    return dict(state=[u.reg_read(r) for r in ids],memory=bytes(u.mem_read(0,V.ARENA)),flags=u.reg_read(X.UC_X86_REG_EFLAGS),mul=observed)

def compare(n,o):
    if 'error' in n:return ['execution_error']
    errors=[]
    if any(n['registers'][i]!=o['state'][i] for i in (0,1,2,3,4,6,7)):errors.append('defined_registers')
    if n['memory']!=o['memory']:errors.append('complete_memory')
    if n['df']!=((o['flags']>>10)&1):errors.append('direction_flag')
    if n['extra']!=[1,0,1,0]:errors.append('entry_return_trace')
    return errors

def run(target='native',adapt=True,count=24):
    raw,functions,out=build(target,adapt);oracles={};passed=0;failures=[]
    for opt in ('O0','O2'):
        for flat in (False,True):
            env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
            if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
            for name,(entry,_) in functions.items():
                for index in range(count):
                    key=name,index
                    if key not in oracles:
                        v=vector(raw,index);oracles[key]=v,oracle(entry,v)
                    v,o=oracles[key]
                    n=S.native(out/binary_name(opt,target),v,entry,extra_words=4,runner=target_settings(target)[3],env=env)
                    delta=compare(n,o)
                    if delta:failures.append(dict(function=name,index=index,opt=opt,flat=flat,differences=delta,exit_code=n.get('exit_code')))
                    else:passed+=1
    report=dict(target=target,adapted=adapt,passed=passed,failed=len(failures),examples=failures[:20],cases=len(oracles),functions=len(functions))
    (out/(target+'-result.json')).write_text(json.dumps(report,indent=2)+'\n');return report
