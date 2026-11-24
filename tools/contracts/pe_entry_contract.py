"""Actual PE-entry original-x86 execution; breakpoint at the exact CRT handoff."""
import hashlib
import struct
from tools.contracts import cookie_contract as T;from tools.contracts import startup_spec as K;from tools.contracts import guest_process as P

process=T.process
cases=T.cases
make_case=T.make_case
make_vector=T.make_vector
services=T.services
EXTRA_WORDS=57


def verify_imports(data,manifest):
    from tools.contracts import cookie_contract
    cookie_contract.verify_imports(data,manifest)
    import pefile
    pe=pefile.PE(data=data)
    try:
        raw=pe.get_data(K.PE_ENTRY-pe.OPTIONAL_HEADER.ImageBase,K.PE_ENTRY_SIZE)
        if hashlib.sha256(raw).hexdigest()!=K.PE_ENTRY_DIGEST:raise ValueError("PE entry changed.")
        import capstone
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
        ins=list(md.disasm(raw,K.PE_ENTRY))
        if (len(ins)!=2 or ins[1].mnemonic!="jmp" or ins[1].operands[0].type!=capstone.x86.X86_OP_IMM or
            ins[1].operands[0].imm!=K.CRT_HANDOFF or manifest.get("boundaries")!=K.BOUNDARIES):
            raise ValueError("Unverified CRT boundary.")
    finally:pe.close()


def config():return ("#define SH2_ENTRY_HANDOFF 1\n"
                     "#define PROCESS_HANDOFF 0x%xu\n#define PROCESS_COOKIE 0x%xu\n"%(K.CRT_HANDOFF,K.ENTRY))


def oracle(code,instructions,vector,case,index):
    result=T.oracle(code,instructions,vector,case,index,start=K.PE_ENTRY,stop=K.CRT_HANDOFF)
    if "error" in result:return result
    esp=vector[0][4];ebp=vector[0][5]
    expected=[{"va":K.PE_ENTRY,"esp":esp,"ebp":ebp,"return_va":K.RETURN},
              {"va":K.ENTRY,"esp":esp-4,"ebp":ebp,"return_va":K.RETURN},
              {"va":K.ENTRY+K.SIZE-1,"esp":esp-4,"ebp":ebp,"return_va":K.RETURN}]
    if (result["function_events"]!=expected or result["trace"][0]!=K.PE_ENTRY or
        result["trace"][-1]!=K.RETURN or result["state"][4]!=esp or result["state"][5]!=ebp):
        return {"error":"entry_call_return_or_boundary_contract"}
    return result


def compare(native,original,vector,case,index):
    if "error" in native or "error" in original:return ["execution_error"]
    p=process();esp=vector[0][4];ebp=vector[0][5]
    cookie,count=T.expected_cookie(vector,services(case,index));errors=[]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):errors.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):errors.append("direction_flag")
    if native["memory"]!=original["memory"]:errors.append("memory")
    for regs,arena in ((native["registers"],native["memory"]),(original["state"],original["memory"])):
        if regs[4]!=esp or any(regs[i]!=vector[0][i] for i in (3,6,7)):errors.append("handoff_stack_or_callee_saved")
        expected=bytearray(vector[3][:p["size"]])
        struct.pack_into("<II",expected,K.COOKIE-p["base"],cookie,~cookie&0xFFFFFFFF)
        if arena[:p["size"]]!=expected:errors.append("cookie_or_image_write")
        below=p["size"]+esp-K.STACK-48;above=p["size"]+esp-K.STACK
        if arena[p["size"]:below]!=vector[3][p["size"]:below] or arena[above:]!=vector[3][above:]:errors.append("unexpected_stack_write")
        if P.read32(p,arena,esp-4)!=K.RETURN or P.read32(p,arena,esp-8)!=ebp:errors.append("real_call_return_frame")
    if original["stopped_eip"]!=K.CRT_HANDOFF:errors.append("oracle_handoff")
    events=original["events"]
    if len(events)!=count:errors.append("import_count")
    frames=[K.CRT_HANDOFF,esp,ebp,esp-4,ebp,K.RETURN,esp-4,esp,esp,ebp,1,1]
    expected=[1,1,2,count,count]+[v for event in events for v in event]+[0]*(40-8*len(events))+frames
    if native["extra"]!=expected:errors.append("native_handoff_or_call_trace")
    return errors
