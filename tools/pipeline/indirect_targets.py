"""Prove bounded original C++ vtable calls from immutable original PE slots."""
def verify_function_pointer_sites(sites,functions):
    """Prove call sites whose target is checked at run time against admitted code."""
    import pefile,capstone as C
    from tools.validation import validate_real_function as R
    if len(sites)>256 or len(set(sites))!=len(sites):raise ValueError("Function-pointer site budget exceeded")
    pe=pefile.PE(data=R.verify_input());base=pe.OPTIONAL_HEADER.ImageBase
    md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True;result={}
    registers=("eax","ecx","edx","ebx","esp","ebp","esi","edi")
    try:
        for site in sites:
            owners=[f for f in functions if f["address"]<=site<f["address"]+f["size"]]
            if len(owners)!=1:raise ValueError("Function-pointer CALL owner is ambiguous")
            f=owners[0];call=next((i for i in md.disasm(pe.get_data(f["address"]-base,f["size"]),f["address"])if i.address==site),None)
            if call is None or call.mnemonic!="call" or len(call.operands)!=1:raise ValueError("Function-pointer site is not a CALL")
            operand=call.operands[0]
            if operand.type==C.x86.X86_OP_REG and call.reg_name(operand.reg)in registers and call.reg_name(operand.reg)!="esp":
                result[site]=dict(site=site,owner=f["address"],register=call.reg_name(operand.reg),disp=None)
            elif operand.type==C.x86.X86_OP_MEM and operand.size==4 and operand.mem.base and not operand.mem.index and not operand.mem.segment and call.reg_name(operand.mem.base)in registers and call.reg_name(operand.mem.base)!="esp":
                result[site]=dict(site=site,owner=f["address"],register=call.reg_name(operand.mem.base),disp=operand.mem.disp)
            elif operand.type==C.x86.X86_OP_MEM and operand.size==4 and not operand.mem.base and not operand.mem.index and not operand.mem.segment:
                result[site]=dict(site=site,owner=f["address"],register=None,disp=operand.mem.disp&0xffffffff)
            else:raise ValueError("Unsupported function-pointer CALL shape")
    finally:pe.close()
    return result


def verify(edges,functions):
    import pefile,capstone as C
    from tools.validation import validate_real_function as R
    if len(edges)>32:raise ValueError("Observed indirect edge budget exceeded")
    pe=pefile.PE(data=R.verify_input());base=pe.OPTIONAL_HEADER.ImageBase
    md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True;result={}
    def number(v):return int(v,0)if isinstance(v,str)else v
    def readonly(a,n):
        return any(base+s.VirtualAddress<=a and a+n<=base+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x40000000 and not s.Characteristics&0x80000000 for s in pe.sections)
    def mapped_cell(a):
        return any(base+s.VirtualAddress<=a and a+4<=base+s.VirtualAddress+max(s.SizeOfRawData,s.Misc_VirtualSize) and s.Characteristics&0x40000000 for s in pe.sections)
    def samecell(a,b):
        return a.type==b.type==C.x86.X86_OP_MEM and(a.mem.base,a.mem.index,a.mem.disp,a.mem.segment)==(b.mem.base,b.mem.index,b.mem.disp,b.mem.segment)
    try:
        for edge in edges:
            if set(edge)!={"site","slot","target"}:raise ValueError("Indirect edge requires site/immutable slot/target")
            site,slot,target=(number(edge[k])for k in("site","slot","target"))
            owners=[f for f in functions if f["address"]<=site<f["address"]+f["size"]]
            if len(owners)!=1 or site in result:raise ValueError("Indirect CALL owner is ambiguous")
            f=owners[0];ins=list(md.disasm(pe.get_data(f["address"]-base,f["size"]),f["address"]))
            n=next((n for n,i in enumerate(ins)if i.address==site),-1)
            if n<4:raise ValueError("Indirect CALL lacks vtable-load provenance")
            obj,table,this,load,call=ins[n-4:n+1]
            if not(call.mnemonic=="call"and call.operands[0].type==C.x86.X86_OP_REG
                and load.mnemonic=="mov"and load.operands[0].type==C.x86.X86_OP_REG and load.operands[0].reg==call.operands[0].reg
                and load.operands[1].type==C.x86.X86_OP_MEM and load.operands[1].mem.base and not load.operands[1].mem.index and not load.operands[1].mem.segment
                and 0<=load.operands[1].mem.disp<=4*128 and load.operands[1].mem.disp%4==0
                and table.mnemonic=="mov"and table.operands[0].type==C.x86.X86_OP_REG and table.operands[0].reg==load.operands[1].mem.base
                and table.operands[1].type==C.x86.X86_OP_MEM and not table.operands[1].mem.index and table.operands[1].mem.disp==0 and not table.operands[1].mem.segment
                and obj.mnemonic=="mov"and obj.operands[0].type==C.x86.X86_OP_REG and obj.operands[0].reg==table.operands[1].mem.base
                and this.mnemonic=="mov"and this.operands[0].type==C.x86.X86_OP_REG and this.operands[0].reg==C.x86.X86_REG_ECX
                and samecell(obj.operands[1],this.operands[1])
                and (obj.operands[1].mem.base==C.x86.X86_REG_EBP or (not obj.operands[1].mem.base and mapped_cell(obj.operands[1].mem.disp)))
                and not obj.operands[1].mem.index and not obj.operands[1].mem.segment):
                raise ValueError("Unsupported original vtable CALL shape")
            vtable=slot-load.operands[1].mem.disp
            if not readonly(vtable,4)or not readonly(slot,4)or int.from_bytes(pe.get_data(slot-base,4),"little")!=target:
                raise ValueError("Vtable slot is mutable, unbacked or changed")
            if not any(base+s.VirtualAddress<=target<base+s.VirtualAddress+s.SizeOfRawData and s.Characteristics&0x20000000 for s in pe.sections):
                raise ValueError("Vtable target is not original executable code")
            result[site]=dict(site=site,slot=slot,target=target,owner=f["address"],vtable=vtable,
                table_register=call.reg_name(load.operands[1].mem.base),target_register=call.reg_name(call.operands[0].reg),object_register="ecx")
    finally:pe.close()
    return result
