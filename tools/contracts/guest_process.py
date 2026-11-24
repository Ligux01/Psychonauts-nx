"""Bounded PE32 process image fixture using SH2's guest-VA + host-offset model."""
from pathlib import Path
import struct
from tools.contracts import startup_spec as K
PAGE=4096
R,W,X=1,2,4


def layout(data,*,allow_high_image=False):
    import pefile
    if type(allow_high_image) is not bool:raise ValueError("Invalid image placement profile.")
    from tools.pipeline import inspect_pe as I
    report=I.inspect_bytes(data)
    if report["errors"]:raise ValueError("Invalid PE fixture.")
    pe=pefile.PE(data=data)
    try:
        if pe.FILE_HEADER.Machine!=0x14C or pe.OPTIONAL_HEADER.Magic!=0x10B:raise ValueError("Expected PE32 x86.")
        h=pe.OPTIONAL_HEADER;base=h.ImageBase;size=h.SizeOfImage
        if base%PAGE or size%PAGE or not 0<size<=0x1000000:raise ValueError("Unbounded/misaligned image.")
        if base+size>0x100000000:raise ValueError("Image exceeds guest address space.")
        if allow_high_image:
            if base<K.STACK+K.STACK_SIZE+PAGE and K.STACK-PAGE<base+size:raise ValueError("Image overlaps fixture stack/guard.")
        elif base+size>K.STACK-PAGE:raise ValueError("Image overlaps fixture stack/guard.")
        image=bytearray(size)
        if not 0<h.SizeOfHeaders<=PAGE or h.SizeOfHeaders>len(data):raise ValueError("Invalid PE headers.")
        image[:h.SizeOfHeaders]=data[:h.SizeOfHeaders]
        regions=[{"address":base,"size":PAGE,"permissions":R,"name":"headers"}]
        for s in pe.sections:
            span=max(s.Misc_VirtualSize,s.SizeOfRawData);offset=s.VirtualAddress
            if offset%PAGE or offset<PAGE or offset+span>size:raise ValueError("Invalid section span.")
            raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
            if len(raw)!=s.SizeOfRawData:raise ValueError("Truncated section.")
            image[offset:offset+len(raw)]=raw
            flags=s.Characteristics
            permissions=(R if flags&0x40000000 else 0)|(W if flags&0x80000000 else 0)|(X if flags&0x20000000 else 0)
            if not permissions&R:raise ValueError("Fixture requires readable sections.")
            regions.append({"address":base+offset,"size":(span+PAGE-1)&~(PAGE-1),
                            "permissions":permissions,"name":s.Name.rstrip(b"\0").decode(errors="replace")})
        regions.sort(key=lambda r:r["address"])
        if any(a["address"]+a["size"]>b["address"] for a,b in zip(regions,regions[1:])):raise ValueError("Overlapping section pages.")
        regions.append({"address":K.STACK,"size":K.STACK_SIZE,"permissions":R|W,"name":"stack"})
        return {"base":base,"size":size,"regions":regions,"image":bytes(image),"entry":base+h.AddressOfEntryPoint}
    finally:pe.close()


def accessible(regions,address,size,permission):
    return (type(address) is int and type(size) is int and 0<=address<=0xFFFFFFFF and
            0<size and address+size<=0x100000000 and
            any(r["address"]<=address and address+size<=r["address"]+r["size"] and
                r["permissions"]&permission==permission for r in regions))


def with_thread(process):
    """One guarded 32-bit TIB page; layout follows SH2 setup_guest_thread."""
    if "tib" in process:raise ValueError("Thread fixture already attached.")
    regions=[dict(r) for r in process["regions"]]
    if any(r["address"]<K.TIB+PAGE and K.TIB<r["address"]+r["size"] for r in regions):
        raise ValueError("TIB overlaps guest memory.")
    regions.append({"address":K.TIB,"size":PAGE,"permissions":R|W,"name":"tib"})
    tib=bytearray(PAGE)
    for offset,value in ((0,0xFFFFFFFF),(4,K.STACK+K.STACK_SIZE),(8,K.STACK),(0x18,K.TIB)):
        struct.pack_into("<I",tib,offset,value)
    return {**process,"regions":regions,"tib":K.TIB,"thread_image":bytes(tib)}


def with_crt(process):
    """One owned CRT data page; never alias host pointers or game storage."""
    if "tib" not in process or "crt" in process:raise ValueError("CRT fixture requires one existing thread and no CRT page.")
    address=0x02003000
    if any(r["address"]<address+PAGE and address<r["address"]+r["size"] for r in process["regions"]):
        raise ValueError("CRT data overlaps guest memory.")
    return {**process,"crt":address,"crt_image":bytes(PAGE),
            "regions":[*process["regions"],{"address":address,"size":PAGE,"permissions":R|W,"name":"crt"}]}


def with_heap(process,*,size=8<<20):
    """Bounded backing for SH2's unchanged allocator; same guest HEAP_LO."""
    if type(size)is not int or size not in(8<<20,16<<20,256<<20):raise ValueError("Unsupported bounded heap size.")
    address=0x10000000
    if "heap" in process or "crt" not in process:raise ValueError("Heap requires the existing CRT/thread layout.")
    if any(r["address"]<address+size and address<r["address"]+r["size"] for r in process["regions"]):raise ValueError("Heap overlap.")
    return {**process,"heap":address,"heap_size":size,
        "regions":[*process["regions"],{"address":address,"size":size,"permissions":R|W,"name":"heap"}]}


def region_offset(process,address):
    if process.get("heap")==address:return process["size"]+K.STACK_SIZE+len(process.get("thread_image",b""))+len(process.get("crt_image",b""))
    if process.get("crt")==address:return process["size"]+K.STACK_SIZE+len(process.get("thread_image",b""))
    if process.get("tib")==address:return process["size"]+K.STACK_SIZE
    return process["size"] if address==K.STACK else address-process["base"]


def memory_offset(process,address,size=4,permission=R):
    if not accessible(process["regions"],address,size,permission):raise ValueError("Guest access outside mapped permission.")
    if process.get("heap") is not None and process["heap"]<=address<process["heap"]+process["heap_size"]:
        return region_offset(process,process["heap"])+address-process["heap"]
    if process.get("crt") is not None and process["crt"]<=address<process["crt"]+PAGE:
        return region_offset(process,process["crt"])+address-process["crt"]
    if process.get("tib") is not None and process["tib"]<=address<process["tib"]+PAGE:
        return process["size"]+K.STACK_SIZE+address-process["tib"]
    return address-process["base"] if address<K.STACK else process["size"]+address-K.STACK


def read32(process,memory,address):return struct.unpack_from("<I",memory,memory_offset(process,address))[0]


def write32(process,memory,address,value):
    struct.pack_into("<I",memory,memory_offset(process,address,4,W),value&0xFFFFFFFF)


def initialize(process,regs,stack,imports):
    if len(regs)!=8 or len(stack)!=K.STACK_SIZE:raise ValueError("Invalid initialized process state.")
    esp=regs[4]
    if not accessible(process["regions"],esp,4,W) or not K.STACK+48<=esp<K.STACK+K.STACK_SIZE:
        raise ValueError("Invalid guest stack pointer.")
    memory=bytearray(process["image"]+stack+process.get("thread_image",b"")+process.get("crt_image",b"")+bytes(process.get("heap_size",0)))
    for imp in imports.values():
        # Loader binding temporarily precedes final page permissions.
        slot=int(imp["iat"],16)
        if not accessible(process["regions"],slot,4,R):raise ValueError("IAT outside image.")
        struct.pack_into("<I",memory,slot-process["base"],int(imp["token"],16))
    write32(process,memory,esp,K.RETURN)
    return bytes(memory)


def write_config(process,destination,*,imports=None):
    imports=K.IMPORTS if imports is None else imports
    lines=["#define PROCESS_IMAGE_BASE 0x%xu"%process["base"],
           "#define PROCESS_IMAGE_SIZE 0x%xu"%process["size"],
           "#define PROCESS_STACK 0x%xu"%K.STACK,"#define PROCESS_STACK_SIZE 0x%xu"%K.STACK_SIZE]
    if process.get("tib") is not None:
        lines.append("#define PROCESS_TIB 0x%xu"%process["tib"])
    if process.get("crt") is not None:
        lines.append("#define PROCESS_CRT 0x%xu"%process["crt"])
    if process.get("heap") is not None:
        lines.extend(("#define PROCESS_HEAP 0x%xu"%process["heap"],"#define PROCESS_HEAP_SIZE 0x%xu"%process["heap_size"]))
    rows=",\n".join("{0x%xu,0x%xu,%du}"%(r["address"],r["size"],r["permissions"]) for r in process["regions"])
    lines.append("#define PROCESS_RETURN 0x%xu"%K.RETURN)
    lines.append("static const struct { uint32_t va,size,permissions; } process_regions[]={"+rows+"};")
    lines.append("static const uint32_t process_tokens[]={"+",".join(imp["token"]+"u" for imp in imports.values())+"};")
    lines.append("static const uint32_t process_call_returns[]={"+",".join("0x%xu"%(int(imp["site"],16)+6) for imp in imports.values())+"};")
    Path(destination,"process_config.h").write_text("\n".join(lines)+"\n")


def unicorn_process(process,vector,imports):
    """Shared independent original-x86 process setup; no generated semantics."""
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
    from unicorn import x86_const as X
    regs,flags,cw,memory=vector
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    if "cpu_model" in process:u.ctl_set_cpu_model(process["cpu_model"])
    if "osfxsr" in process and type(process["osfxsr"]) is not bool:raise ValueError("Invalid SSE OS state profile.")
    if process.get("osfxsr",False):
        u.reg_write(X.UC_X86_REG_CR4,u.reg_read(X.UC_X86_REG_CR4)|0x200)
    process["regions"][:]=[r for r in process["regions"] if not r.get("dynamic")]
    for region in process["regions"]:
        a,n=region["address"],region["size"]
        offset=region_offset(process,a)
        u.mem_map(a,n);u.mem_write(a,memory[offset:offset+n]);u.mem_protect(a,n,region["permissions"])
    pages={int(imp["token"],16)&~4095 for imp in imports.values()}
    for page in pages:u.mem_map(page,4096)
    for imp in imports.values():u.mem_write(int(imp["token"],16),bytes([0xC3]))
    for page in pages:u.mem_protect(page,4096,5)
    ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):u.reg_write(reg,value)
    # Unicorn starts at MXCSR 0; Windows processes start at the 0x1F80 default.
    u.reg_write(X.UC_X86_REG_EFLAGS,flags);u.reg_write(X.UC_X86_REG_FPCW,cw);u.reg_write(X.UC_X86_REG_MXCSR,0x1F80)
    u.reg_write(X.UC_X86_REG_FPSW,0);u.reg_write(X.UC_X86_REG_FPTAG,0xFFFF)
    if process.get("tib") is not None:
        # Unicorn's 32-bit FS uses a real segment descriptor. This oracle-only
        # GDT is not part of the guest TIB or a replacement for original code.
        gdt=0x03000000
        def descriptor(base,limit,access,flags):
            return struct.pack("<HHBBBB",limit&0xFFFF,base&0xFFFF,(base>>16)&255,access,
                               ((limit>>16)&15)|(flags<<4),(base>>24)&255)
        u.mem_map(gdt,PAGE)
        u.mem_write(gdt,bytes(8)+descriptor(0,0xFFFFF,0x9B,0xC)+
                    descriptor(0,0xFFFFF,0x93,0xC)+descriptor(process["tib"],PAGE-1,0x93,4))
        u.reg_write(X.UC_X86_REG_GDTR,(0,gdt,31,0))
        for segment in (X.UC_X86_REG_DS,X.UC_X86_REG_ES,X.UC_X86_REG_SS):u.reg_write(segment,0x10)
        u.reg_write(X.UC_X86_REG_FS,0x18)
        u.mem_protect(gdt,PAGE,R)
    return u,ids


def unicorn_snapshot(u,process,memory_length):
    final=bytearray(memory_length)
    for region in process["regions"]:
        if region.get("dynamic"):continue
        a,n=region["address"],region["size"];offset=region_offset(process,a)
        final[offset:offset+n]=u.mem_read(a,n)
    return bytes(final)
