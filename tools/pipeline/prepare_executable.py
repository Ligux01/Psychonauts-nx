#!/usr/bin/env python3
"""Prepare a private analysis XBE using SH2's architecture, without editing the PE."""
import argparse
import contextlib
import hashlib
import importlib
import json
from pathlib import Path
import struct
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.pipeline import inspect_pe as I
from tools.validation import validate_recomp as V


class PreparationError(ValueError):
    pass


def upstream():
    from tools.validation import validate_sh2_backend as S
    config,_ = S.load_backend()
    parser = importlib.import_module("_psychonauts_xboxrecomp.xbe_parser.xbe_parser")
    return config,parser


@contextlib.contextmanager
def parser_imports(parser):
    """Bridge upstream's absolute parser import without replacing project tools."""
    package = importlib.import_module("_psychonauts_xboxrecomp.xbe_parser")
    bindings={"tools.xbe_parser":package,"tools.xbe_parser.xbe_parser":parser}
    old={name:sys.modules.get(name) for name in bindings}
    sys.modules.update(bindings)
    try:
        yield
    finally:
        for name,value in old.items():
            if value is None: sys.modules.pop(name,None)
            else: sys.modules[name]=value


def configure(path):
    config,parser=upstream()
    with parser_imports(parser):
        config.configure_from_xbe(str(path))
    return config,parser.XBEParser(str(path)).parse()


def prepare_bytes(data):
    import pefile
    report=I.inspect_bytes(data)
    if report["status"]!="ok":
        raise PreparationError("Input must pass complete PE inspection.")
    pe=pefile.PE(data=data,fast_load=True)
    try:
        opt=pe.OPTIONAL_HEADER
        if pe.FILE_HEADER.Machine!=0x14C or opt.Magic!=0x10B:
            raise PreparationError("Only i386 PE32 is supported.")
        if opt.DATA_DIRECTORY[9].VirtualAddress or opt.DATA_DIRECTORY[9].Size:
            raise PreparationError("TLS adaptation is not implemented.")
        if min(s.VirtualAddress for s in pe.sections)<0x1000:
            raise PreparationError("XBE header would overlap a virtual section.")
        if any(not (s.Characteristics & 0x40000000) for s in pe.sections):
            raise PreparationError("Non-readable PE sections cannot be represented by this adapter.")
        base=opt.ImageBase
        if base+opt.SizeOfImage>0x100000000:
            raise PreparationError("Guest image overflows 32-bit addressing.")
        # A compact header, dynamically arranged so descriptors/names never overlap.
        cert,table=0x180,0x400
        names=table+56*len(pe.sections)
        name_data=b"".join(s.Name.rstrip(b"\0")+b"\0" for s in pe.sections)
        zero=(names+len(name_data)+15)&~15
        debug=zero+16
        if debug+len(b"Psychonauts.exe\0")>0x1000:
            raise PreparationError("Section metadata exceeds the available XBE header page.")
        _,P=upstream()
        out=bytearray(0x1000)
        out[:4]=P.XBE_MAGIC
        def put(off,fmt,*values):struct.pack_into("<"+fmt,out,off,*values)
        values=[base,0x1000,opt.SizeOfImage,0x178,pe.FILE_HEADER.TimeDateStamp,
                base+cert,len(pe.sections),base+table,0,
                (base+opt.AddressOfEntryPoint)^P.ENTRY_RETAIL_XOR,
                0,opt.SizeOfStackCommit,opt.SizeOfHeapReserve,opt.SizeOfHeapCommit,
                base,opt.SizeOfImage,0,pe.FILE_HEADER.TimeDateStamp,
                base+debug,base+debug,0,(base+zero)^P.THUNK_RETAIL_XOR]
        put(0x104,"I"*len(values),*values)
        put(cert,"III",0x1D0,pe.FILE_HEADER.TimeDateStamp,0)
        title="Psychonauts analysis".encode("utf-16-le")
        out[cert+12:cert+12+len(title)]=title
        out[names:names+len(name_data)]=name_data
        out[debug:debug+16]=b"Psychonauts.exe\0"
        sections=[]
        name_pos=names
        for index,s in enumerate(pe.sections):
            size=s.SizeOfRawData
            if size:
                offset=(len(out)+0x1FF)&~0x1FF
                out.extend(bytes(offset-len(out)))
                out.extend(data[s.PointerToRawData:s.PointerToRawData+size])
            else: offset=0
            span=max(s.Misc_VirtualSize,size)
            flags=P.SECTION_PRELOAD
            if s.Characteristics & 0x80000000:flags|=P.SECTION_WRITABLE
            if s.Characteristics & 0x20000000:flags|=P.SECTION_EXECUTABLE
            put(table+index*56,"IIIIIIIII",flags,base+s.VirtualAddress,span,
                offset,size,base+name_pos,0,base+zero,base+zero)
            name=s.Name.rstrip(b"\0").decode("ascii")
            sections.append({"name":name,"va":base+s.VirtualAddress,
                "pe_virtual_size":s.Misc_VirtualSize,"virtual_span":span,
                "raw_size":size,"pe_offset":s.PointerToRawData,"xbe_offset":offset,
                "pe_characteristics":s.Characteristics,"xbe_flags":flags,
                "zero_fill":max(0,span-size)})
            name_pos+=len(s.Name.rstrip(b"\0"))+1
        metadata={"schema_version":1,"input_sha1":report["hashes"]["sha1"],
            "input_sha256":report["hashes"]["sha256"],"image_base":base,
            "entry_va":base+opt.AddressOfEntryPoint,"image_size":opt.SizeOfImage,
            "sections":sections,"imports":report["imports"],
            "delay_imports":report["delay_imports"],"relocations":report["relocations"],
            "file_alignment":opt.FileAlignment,"section_alignment":opt.SectionAlignment,
            "purpose":"Analysis container only; original PE remains runtime data input."}
        return bytes(out),metadata
    finally: pe.close()


def verify_mapping(original,path,metadata):
    """Round-trip through the unmodified upstream parser and config mapper."""
    config,xbe=configure(path)
    if (xbe.header.base_address!=metadata["image_base"] or
        xbe.header.entry_point!=metadata["entry_va"] or
        xbe.header.image_size!=metadata["image_size"] or
        xbe.kernel_imports or xbe.tls is not None or
        len(xbe.sections)!=len(metadata["sections"])):
        raise PreparationError("Upstream XBE header/import verification failed.")
    for actual,expected in zip(xbe.sections,metadata["sections"]):
        for attr,key in [("name","name"),("virtual_addr","va"),("virtual_size","virtual_span"),
                         ("raw_addr","xbe_offset"),("raw_size","raw_size"),("flags","xbe_flags")]:
            if getattr(actual,attr)!=expected[key]:
                raise PreparationError("Upstream section metadata differs.")
        n=expected["raw_size"]
        source=original[expected["pe_offset"]:expected["pe_offset"]+n]
        wrapped=xbe.raw_data[actual.raw_addr:actual.raw_addr+n]
        if source!=wrapped:
            raise PreparationError("Section contents changed.")
        # Compare complete initialized bytes and zero-filled virtual tails.
        span=expected["virtual_span"]
        if hashlib.sha256(source+bytes(span-n)).digest()!=hashlib.sha256(wrapped+bytes(span-n)).digest():
            raise PreparationError("Virtual section image differs.")
        if n:
            for delta in (0,n-1):
                if config.va_to_file_offset(actual.virtual_addr+delta)!=actual.raw_addr+delta:
                    raise PreparationError("Upstream VA mapping differs.")
        if span>n and config.va_to_file_offset(actual.virtual_addr+n) is not None:
            raise PreparationError("Uninitialized data incorrectly maps to file bytes.")
    return xbe


def prepare_file(source,output):
    """Outputs are restricted to ignored build/generated roots, never game/references."""
    source,output=Path(source).resolve(),Path(output).resolve()
    allowed=[(V.ROOT/name).resolve() for name in ("build","generated")]
    if not any(output.is_relative_to(root) for root in allowed):
        raise PreparationError("Output must be inside this project's build/ or generated/.")
    sidecar=output.with_suffix(".json").resolve()
    if not source.is_relative_to(V.ROOT.resolve()):
        raise PreparationError("Input must be inside this working directory.")
    if not any(sidecar.is_relative_to(root) for root in allowed):
        raise PreparationError("Metadata output escapes the ignored roots.")
    if source==output or source==sidecar:
        raise PreparationError("Output must not replace the input.")
    data=source.read_bytes()
    wrapped,metadata=prepare_bytes(data)
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_bytes(wrapped)
    verify_mapping(data,output,metadata)
    if source.read_bytes()!=data:
        raise PreparationError("Input changed during preparation.")
    metadata["xbe_sha256"]=hashlib.sha256(wrapped).hexdigest()
    metadata["verified_by_upstream_parser"]=True
    output.with_suffix(".json").write_text(json.dumps(metadata,indent=2)+"\n")
    return metadata


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("executable",type=Path)
    p.add_argument("--output",type=Path,default=V.ROOT/"build/game-code/prepared/Psychonauts.xbe")
    args=p.parse_args()
    try:
        m=prepare_file(args.executable,args.output)
    except Exception:
        print("Preparation failed; no mapping has been certified.",file=sys.stderr)
        return 1
    print(json.dumps({"sections":len(m["sections"]),"entry_va":m["entry_va"],
                      "verified":m["verified_by_upstream_parser"]}))
    return 0


if __name__=="__main__":sys.exit(main())
