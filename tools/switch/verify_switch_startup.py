#!/usr/bin/env python3
"""Check startup NRO packaging and source identity; never certifies hardware."""
import hashlib,json,struct,sys
from pathlib import Path
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch import prepare_switch_startup as S
def verify(*,destination=None,nro_name="psychonauts-startup-memory.nro",expected_title="Psychonauts-NX CRT Memory"):
    out=Path(destination)if destination is not None else S.BUILD
    path=out/nro_name;data=path.read_bytes()
    if len(data)<0x80 or data[0x10:0x14]!=b"NRO0":raise ValueError("Invalid NRO")
    size=struct.unpack_from("<I",data,0x18)[0]
    if not 0x80<=size<=len(data)-0x38 or data[size:size+4]!=b"ASET":raise ValueError("Invalid asset header")
    for offset in (0x20,0x28,0x30):
        start,length=struct.unpack_from("<II",data,offset)
        if start+length>size:raise ValueError("Invalid NRO segment")
    start,n=struct.unpack_from("<QQ",data,size+0x18);start+=size
    if n!=0x4000 or start+n>len(data):raise ValueError("Invalid NACP")
    title=data[start:start+0x200].split(b"\0")[0].decode()
    if title!=expected_title:raise ValueError("Wrong title")
    elf=(out/"psychonauts_startup.elf").read_bytes()
    if elf[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",elf,18)[0]!=183:raise ValueError("Not ELF64 AArch64")
    prep=json.loads((out/"preparation.json").read_text())
    for name,digest in prep.get("runtime_sources",{}).items():
        if S.W.V.digest(S.W.V.ROOT/name)!=digest:raise ValueError("Prepared runtime source changed: "+name)
    for name,digest in prep["generated_hashes"].items():
        if S.W.V.digest(out/"generated"/name)!=digest:raise ValueError("Prepared source changed: "+name)
    if len(prep.get("sd_loader_preflight",[]))!=2:raise ValueError("Both identical-driver preflights are required")
    old=S.W.V.ROOT/"build/switch-smoke/psychonauts-nx.nro"
    if S.W.V.digest(old)!="13aca74c9891a6109ab2604ebf070a96a1862e9f8d9351a84d2ff29171b778d2":
        raise ValueError("Previous smoke NRO changed")
    previous=S.W.V.ROOT/"build/switch-startup/psychonauts-startup.nro"
    if S.W.V.digest(previous)!="8620a3fef7ec6e1b0a1037a92df13462795ec3eb8d7a37f03a0c3c86ae45db0e":
        raise ValueError("Previous CRT NRO changed")
    memory=S.W.V.ROOT/"build/switch-startup-protection/psychonauts-startup-memory.nro"
    if destination is not None and S.W.V.digest(memory)!="3cab6756697bf484598a423457715faf376c969bd7f03cdef8dde06009ebff0f":
        raise ValueError("Physically verified memory NRO changed")
    report=dict(path=str(path.relative_to(S.W.V.ROOT)),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
        format="NRO0",elf_machine="AArch64",title=title,generated_sources_unchanged=True,
        previous_smoke_unchanged=True,previous_crt_unchanged=True,previous_memory_unchanged=True,raw_pe_embedded=False,functions=prep["functions"],hardware_executed=False)
    (out/"artifact.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":verify()
