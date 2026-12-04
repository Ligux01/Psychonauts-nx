"""Offline static graphics metadata; candidates are never runtime observations."""
import csv,hashlib,json,re,struct
from tools.validation import validate_real_function as R;from tools.validation import validate_recomp as V

def audit():
    import pefile,capstone
    data=R.verify_input();pe=pefile.PE(data=data);base=pe.OPTIONAL_HEADER.ImageBase
    out=dict(executable_sha256=hashlib.sha256(data).hexdigest(),runtime_observed=False,imports={},strings=[],version_token_candidates=[],literal_dynamic_resolution=[],declaration_callers=[])
    imports={i.address:i.name.decode() for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        name=d.dll.decode()
        if name.lower().startswith(('d3d','d3dx')):out['imports'][name]=[i.name.decode() if i.name else '#'+str(i.ordinal) for i in d.imports]
    names={};versions={0xfffe0101:'vs_1_1',0xffff0101:'ps_1_1',0xffff0102:'ps_1_2',0xffff0103:'ps_1_3',0xffff0104:'ps_1_4',0xfffe0200:'vs_2_0',0xffff0200:'ps_2_0',0xfffe0300:'vs_3_0',0xffff0300:'ps_3_0'}
    for section in pe.sections:
        raw=section.get_data();start=base+section.VirtualAddress;label=section.Name.rstrip(b'\0').decode(errors='replace')
        for match in re.finditer(rb'[\x20-\x7e]{4,}\x00',raw):
            value=match.group()[:-1].decode()
            if re.fullmatch(r'(?:[pv]s_[123]_[0-4]|(?:Direct3D|D3DX)[A-Za-z0-9_]+|(?:d3d9|d3dx9_[0-9]+)\.dll)',value,re.I):
                address=start+match.start();names[address]=value;out['strings'].append(dict(address=hex(address),value=value,section=label))
        for i in range(0,len(raw)-3,4):
            token=struct.unpack_from('<I',raw,i)[0]
            if token in versions:out['version_token_candidates'].append(dict(address=hex(start+i),profile=versions[token],section=label,executable=bool(section.Characteristics&0x20000000),warning='untyped DWORD match; not proven shader bytecode'))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
    with (R.DECOMP/'engine/functions.csv').open() as f:
        for row in csv.DictReader(f):
            a=int(row['address'],16);size=int(row['size'])
            if not 0<size<65536:continue
            raw=pe.get_data(a-base,size)
            if not any(struct.pack('<I',x) in raw for x in names) and not a<=0x67c45c<a+size:continue
            ins=list(md.disasm(raw,a))
            for k,i in enumerate(ins):
                if i.mnemonic=='call' and len(i.operands)==1 and i.operands[0].type==capstone.x86.X86_OP_MEM:
                    op=i.operands[0].mem
                    if not op.base and not op.index and imports.get(op.disp)=='GetProcAddress':
                        # Report only literal push candidates in this preceding window;
                        # no claim of a complete argument/control-flow proof.
                        for p in ins[max(0,k-8):k]:
                            if p.mnemonic=='push' and p.operands[0].type==capstone.x86.X86_OP_IMM and p.operands[0].imm in names:
                                out['literal_dynamic_resolution'].append(dict(call=hex(i.address),push=hex(p.address),symbol=names[p.operands[0].imm],classification='static argument candidate'))
            if a<=0x67c45c<a+size:
                out['declaration_callers'].append(dict(start=hex(a),size=size,sha256=hashlib.sha256(raw).hexdigest(),call='0x67c45c',method='IDirect3DDevice9::CreateVertexDeclaration',slot=86,classification='static typed call; not reached'))
    pe.close();dest=V.ROOT/'build/fixtures/phase23';dest.mkdir(exist_ok=True);(dest/'graphics-audit.json').write_text(json.dumps(out,indent=2)+'\n');return out
if __name__=='__main__':
    r=audit();print(json.dumps({k:v for k,v in r.items() if k!='version_token_candidates'},indent=2));print('Untyped version DWORD candidates:',len(r['version_token_candidates']))
