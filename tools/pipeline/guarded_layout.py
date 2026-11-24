"""Explicit, hash-pinned opaque islands. This does not certify dead bytes as code."""
import hashlib

def verify(raw,entry,request,*,exception_entries=()):
 import capstone as C
 if not isinstance(request,dict)or set(request)!={'size','sha256','spans'}:raise ValueError('Guarded layout schema')
 if type(entry)is not int or not 0<entry<0x100000000 or type(request['size'])is not int or not 0<len(raw)<=65536 or request['size']!=len(raw)or entry+len(raw)>0x100000000:raise ValueError('Guarded layout size')
 if request['sha256']!=hashlib.sha256(raw).hexdigest():raise ValueError('Guarded layout identity')
 md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True;ins=list(md.disasm(raw,entry));end=entry+len(raw)
 if not ins or sum(i.size for i in ins)!=len(raw):raise ValueError('Guarded layout incomplete decode')
 by={i.address:i for i in ins};spans=request['spans']
 if not isinstance(spans,list)or not 1<=len(spans)<=4:raise ValueError('Guarded layout spans')
 guards=set();last=entry
 for span in spans:
  if not isinstance(span,list)or len(span)!=2 or any(type(v)is not int for v in span):raise ValueError('Guarded layout span schema')
  lo,hi=span
  if not last<=lo<hi<=end or lo==entry or lo not in by or(hi!=end and hi not in by):raise ValueError('Guarded layout span boundary/overlap')
  guards.update(a for a in by if lo<=a<hi);last=hi
 if not guards or sum(by[a].size for a in guards)>4096:raise ValueError('Guarded layout quarantine budget')
 nexts={}
 for i in ins:
  nxt=[]
  if i.mnemonic in ('int3','ud2','hlt','iret','iretd'):raise ValueError('Guarded layout trap/privileged instruction')
  if i.group(C.CS_GRP_CALL)and i.operands[0].type==C.x86.X86_OP_IMM and entry<=i.operands[0].imm<end:raise ValueError('Guarded layout internal CALL entry')
  if i.group(C.CS_GRP_JUMP):
   if i.operands[0].type!=C.x86.X86_OP_IMM or i.operands[0].imm not in by:raise ValueError('Guarded layout unresolved jump/boundary')
   nxt.append(i.operands[0].imm)
  if not i.group(C.CS_GRP_RET)and i.mnemonic!='jmp':
   if i.address+i.size not in by:raise ValueError('Guarded layout escaping fallthrough')
   nxt.append(i.address+i.size)
  nexts[i.address]=nxt
 reached=set();todo=[entry,*exception_entries]
 while todo:
  a=todo.pop()
  if a in reached:continue
  if a not in by:raise ValueError('Guarded layout invalid entry')
  if a in guards:raise ValueError('Guarded layout reachable quarantine')
  reached.add(a);todo.extend(nexts[a])
 if set(by)-reached!=guards:raise ValueError('Guarded layout incomplete/excess quarantine')
 return sorted(guards)

def require_runtime_guards(catalog,adapter):
 expected={a for row in catalog['functions']for a in row.get('guarded_instructions',[])}
 actual={a for a,kind in getattr(adapter,'instruction_stops',{}).items()if kind=='quarantined_layout'}
 if actual!=expected:raise ValueError('Compiled quarantine guards differ from verified catalogue')
