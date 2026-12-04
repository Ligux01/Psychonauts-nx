"""Native-only frontier discovery; no claim of differential verification."""
if __name__!='__main__':raise ImportError('Run this script directly; importing it would start a game run.')
import json,os,time,hashlib,sys
STEPS=int(sys.argv[1])if len(sys.argv)>1 else 6;BATCH=int(sys.argv[2])if len(sys.argv)>2 else 8
from pathlib import Path
from inspect import signature
from tools.contracts.startup_fixture import get,fingerprint
from tools.pipeline.automatic_startup import prepare
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.contracts import guest_process as P;from tools.pipeline import engine_feedback as E
from tools.pipeline.arm64_audit import binary_name
from tools.graphics.window_host import WindowHost
from tools.contracts.userdata_contract import new_namespace
from tools.graphics.d3d9_device import METHODS
def target_function_pointer(t,ins,n,target,report):
 i=next((i for seq in ins.values()for i in seq if i.address==target),None)
 if i is None or i.mnemonic!='call' or i.operands[0].type not in(1,3):return False
 regs=dict(zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),n['registers']));op=i.operands[0]
 if op.type==1:
  if i.reg_name(op.reg) not in regs:return False
  value=regs[i.reg_name(op.reg)]
 else:
  if op.mem.index or op.mem.segment or (op.mem.base and i.reg_name(op.mem.base) not in regs):return False
  cell=((regs[i.reg_name(op.mem.base)] if op.mem.base else 0)+op.mem.disp)&0xffffffff
  if not P.accessible(t.process()['regions'],cell,4,1):return False
  value=P.read32(t.process(),n['memory'],cell)
 if not 0x401000<=value<0x6f0000:return False
 report['function_pointer_site']=hex(target);report['function_pointer_target']=value;return True
profile=json.load(open('manifests/profiles/engine_frame_profile.json'));catalog=json.load(open('build/game-code/whole-game/discovery.json'));start=time.monotonic()
with WindowHost()as host:
 for step in range(STEPS):
  out=Path('build/fixtures/phase54/pilot')/time.strftime('%H%M%S');out.mkdir(parents=True,exist_ok=True)
  b=dict(profile['budgets'],timing_profile=profile['timing_profile'],continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,extra_roots=tuple(int(a,0)for a in profile['extra_roots']),indirect_edges=profile['indirect_edges'])
  for k in signature(prepare).parameters:
   if k in profile and k not in b:b[k]=profile[k]
  t,plan,path,code,ins=get(1648,b);t.config();W.build(M.load(path),plan['group'],target='native');case=t.make_case(0);case['volume_geometry']=t.volume_geometry;v=t.make_vector(case,0)
  first_event=len(host.events)
  n=W.S.native(path.parent/binary_name('O0','native'),v,W.K.CRT_HANDOFF,timeout=t.NATIVE_TIMEOUT,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),env=dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(new_namespace())))
  (out/'host.json').write_text(json.dumps(dict(provider_pid=host.process.pid,events=host.events[first_event:],error=host.error),indent=2)+'\n')
  if 'error'in n and n.get('exit_code')==92:
   import struct,subprocess
   regs,flags,cw,memory=v;stream=Path('build/fixtures/phase54/fault-input.bin').resolve()
   stream.write_bytes(struct.pack('<11I',*regs,flags,cw,W.K.CRT_HANDOFF)+struct.pack('<'+'I'*len(t.services(case,0)),*t.services(case,0))+memory)
   out_gdb=subprocess.run(['gdb','-batch','-nx','-ex','run < '+str(stream)+' > /dev/null','-ex','bt 14','-ex','info registers rip',str(path.parent/binary_name('O0','native'))],capture_output=True,text=True,timeout=200,env=dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(new_namespace())))
   print(out_gdb.stdout[-2600:],flush=True);stream.unlink()
  if 'error'in n:print(n.get('stderr'),flush=True);raise ValueError(n)
  if os.environ.get('PSYCHONAUTS_TRIG_DISCOVERY_BUILD')=='1':
   # Throwaway run: its only product is the input list. No admission, no evidence.
   import subprocess
   sink=Path(os.environ['PSYCHONAUTS_TRIG_DISCOVERY_FILE']);words=sorted(set(sink.read_text().split()))
   def admissible(word):
    bits=int(word,16);exponent=(bits>>52)&2047
    return exponent not in(0,2047) or not bits&((1<<63)-1)
   usable=[w for w in words if admissible(w)];print(json.dumps(dict(trig_discovered=len(words),usable=len(usable))),flush=True)
   for k in('PSYCHONAUTS_TRIG_DISCOVERY_BUILD','PSYCHONAUTS_TRIG_DISCOVERY_FILE'):os.environ.pop(k)
   if not usable:raise ValueError('discovery run logged no admissible inputs')
   batch=Path('build/fixtures/phase54/trig-batch.txt').resolve();batch.write_text('\n'.join(usable)+'\n')
   subprocess.run([sys.executable,'tools/windows/capture_crt_trig_extra.py',str(Path('build/fixtures/phase54/trig-extra').resolve()),'@'+str(batch)],check=True,timeout=280)
   sys.stdout.flush();os.execv(sys.executable,[sys.executable,'-X','faulthandler']+sys.argv)
  reason,target,sp=n['extra'][375:378]
  if sp!=n['registers'][4]:raise ValueError('Unverified stop-wire layout')
  counts=n['extra'][t.trace_offset-9:t.trace_offset-9+2*len(t.addresses)]
  report=dict(bytes_used=sum(len(x)for x in code.values()),instructions_used=sum(len(x)for x in ins.values()),status='native-only; awaiting original-x86 comparison',compiled=len(code),starts=sum(bool(x)for x in counts[::2]),rets=sum(bool(x)for x in counts[1::2]),reason=reason,target=hex(target),sp=hex(sp),seconds=time.monotonic()-start)
  report.update(binary_sha256=hashlib.sha256((path.parent/binary_name('O0','native')).read_bytes()).hexdigest(),source_fingerprint=fingerprint(1648,b,W.R.verify_input()))
  if 0x4caef0 not in t.addresses:raise ValueError('Camera missing from execution trace')
  camera=t.addresses.index(0x4caef0)*2
  report.update(camera_starts=counts[camera],camera_rets=counts[camera+1],entered_new_roots=[hex(a) for a,c in zip(t.addresses,counts[::2]) if c and False],returned_new_roots=[hex(a) for a,c in zip(t.addresses,counts[1::2]) if c and False],registers=dict(zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),map(hex,n['registers']))))
  report['raw_stack_words']=[hex(P.read32(t.process(),n['memory'],sp+4*j)) for j in range(17) if P.accessible(t.process()['regions'],sp+4*j,4,1)]
  additions=[];again=False
  if reason==9 and target in t.deferred_targets:
   ret=P.read32(t.process(),n['memory'],sp);sites=[i for seq in ins.values()for i in seq if i.address+i.size==ret and i.mnemonic=='call'and i.operands[0].type==2 and i.operands[0].imm==target]
   if len(sites)!=1:raise ValueError('Native frontier lacks unique original direct-call proof')
   report.update(site=hex(sites[0].address),return_address=hex(ret));additions=E.direct_admission_batch(target,catalog,{a:(len(body),len(ins[a]))for a,body in code.items()},b,len(profile['extra_roots']),BATCH)
  elif reason==8:
   meta=next((dict(value,name=name)for name,value in t.imports.items()if int(value['token'],0)==target),{})
   if meta.get('name')=='D3DXMatrixInverse':
    src=P.read32(t.process(),n['memory'],sp+12);report['inverse_input_u32']=['%08x'%P.read32(t.process(),n['memory'],src+4*j) for j in range(16)];report['inverse_arguments']=[hex(P.read32(t.process(),n['memory'],sp+4*j)) for j in range(4)]
   if meta.get('name')=='D3DXGetShaderConstantTable':
    base=P.read32(t.process(),n['memory'],sp+4);report['ctab_words']=[hex(P.read32(t.process(),n['memory'],base+4*j)) for j in range(16)];report['native_stderr']=n.get('stderr','')[-200:]
   report.update(import_meta=meta,return_address=hex(P.read32(t.process(),n['memory'],sp)),stack_words=[hex(P.read32(t.process(),n['memory'],sp+4*j))for j in range(17)])
  elif reason==9 and target_function_pointer(t,ins,n,target,report):
   value=report['function_pointer_target'];site=hex(target)
   if site not in profile.setdefault('function_pointer_sites',[]):profile['function_pointer_sites'].append(site);again=True
   if value not in code:
    profile.setdefault('function_pointer_targets',[]).append(hex(value));again=True
    additions=E.direct_admission_batch(value,catalog,{a:(len(body),len(ins[a]))for a,body in code.items()},b,len(profile['extra_roots']),BATCH)
    if not additions:report['function_pointer_admission']='refused'
   elif site not in t.function_pointer_sites:pass
   else:raise ValueError('Admitted function pointer target refused at '+site)
  elif reason==9:
   i=next((i for seq in ins.values()for i in seq if i.address==target),None)
   if i and i.mnemonic=='call'and i.operands[0].type==1:
    regs=dict(zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),n['registers']));token=regs[i.reg_name(i.operands[0].reg)];report['token']=hex(token)
    if token&0xffff0000==0xfd180000:
     meta=METHODS[(token&65535)//4];report.update(method=meta['name'],arguments=[hex(P.read32(t.process(),n['memory'],sp+4*j))for j in range(meta['arity'])])
     if meta['name']=='Reset':
      chain=[];frame=n['registers'][5]
      for j in range(12):
       if not P.accessible(t.process()['regions'],frame,8,1):break
       up=P.read32(t.process(),n['memory'],frame);chain.append(hex(P.read32(t.process(),n['memory'],frame+4)))
       if up<=frame:break
       frame=up
      report['frame_chain']=chain;ebp=n['registers'][5]
      report['fatal_locals']={k:hex(P.read32(t.process(),n['memory'],ebp+v)) for k,v in dict(arg1=8,arg2=12,arg3=16,local_4=-4,local_108c=-0x108c).items()}
     if meta['name'] in('CreateVertexShader','CreatePixelShader'):
      import collections
      base=P.read32(t.process(),n['memory'],sp+4);words=[];j=0
      while j<16384:
       w=P.read32(t.process(),n['memory'],base+4*j);words.append(w);j+=1
       if w==0xffff:break
      ops=collections.Counter();k=1
      while k<len(words)-1:
       w=words[k];op=w&0xffff
       if op==0xfffe:k+=1+((w>>16)&0x7fff);ops['comment']+=1;continue
       if op==0xffff:break
       ops[op]+=1;k+=1+((w>>24)&15)
      report['shader']=dict(version=hex(words[0]),dwords=len(words),opcodes={str(a):b for a,b in sorted(ops.items(),key=lambda x:str(x[0]))})
      report['shader_words']=[hex(w) for w in words[:16384]]
     if meta['name']=='CreateVertexDeclaration':
      base=P.read32(t.process(),n['memory'],sp+4);rows=[]
      for j in range(65):
       a,b=P.read32(t.process(),n['memory'],base+8*j),P.read32(t.process(),n['memory'],base+8*j+4);rows.append(dict(stream=a&65535,offset=a>>16,type=b&255,method=(b>>8)&255,usage=(b>>16)&255,index=b>>24))
       if rows[-1]['stream']==255:break
      report['declaration']=rows
  (out/'report.json').write_text(json.dumps(report,indent=2)+'\n');(out/'profile.json').write_text(json.dumps(profile,indent=2)+'\n');print(json.dumps(report),flush=True)
  if reason==8 and meta.get('name')in('_CIsin','_CIcos'):
   rounds=int(os.environ.get('PSYCHONAUTS_TRIG_ROUNDS','0'))
   if rounds>=40:print(json.dumps(dict(trig_round_limit=rounds)),flush=True);break
   sink=Path('build/fixtures/phase54/trig-discovery.txt').resolve();sink.write_text('')
   os.environ.update(PSYCHONAUTS_TRIG_DISCOVERY_BUILD='1',PSYCHONAUTS_TRIG_DISCOVERY_FILE=str(sink),PSYCHONAUTS_TRIG_ROUNDS=str(rounds+1))
   sys.stdout.flush();os.execv(sys.executable,[sys.executable,'-X','faulthandler']+sys.argv)
  if reason==8 and meta.get('name')=='_CIatan2':
   import subprocess
   if report['return_address']!='0x42e271':raise ValueError('new atan2 caller '+report['return_address'])
   pair='%08x:%08x'%(P.read32(t.process(),n['memory'],sp+28),P.read32(t.process(),n['memory'],sp+32))
   mpath=Path('manifests/windows/crt_atan2_windows_reference.json');rows=json.loads(mpath.read_text())['rows']if mpath.exists()else[]
   known=['%s:%s'%(r['y'],r['x'])for r in rows]
   if pair in known:raise ValueError('admitted atan2 refused '+pair)
   subprocess.run([sys.executable,'tools/windows/capture_crt_atan2.py',str(Path('build/fixtures/phase54/atan2').resolve()),*known,pair],check=True)
   rows=json.loads(mpath.read_text())['rows'];r=rows[-1];import math,struct
   y,x=(struct.unpack('<f',bytes.fromhex(r[k])[::-1])[0] for k in 'yx')
   from tools.contracts.crt_atan2_contract import result_double_bits
   got=struct.unpack('<Q',struct.pack('<d',math.atan2(y,x)))[0]
   # Reload the admitted set in the next step's fresh build by restarting.
   if result_double_bits(r)!=got:raise ValueError('libm atan2 differs from VC90 for '+pair+' %016x'%got)
   print(json.dumps(dict(atan2_admitted=pair)),flush=True)
   sys.stdout.flush();os.execv(sys.executable,[sys.executable,'-X','faulthandler']+sys.argv)
  if (not additions and not again) or step == STEPS-1:break
  profile['extra_roots']+=list(map(hex,additions))
  Path('manifests/profiles/engine_frame_profile.json').write_text(json.dumps(profile,indent=2)+'\n')
