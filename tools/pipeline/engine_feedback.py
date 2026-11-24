"""Compact original-x86 feedback and automatic proven worklist continuation."""
import copy,hashlib,json,os,struct,time
from pathlib import Path
from tools.validation import validate_recomp as V;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.contracts import guest_process as P
from tools.contracts.startup_fixture import get,fingerprint
from tools.graphics.window_host import WindowHost
from tools.pipeline.arm64_audit import target_settings,binary_name

def direct_admission_batch(target,catalog,known,budgets,extra_count,limit=1):
 """Static verified direct closure only; execution and ABI proof remain separate.

 The existing discovery pass independently rechecks every admitted range. This
 batches preparation, not execution, and never admits an unknown indirect edge.
 """
 if type(limit)is not int or not 1<=limit<=32:raise ValueError('invalid direct admission batch')
 rows={r['address']:r for r in catalog['functions']};pending=[target];seen=set(known);result=[]
 used_bytes=sum(v[0]for v in known.values());used_instructions=sum(v[1]for v in known.values())
 while pending and len(result)<limit:
  a=pending.pop(0)
  if a in seen:continue
  seen.add(a);row=rows.get(a)
  if row is None:
   # A verified direct CALL from admitted code is the provenance a gap-only
   # catalog row lacked; the worklist still revalidates the boundary and budgets.
   if a==target and any(r['address']==a and((r['category']=='uncertain_entry' and r['reason'].startswith('gap-only'))or(r['category']=='invalid_boundary' and r['reason'].startswith('unreachable/embedded')))for r in catalog.get('rejected',())) and len(known)+len(result)<budgets['max_functions']:result.append(a)
   continue
  if len(known)+len(result)>=budgets['max_functions']or extra_count+len(result)>=(4096 if budgets.get('expanded_startup')is True else 256):break
  if used_bytes+row['size']>budgets['max_bytes']or used_instructions+row['instructions']>budgets['max_instructions']:continue
  result.append(a);used_bytes+=row['size'];used_instructions+=row['instructions']
  pending.extend(c['target']for c in row['calls'])
  if row.get('tail_target')is not None:pending.append(row['tail_target'])
 return result

def userdata_files(root):
 return {str(p.relative_to(root)):dict(size=p.stat().st_size,sha256=V.digest(p))for p in sorted(root.iterdir())if p.name!=".nx-owner"and p.is_file()and not p.is_symlink()}

def run(out,catalog,*,advance=False,validate=False,profile=None):
 profile_path=Path(profile)if profile else V.ROOT/'manifests/profiles/engine_directory_profile.json';profile=json.loads(profile_path.read_text());extra=[int(a,0)for a in profile['extra_roots']];edges=copy.deepcopy(profile['indirect_edges']);admitted={r['address']for r in catalog['functions']};steps=[];start=time.monotonic()
 with WindowHost()as host:
  for attempt in range(128 if advance else 1):
   if profile.get('userdata_services'):
    from tools.contracts.userdata_contract import new_namespace
    userdata=new_namespace();os.environ['PSYCHONAUTS_USERDATA_ROOT']=str(userdata)

   budgets=dict(profile['budgets'],timing_profile=profile.get('timing_profile','standard'),continue_crt=True,steam_profile='client-unavailable',window_profile='creation-v1',advance_mul=True,engine_services=True,directory_services=True,extra_roots=tuple(extra),indirect_edges=edges)
   if profile.get('userdata_services'):budgets['userdata_services']=True
   if profile.get('d3d9_shader_profile'):budgets['d3d9_shader_profile']=profile['d3d9_shader_profile']
   if profile.get('crt_trig_services'):budgets['crt_trig_services']=True
   if profile.get('crt_pow_hemisphere'):budgets['crt_pow_hemisphere']=True
   if profile.get('d3d9_buffers'):budgets['d3d9_buffers']=True
   if profile.get('expanded_startup'):budgets['expanded_startup']=True
   if profile.get('d3d9_cubes'):budgets['d3d9_cubes']=True
   if profile.get('crt_exp_services'):budgets['crt_exp_services']=True
   if profile.get('d3dx_filter_services'):budgets['d3dx_filter_services']=True
   if profile.get('d3dx_projection_services'):budgets['d3dx_projection_services']=True
   if profile.get('d3dx_inverse_services'):budgets['d3dx_inverse_services']=True
   if profile.get('d3dx_rotation_services'):budgets['d3dx_rotation_services']=True
   if profile.get('d3dx_vector_services'):budgets['d3dx_vector_services']=True
   if profile.get('function_pointer_sites'):budgets.update(function_pointer_sites=tuple(profile['function_pointer_sites']),function_pointer_targets=tuple(profile.get('function_pointer_targets',())))
   if profile.get('managed_texture_formats'):budgets['managed_texture_formats']=profile['managed_texture_formats']
   if profile.get('guarded_layouts'):budgets['guarded_layouts']=profile['guarded_layouts']
   if profile.get('d3d9_managed_textures'):budgets['d3d9_managed_textures']=True
   if profile.get('d3d9_gamma'):budgets['d3d9_gamma']=True
   if profile.get('crt_pow_services'):budgets['crt_pow_services']=True
   if profile.get('d3d9_textures'):budgets['d3d9_textures']=True
   if profile.get('d3d9_queries'):budgets['d3d9_queries']=True
   if profile.get('d3d9_device'):budgets['d3d9_device']=True
   if profile.get('d3d9_caps'):budgets['d3d9_caps']=True
   if profile.get('d3d9_identity'):budgets['d3d9_identity']=True
   if profile.get('d3d9_services'):budgets['d3d9_services']=True
   if profile.get('crt_config_services'):budgets['crt_config_services']=True
   if profile.get('dxdiag_profile'):budgets['dxdiag_profile']=profile['dxdiag_profile']
   if profile.get('com_services'):budgets['com_services']=True
   if profile.get('dinput_services'):budgets['dinput_services']=True
   if profile.get('tls_services'):budgets['tls_services']=True
   if profile.get('path_services'):budgets['path_services']=True
   if 'guest_ui_language'in profile:budgets['guest_ui_language']=profile['guest_ui_language']
   if 'guest_keyboard_layout'in profile:budgets['guest_keyboard_layout']=profile['guest_keyboard_layout']
   t,plan,path,code,ins=get(1648,budgets);t.config();case=t.make_case(0);vector=t.make_vector(case,0)
   o=t.oracle(code,ins,vector,case,0)
   if 'error'in o:raise ValueError('Original execution failed: '+str(o.get('details',o)))
   summary=copy.deepcopy(t.execution_summary);block=summary.get('blocker',{})
   # Only typed path arguments are decoded; no arbitrary pointers or code bytes.
   if block.get('name')in('GetFileAttributesA','CreateFileA','FindFirstFileA','_splitpath','fopen')and block.get('arguments'):
    try:
     address=int(block['arguments'][0],0);offset=P.memory_offset(t.process(),address)
     raw=o['memory'][offset:offset+260];end=raw.find(b'\0')
     if end>=0 and all(32<=v<128 for v in raw[:end]):block['path_argument']=raw[:end].decode('ascii')
    except (ValueError,KeyError):pass
   bytoken={int(i['token'],16):(n,i)for n,i in t.imports.items()};ret_sites={i.address+i.size:i.address for seq in ins.values()for i in seq if i.mnemonic=='call'}
   calls=[];internal=[]
   for row in o['cpp_services']:
    if row[0]not in bytoken:
     if row[0]in(0xfd170038,0xfd17002c,0xfd170018,0xfd17001c,0xfd170040):
      from tools.graphics.d3d9_contract import METHODS
      slot=(row[0]&0xffff)//4;name,arity=METHODS[slot]
      calls.append(dict(name='IDirect3D9.'+name,dll='d3d9.dll',token=row[0],site=ret_sites.get(row[2]),return_address=row[2],arguments=row[3:6],stack_arguments=arity,result=row[6]if row[7]else None,completed=bool(row[7]),dispatch='issued_guest_COM'));continue
     if row[0]==0xfd170014 and ret_sites.get(row[2])==0x67d3b0:
      calls.append(dict(name='IDirect3D9.GetAdapterIdentifier',dll='d3d9.dll',token=row[0],site=0x67d3b0,return_address=row[2],arguments=row[3:6],stack_arguments=4,result=row[6]if row[7]else None,completed=bool(row[7]),dispatch='issued_guest_COM'));continue
     from tools.contracts.dinput_contract import CALLS
     from tools.contracts.dxdiag_contract import CALLS as DX_CALLS
     site=ret_sites.get(row[2]);meta=CALLS.get(site)or DX_CALLS.get(site)
     if meta and row[0]==0xfd100000+meta[2]*0x10000+4*meta[1]:
      calls.append(dict(name=meta[4],dll='DXDIAGN.dll'if site in DX_CALLS else'DINPUT8.dll',token=row[0],site=site,return_address=row[2],arguments=row[3:6],stack_arguments=meta[0],result=row[6] if row[7] else None,completed=bool(row[7]),dispatch='issued_guest_COM'))
     else:internal.append(row)
     continue
    name,meta=bytoken[row[0]];calls.append(dict(name=name,dll=meta['dll'],token=row[0],site=ret_sites.get(row[2]),return_address=row[2],arguments=row[3:6],result=row[6] if row[7] else None,completed=bool(row[7])))
   addresses=[a for a,counts in o['function_counts'].items()if counts[0]];returns=[a for a,counts in o['function_counts'].items()if counts[1]]
   report=dict(executable_sha256=catalog['input_sha256'],profile=str(profile_path.relative_to(V.ROOT))if profile_path.is_relative_to(V.ROOT)else str(profile_path),profile_sha256=V.digest(profile_path),compiled_ranges=len(code),executed_addresses=addresses,returned_addresses=returns,newly_executed_since_phase25=sorted(set(addresses)-{int(a,16)for a in json.loads((V.ROOT/'build/switch-engine-25b/preparation.json').read_text())['oracle']['executed_addresses']}),api_calls=calls,runtime_internal_services=internal,blocker=block,registers=dict(zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi','eflags'),o['state'][:9])),last_original_instruction=o['trace'][-1],expected_return_address=block.get('return_address'),original_instructions=summary['instructions_executed'],compiled_coverage_vs_executed=dict(compiled=len(code),executed=len(addresses),returned=len(returns),bulk_verified=len(admitted),executed_with_bulk_boundary_proof=len(set(addresses)&admitted)),input_fingerprint=fingerprint(1648,budgets,W.R.verify_input()),summary=summary,extra_roots=[hex(a)for a in extra],indirect_edges=edges)
   if profile.get('userdata_services'):report['userdata_files']=userdata_files(userdata);report['userdata_namespace']=str(userdata.relative_to(V.ROOT))
   steps.append(dict(compiled=len(code),executed=len(addresses),blocker=block))
   (out/'feedback-progress.json').write_text(json.dumps(dict(report,steps=steps),indent=2)+'\n')
   print(json.dumps(steps[-1]),flush=True)
   if advance and block.get('category')=='untranslated_direct_target':
    target=int(block['address'],16)
    if target in admitted and target not in extra:
     additions=direct_admission_batch(target,catalog,{a:(len(body),len(ins[a]))for a,body in code.items()},budgets,len(extra),profile.get('direct_batch_functions',1))
     if additions:
      steps[-1]['admitted_direct_batch']=[hex(a)for a in additions];extra.extend(additions);continue
     report['continuation_limit']='Verified direct target exceeds the explicit preparation budget'

   if advance and block.get('category')=='unresolved_target':
    site=int(block['address'],16);all_ins=[i for seq in ins.values()for i in seq];byaddr={i.address:i for i in all_ins};i=byaddr.get(site)
    if i is not None and i.mnemonic=='call'and i.operands[0].type==1:
     regs=report['registers'];reg=i.reg_name(i.operands[0].reg);before=sorted((q for q in all_ins if q.address<site),key=lambda q:q.address)[-1]
     if before.mnemonic=='mov'and len(before.operands)==2 and before.operands[1].type==3:
      mem=before.operands[1].mem;table=regs.get(before.reg_name(mem.base));target=regs.get(reg)
      if table and target in admitted:
       edge=dict(site=hex(site),slot=hex(table+mem.disp),target=hex(target))
       from tools.pipeline.indirect_targets import verify
       try:proof=verify([edge],plan['functions'])
       except ValueError:pass
       else:
        if not any(int(e['site'],0)==site for e in edges):
         owner=proof[site]['owner']
         if owner in admitted and owner not in extra:extra.append(owner)
         edges.append(edge);continue
        report['continuation_limit']='Observed edge cannot be added to the current single-edge-per-site runtime without an independently tested polymorphic dispatch extension'
   break
  else:raise ValueError('Automatic continuation exceeded explicit 128-step budget')
  if validate:
   comparisons=[]
   for target in ('native','aarch64'):
    W.build(M.load(path),plan['group'],target=target)
    for opt in ('O0','O2'):
     for flat in (False,True):
      env=dict(os.environ);env.pop('PSYCHONAUTS_TEST_FLAT',None)
      if flat:env['PSYCHONAUTS_TEST_FLAT']='1'
      if profile.get('userdata_services'):
       native_userdata=new_namespace();env['PSYCHONAUTS_USERDATA_ROOT']=str(native_userdata)
      native=W.S.native(path.parent/binary_name(opt,target),vector,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,input_words=t.services(case,0),runner=target_settings(target)[3],env=env,timeout=t.NATIVE_TIMEOUT)
      differences=t.compare(native,o,vector,case,0)
      if profile.get('userdata_services')and userdata_files(native_userdata)!=report['userdata_files']:differences.append('userdata file contents')
      if differences:raise ValueError('Native/original differences '+str((target,opt,flat,differences)))
      comparisons.append(dict(target=target,opt=opt,flat=flat,differences=[]))
   report['native_comparisons']=comparisons
 report['host_events']=host.events
 report['steps']=steps;report['seconds']=time.monotonic()-start
 output=json.dumps(report,indent=2)+'\n';history=out/'feedback-history';history.mkdir(exist_ok=True);name=hashlib.sha256(output.encode()).hexdigest();(history/(name+'.json')).write_text(output);(out/'feedback.json').write_text(output);return report
