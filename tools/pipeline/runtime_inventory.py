"""Static dependency/graphics reports. References are not runtime observations."""
import ast,collections,hashlib,json,re,struct
from tools.validation import validate_recomp as V;from tools.validation import validate_real_function as R;from tools.validation import validate_sh2_backend as S

def family(dll,name):
 d=dll.lower();n=name.lower()
 if n.startswith('tls'):return 'windows_tls'
 if d.startswith('d3dx'):return 'D3DX'
 if d=='d3d9.dll':return 'Direct3D9'
 if 'dinput'in d:return 'DirectInput'
 if 'dsound'in d:return 'DirectSound'
 if d=='winmm.dll':return 'winmm'
 if n.startswith('reg')or d=='advapi32.dll':return 'registry'
 if d in('user32.dll','gdi32.dll'):return 'window_messages'if any(x in n for x in ['message','windowproc'])else'user32_gdi32'
 if any(x in n for x in ['file','directory','findfirst','findnext','findclose','getcwd','diskfree']):return 'filesystem'
 if any(x in n for x in ['mutex','event','thread','critical','interlocked','wait','semaphore']):return 'threading_sync'
 if any(x in n for x in ['alloc','free','virtual','heap','memcpy','memmove','memset']):return 'memory'
 if d.startswith('msvc'):return 'CRT_string_locale'
 if any(x in n for x in ['time','counter','version','system','process','module','library','procaddress']):return 'time_system'
 return 'other'
def implemented_names():
 from tools.pipeline.automatic_startup import SIGNATURES,ABI_ONLY
 from tools.contracts.userdata_contract import ARITIES
 from tools.contracts.tls_contract import ARITIES as TLS_ARITIES
 # These reached CRT entries use dedicated CPP_LOCK/UNLOCK/DLLONEXIT dispatch branches.
 result={"_lock","_unlock","__dllonexit","GetUserDefaultUILanguage"}|(set(SIGNATURES)-ABI_ONLY)|set(ARITIES)|set(TLS_ARITIES)|set(json.loads((V.ROOT/"manifests/functions/crt_c_initialization.json").read_text())["imports"])
 # Only recognized dispatcher allowlists, not arbitrary API strings/comments.
 for name in ('cpp_startup_contract.py','window_contract.py'):
  tree=ast.parse(next((V.ROOT/'tools').rglob(name)).read_text())
  for node in ast.walk(tree):
   if isinstance(node,ast.Compare)and isinstance(node.left,ast.Name)and node.left.id=='name':
    for op,right in zip(node.ops,node.comparators):
     if isinstance(op,ast.NotIn)and isinstance(right,ast.Tuple):result.update(x.value for x in right.elts if isinstance(x,ast.Constant)and isinstance(x.value,str))
 return result
def imports(catalog,out,feedback=None):
 import pefile
 pe=pefile.PE(data=R.verify_input());base=pe.OPTIONAL_HEADER.ImageBase;functions={r['address']:r for r in catalog['functions']};root=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
 reachable=set();todo=[root]
 while todo:
  a=todo.pop()
  if a in reachable:continue
  reachable.add(a)
  if a in functions:todo.extend(x['target']for x in functions[a]['calls']);todo.extend([functions[a]['tail_target']]if functions[a]['tail_target']else[])
 sites=collections.defaultdict(list)
 for row in functions.values():
  for i in row['imports']:sites[i['iat']].append(dict(function=row['address'],site=i['site'],reachable_from_pe_entry=row['address']in reachable))
 observed=collections.defaultdict(list)
 for call in(feedback or{}).get('api_calls',[]):observed[(call['dll'].lower(),call['name'])].append(call['site'])
 reviewed=implemented_names();rows=[];blocker=(feedback or{}).get('blocker',{})
 for dll in pe.DIRECTORY_ENTRY_IMPORT:
  for i in dll.imports:
   name=i.name.decode()if i.name else'#'+str(i.ordinal);d=dll.dll.decode();calls=sites[i.address];live=observed[(d.lower(),name)]
   scope='partial'if name in reviewed else'unsupported'
   row=dict(name=name,dll=d,iat=i.address,family=family(d,name),static_references=calls,statically_reachable_from_pe_entry=any(c['reachable_from_pe_entry']for c in calls),observed_sites=sorted({s for s in live if isinstance(s,int)}),observed_calls=len(live),implementation=scope,calling_convention='cdecl'if d.lower().startswith('msvc')else'stdcall'if d.lower()in('kernel32.dll','user32.dll','gdi32.dll','advapi32.dll','winmm.dll','d3d9.dll','dsound.dll','dinput8.dll')else'requires investigation',abi_verified=False,missing_behavior='Bounded provider; general flags, locale/thread and error paths need per-family contracts'if scope=='partial'else'No admitted runtime provider',test_evidence='Prior regression and scoped contract tests; see full-result.json and current source'if scope=='partial'else None)
   row['priority']=0 if name==blocker.get('name')else 1 if live else 2 if row['statically_reachable_from_pe_entry']else 3 if calls else 4
   if name==blocker.get('name'):row['missing_behavior']='Actual blocked operation: '+json.dumps(blocker.get('arguments',[]))
   rows.append(row)
 pe.close();result=dict(input_sha256=catalog['input_sha256'],imports=sorted(rows,key=lambda r:(r['priority'],r['family'],r['dll'],r['name'])),families=dict(collections.Counter(r['family']for r in rows)),implementation_counts=dict(collections.Counter(r['implementation']for r in rows)),observed_api_count=sum(bool(r['observed_calls'])for r in rows),direct_reachability_roots=[root],scope='Reachability follows verified direct calls/tails only; readonly pointers and arbitrary vtables do not establish reachability. Imported/referenced/observed/implemented are independent axes.')
 (out/'dependencies.json').write_text(json.dumps(result,indent=2)+'\n');return result

def graphics(out):
 import pefile
 pe=pefile.PE(data=R.verify_input());base=pe.OPTIONAL_HEADER.ImageBase
 versions={0xfffe0101:'vs_1_1',0xffff0101:'ps_1_1',0xffff0102:'ps_1_2',0xffff0103:'ps_1_3',0xffff0104:'ps_1_4',0xfffe0200:'vs_2_0',0xffff0200:'ps_2_0',0xfffe0300:'vs_3_0',0xffff0300:'ps_3_0'}
 candidates=[];requests=[]
 for section in pe.sections:
  raw=section.get_data();label=section.Name.rstrip(b'\0').decode()
  for match in re.finditer(rb'(?:[pv]s_[123]_[0-4])\x00',raw):requests.append(dict(address=base+section.VirtualAddress+match.start(),profile=match.group()[:-1].decode(),confidence='literal requested-profile string; not executed bytecode'))
  for i in range(0,len(raw)-3,4):
   token=struct.unpack_from('<I',raw,i)[0]
   if token in versions:candidates.append(dict(address=base+section.VirtualAddress+i,profile=versions[token],section=label,confidence='ambiguous_untyped_dword',sha256=hashlib.sha256(raw[i:i+min(64,len(raw)-i)]).hexdigest()))
 imports={d.dll.decode():[i.name.decode()if i.name else'#'+str(i.ordinal)for i in d.imports]for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.lower().startswith((b'd3d',b'd3dx'))}
 source=S.SH2/'src';files={str(f.relative_to(S.SH2)):V.digest(f)for d in source.glob('d3d*')for f in d.rglob('*')if f.is_file()}
 report=dict(runtime_observed=False,imports=imports,sh2_renderer_interfaces=sorted(d.name for d in source.glob('d3d*')if d.is_dir()),reference_sources=files,confirmed_shader_bytecode_histogram={},ambiguous_version_dword_histogram=dict(collections.Counter(c['profile']for c in candidates)),unknown_or_ambiguous_candidates=len(candidates),candidates=candidates,literal_profile_requests=requests,limitation='A DWORD version tag is not proof of shader bytecode, opcode validity or typed shader-resource provenance. No confirmed bytecode stream/profile is inferred.',gaps=['D3D9 COM slot/argument/resource-object adaptation over D3D8 GL backend','D3D9 vertex declarations separate from shader handles and SetFVF','SM2/SM3 opcode coverage and runtime HLSL/D3DX compilation remain unverified','D3D9 reset/presentation parameters, resource pools, sampler split and lifetime','Capture actual factory/device/resource calls before implementing renderer behavior'])
 pe.close();(out/'graphics.json').write_text(json.dumps(report,indent=2)+'\n');return report
