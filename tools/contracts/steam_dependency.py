"""Read-only observation of the pinned Steam DLL under explicit OS inputs.

This uses the existing Unicorn process/TIB setup; it is not an x86 interpreter,
a Steam client, an authentication model, or a native DLL implementation.
NLS inputs are independently captured from local Windows APIs using synthetic
CP1252 inputs. No proprietary bytes are emitted into project source.
"""
import argparse,hashlib,json,struct,sys
from pathlib import Path
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as X
from tools.contracts import guest_process as P;from tools.contracts import startup_spec as K;from tools.validation import validate_real_function as R
DLL=R.ROOT/"game/steam_api.dll"
DLL_SHA256="0905dab606589c0e9eaf569e978b6533ca2dde01d8c15468591aea8f489b828c"

def verify_input():
    data=DLL.read_bytes()
    if hashlib.sha256(data).hexdigest()!=DLL_SHA256:raise ValueError("Unsupported Steam DLL identity.")
    return data

def observe(nls_directory,*,registry_profile="client-unavailable",osfxsr=True,caller_last_error=127,callback_probe=False):
    import pefile
    nls_directory=Path(nls_directory).resolve()
    if not nls_directory.is_relative_to((R.ROOT/"build").resolve()):raise ValueError("NLS captures must stay under ignored build/.")
    if registry_profile not in ("client-unavailable","unknown") or type(osfxsr) is not bool or not 0<=caller_last_error<=0xffffffff:raise ValueError("Unsupported DLL environment.")
    data=verify_input();pe=pefile.PE(data=data);base=pe.OPTIONAL_HEADER.ImageBase;size=pe.OPTIONAL_HEADER.SizeOfImage
    module=P.layout(data,allow_high_image=True);image=bytearray(module['image']);regions=module['regions']
    imports={};bytoken={}
    for index,(d,s) in enumerate((d,s)for d in pe.DIRECTORY_ENTRY_IMPORT for s in d.imports):
     token=0xfe100000+index*16;name=s.name.decode()if s.name else '#'+str(s.ordinal)
     imports[name]=dict(token=hex(token));bytoken[token]=dict(name=name,dll=d.dll.decode(),iat=hex(s.address))
     struct.pack_into('<I',image,s.address-base,token)
    extra="InitializeCriticalSectionAndSpinCount";imports[extra]=dict(token="0xfe110000");bytoken[0xfe110000]=dict(name=extra,dll="KERNEL32.dll",iat=None)
    p=P.with_thread(dict(base=base,size=size,image=bytes(image),regions=regions,entry=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    p=P.with_heap(P.with_crt(p));p['cpu_model']=X.UC_CPU_X86_QEMU32;p['osfxsr']=osfxsr
    esp=K.ESP;memory=bytearray(p['image']+bytes(K.STACK_SIZE)+p['thread_image']+p['crt_image']+bytes(p['heap_size']))
    heap_top=p['heap'];allocations={};heap_handles={0x0f040000};tls={};critical={}
    regs=[0x11,0x22,0x33,0x44,esp,0x55,0x66,0x77];u,ids=P.unicorn_process(p,(regs,0x202,0x27f,bytes(memory)),imports)
    main_image=P.layout(R.verify_input())
    for reg in main_image['regions']:
     if reg['name']=='stack':continue
     a=reg['address'];n=reg['size'];u.mem_map(a,n)
     u.mem_write(a,main_image['image'][a-main_image['base']:a-main_image['base']+n]);u.mem_protect(a,n,reg['permissions'])
    for va,data in ((p['crt']+0x900,b'Psychonauts.exe\0'),(p['crt']+0xa00,bytes(4))):
     u.mem_write(va,data)
    STOP=0x0f100000;u.mem_map(STOP,4096);u.mem_write(STOP,b'\xc3');u.mem_protect(STOP,4096,5)
    events=[];trace=[];stop={};stage='attach'
    nls=json.loads((nls_directory/'windows-nls.json').read_text());ctype=dict(zip(nls['unicode'],nls['ctype1']));byte_for_char={c:i for i,c in enumerate(nls['unicode'])};case_maps=json.loads((nls_directory/'windows-case.json').read_text());enc_data=json.loads((nls_directory/'windows-encode.json').read_text());enc_map=dict(zip(enc_data['unicode'],enc_data['encoded']))
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    def write(a,b):
     if not P.accessible(p['regions'],a,len(b),3):raise ValueError('invalid API output pointer')
     u.mem_write(a,b)
    def hook(u,pc,n,data):
     nonlocal heap_top
     trace.append(pc)
     if pc==STOP:stop.update(returned=True,eax=u.reg_read(X.UC_X86_REG_EAX),esp=u.reg_read(X.UC_X86_REG_ESP));u.emu_stop();return
     if pc not in bytoken:return
     item=bytoken[pc];name=item['name'];sp=u.reg_read(X.UC_X86_REG_ESP)
     argc={'GetSystemTimeAsFileTime':1,'GetCurrentProcessId':0,'GetCurrentThreadId':0,'GetTickCount':0,'QueryPerformanceCounter':1,'GetProcessHeap':0,'HeapAlloc':3,'HeapFree':3,'GetVersionExA':1,'HeapCreate':3,'GetModuleHandleA':1,'GetProcAddress':2,'TlsAlloc':0,'TlsGetValue':1,'TlsSetValue':2,'GetLastError':0,'SetLastError':1,'InitializeCriticalSectionAndSpinCount':2,'InitializeCriticalSection':1,'EnterCriticalSection':1,'LeaveCriticalSection':1,'InterlockedIncrement':1,'InterlockedDecrement':1,'GetCommandLineA':0,'GetEnvironmentStringsW':0,'FreeEnvironmentStringsW':1,'WideCharToMultiByte':8,'GetStartupInfoA':1,'GetStdHandle':1,'GetFileType':1,'SetHandleCount':1,'GetACP':0,'IsValidCodePage':1,'GetCPInfo':2,'GetStringTypeW':4,'MultiByteToWideChar':6,'LCMapStringW':6,'GetModuleFileNameA':3,'HeapSize':3,'RegOpenKeyExA':5,'OutputDebugStringA':1}.get(name)
     row=dict(stage=stage,**item,return_address=hex(word(sp)),arguments=[hex(word(sp+4+4*i))for i in range(argc or 0)])
     events.append(row)
     if argc is None:stop.update(unresolved=row);u.emu_stop();return
     args=[word(sp+4+4*i)for i in range(argc)]
     if name=='GetSystemTimeAsFileTime':write(args[0],struct.pack('<Q',0x01d0000012345678));result=0
     elif name=='QueryPerformanceCounter':write(args[0],struct.pack('<Q',123456789));result=1
     elif name=='GetCurrentProcessId':result=0x1234
     elif name=='GetCurrentThreadId':result=0x5678
     elif name=='GetTickCount':result=1000
     elif name=='OutputDebugStringA':
      text=u.mem_read(args[0],512).split(b'\0')[0].decode('ascii');row['diagnostic']=text;result=0
     elif name=='RegOpenKeyExA':
      root,key,options,access,out_handle=args
      path=u.mem_read(key,128).split(b'\0')[0].decode('ascii');row['key']=path
      if root not in (0x80000001,0x80000002)or path.lower()!='software\\valve\\steam\\activeprocess' or options or access!=0x20019:raise ValueError('registry request outside absent-client profile')
      if not P.accessible(p['regions'],out_handle,4,3):raise ValueError('registry output')
      if registry_profile!='client-unavailable':stop.update(unresolved=row);u.emu_stop();return
      result=2 # ERROR_FILE_NOT_FOUND from the explicitly empty Steam client namespace.
     elif name=='HeapSize':
      if args[0]not in heap_handles or args[1]or args[2]not in allocations:raise ValueError('invalid HeapSize')
      result=allocations[args[2]][2]
     elif name=='GetModuleFileNameA':
      raw=b'C:\\Psychonauts\\Psychonauts.exe'
      if args[0]not in(0,0x400000)or args[2]<=len(raw):raise ValueError('unsupported module filename query')
      write(args[1],raw+b'\0');result=len(raw)
     elif name=='LCMapStringW':
      locale,flags,src,count,dest,capacity=args
      if locale!=0 or flags not in (0x100,0x200)or not 0<count<=1024:raise ValueError('unsupported case request')
      chars=struct.unpack('<'+'H'*count,u.mem_read(src,2*count))
      if any(c not in byte_for_char for c in chars):raise ValueError('case outside captured inputs')
      table=case_maps['lower'if flags==0x100 else 'upper'];mapped=[v for c in chars for v in table[byte_for_char[c]]]
      result=len(mapped)
      if capacity:
       if capacity<result:raise ValueError('case capacity')
       write(dest,struct.pack('<'+'H'*result,*mapped))
     elif name=='GetStringTypeW':
      kind,src,count,dest=args
      if kind!=1 or not 0<count<=1024:raise ValueError('unsupported CTYPE request')
      chars=struct.unpack('<'+'H'*count,u.mem_read(src,2*count))
      if any(c not in ctype for c in chars):raise ValueError('CTYPE outside captured input set')
      write(dest,struct.pack('<'+'H'*count,*[ctype[c]for c in chars]));result=1
     elif name=='MultiByteToWideChar':
      cp,flags,src,count,dest,capacity=args
      if cp not in (0,1252)or flags not in (0,1)or not 0<count<=4096:raise ValueError('unsupported MB conversion')
      chars=[nls['unicode'][b]for b in u.mem_read(src,count)];result=len(chars)
      if capacity:
       if capacity<len(chars):raise ValueError('MB conversion capacity')
       write(dest,struct.pack('<'+'H'*len(chars),*chars))
     elif name=='IsValidCodePage':
      if args[0]!=1252:raise ValueError('codepage outside profile')
      result=1
     elif name=='GetCPInfo':
      if args[0]!=1252:raise ValueError('CPINFO outside profile')
      write(args[1],struct.pack('<I2s12s2x',1,b'?\0',bytes(12)));result=1
     elif name=='GetACP':result=1252
     elif name=='SetHandleCount':result=args[0] # NT: retained compatibility API, count unchanged.
     elif name=='GetStartupInfoA':write(args[0],struct.pack('<I',68)+bytes(64));result=0
     elif name=='GetStdHandle':
      if args[0]not in (0xfffffff6,0xfffffff5,0xfffffff4):raise ValueError('std handle')
      result=0xffffffff;write(K.TIB+0x34,struct.pack('<I',6))
     elif name=='GetFileType':
      if args[0]!=0xffffffff:raise ValueError('unknown file handle')
      result=0;write(K.TIB+0x34,struct.pack('<I',6))
     elif name=='WideCharToMultiByte':
      cp,flags,src,count,dest,capacity,default,used=args
      if cp not in (0,1252)or flags or not 0<count<=4096:raise ValueError('unsupported conversion')
      text=u.mem_read(src,count*2).decode('utf-16le')
      if any(ord(c)not in enc_map for c in text):raise ValueError('conversion outside captured inputs')
      raw=bytes(b for c in text for b in enc_map[ord(c)][1:]);result=len(raw)
      if used:write(used,struct.pack('<I',int(any(enc_map[ord(c)][0]for c in text))))
      if capacity:
       if capacity<len(raw):raise ValueError('conversion capacity')
       write(dest,raw)
     elif name=='GetCommandLineA':result=p['crt']+0x900
     elif name=='GetEnvironmentStringsW':result=p['crt']+0xa00
     elif name=='FreeEnvironmentStringsW':
      if args[0]!=p['crt']+0xa00:raise ValueError('unknown environment')
      result=1
     elif name in ('InterlockedIncrement','InterlockedDecrement'):
      if args[0]&3:raise ValueError('unaligned interlocked')
      result=(word(args[0])+(1 if name=='InterlockedIncrement' else -1))&0xffffffff;write(args[0],struct.pack('<I',result))
     elif name in ('InitializeCriticalSectionAndSpinCount','InitializeCriticalSection'):
      address=args[0]
      if address in critical:raise ValueError('duplicate CS')
      critical[address]=[0,args[1]if len(args)>1 else 0]
      write(address,struct.pack('<6I',0,0xffffffff,0,0,0,critical[address][1]));result=1 if len(args)>1 else 0
     elif name in ('EnterCriticalSection','LeaveCriticalSection'):
      address=args[0]
      if address not in critical:raise ValueError('uninitialized CS')
      depth,spin=critical[address]
      if name=='EnterCriticalSection':depth+=1
      elif depth:depth-=1
      else:raise ValueError('CS underflow')
      critical[address][0]=depth
      write(address+4,struct.pack('<3I',(depth-1)&0xffffffff,depth,0x5678 if depth else 0));result=0
     elif name=='TlsAlloc':
      result=next((i for i in range(64)if i not in tls),0xffffffff)
      if result==0xffffffff:raise ValueError('TLS budget')
      tls[result]=0
     elif name in ('TlsGetValue','TlsSetValue'):
      if args[0]not in tls:raise ValueError('unallocated TLS index')
      if name=='TlsGetValue':result=tls[args[0]];write(K.TIB+0x34,struct.pack('<I',0))
      else:tls[args[0]]=args[1];result=1
     elif name=='GetLastError':result=word(K.TIB+0x34)
     elif name=='SetLastError':write(K.TIB+0x34,struct.pack('<I',args[0]));result=0
     elif name=='GetProcAddress':
      symbol=u.mem_read(args[1],96).split(b'\0')[0].decode('ascii');row['symbol']=symbol
      if args[0]!=0x0f060000:raise ValueError('unsupported export module')
      if symbol in ('FlsAlloc','FlsGetValue','FlsSetValue','FlsFree','EncodePointer','DecodePointer'):
       write(K.TIB+0x34,struct.pack('<I',127));result=0
      elif symbol in imports:result=int(imports[symbol]['token'],16)
      else:raise ValueError('unsupported kernel export')
     elif name=='GetModuleHandleA':
      module=u.mem_read(args[0],64).split(b'\0')[0].decode('ascii').lower() if args[0] else None
      row['module']=module
      if module is None:result=main_image['base']
      elif module=='kernel32.dll':result=0x0f060000
      elif module=='steamclient.dll':result=0;write(K.TIB+0x34,struct.pack('<I',126))
      else:raise ValueError('unsupported module query')
     elif name=='HeapCreate':
      if args[0]or args[1]>0x800000 or args[2]:raise ValueError('unsupported heap create')
      result=0x0f040000+0x100*len(heap_handles);heap_handles.add(result)
     elif name=='GetVersionExA':
      if word(args[0])!=148:raise ValueError('unsupported version structure')
      write(args[0]+4,struct.pack('<4I',5,1,2600,2));write(args[0]+20,b'\0');result=1
     elif name=='HeapFree':
      if args[0]not in heap_handles or args[1] or args[2]not in allocations:raise ValueError('invalid HeapFree')
      del allocations[args[2]];result=1
     elif name=='GetProcessHeap':result=0x0f040000
     elif name=='HeapAlloc':
      if args[0]not in heap_handles or args[1]&~8 or not 0<args[2]<=0x100000:raise ValueError('unsupported heap input')
      cls=max(5,(args[2]+15).bit_length());block=heap_top
      if block+(1<<cls)>p['heap']+p['heap_size']:raise ValueError('heap budget')
      heap_top+=1<<cls;result=block+16;allocations[result]=(block,cls,args[2])
      write(block,struct.pack('<4I',cls,args[2],0x53483248,0))
      if args[1]&8:write(result,bytes(args[2]))
     u.reg_write(X.UC_X86_REG_EAX,result);u.reg_write(X.UC_X86_REG_ESP,sp+4+argc*4);u.reg_write(X.UC_X86_REG_EIP,word(sp));row['result']=hex(result)
    u.hook_add(UC_HOOK_CODE,hook)
    results=[]
    stages=[('attach',p['entry'],[base,1,0]),('init',base+next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'SteamAPI_Init'),[])]
    callback_addresses=[p['crt']+0xb00,p['crt']+0xb20]
    if callback_probe:
     if registry_profile!='client-unavailable':raise ValueError('Callback probe requires observed absent-client profile')
     for address in callback_addresses:write(address,struct.pack('<3I',0,0xa0,0x11223344))
     exports={e.name.decode():base+e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
     for label,name,args in [('register-a','SteamAPI_RegisterCallback',[callback_addresses[0],102]),('register-b','SteamAPI_RegisterCallback',[callback_addresses[1],103]),('run-empty','SteamAPI_RunCallbacks',[]),('unregister-a','SteamAPI_UnregisterCallback',[callback_addresses[0]]),('unregister-b','SteamAPI_UnregisterCallback',[callback_addresses[1]])]:
      stages.append((label,exports[name],args))
    for stage,start,args in stages:
     stop={}
     if stage=='init':write(K.TIB+0x34,struct.pack('<I',caller_last_error))
     for i,val in enumerate([STOP,*args]):write(esp+4*i,struct.pack('<I',val))
     u.reg_write(X.UC_X86_REG_ESP,esp)
     try:u.emu_start(start,0,timeout=3_000_000,count=100000)
     except Exception as e:stop.update(error=str(e),pc=hex(u.reg_read(X.UC_X86_REG_EIP)))
     results.append(dict(stage=stage,instructions=len(trace),stop=stop,
      registers=[u.reg_read(r)for r in ids],last_error=word(K.TIB+0x34),seh_head=word(K.TIB),**({'callbacks':[bytes(u.mem_read(a,12)).hex() for a in callback_addresses]} if callback_probe else {})))
     if stage=='attach':
      dll_after_attach=bytes(u.mem_read(base,size))
     elif stage=='init':
      after=bytes(u.mem_read(base,size));sdk_changes=[hex(base+i)for i,(a,b)in enumerate(zip(dll_after_attach,after))if a!=b]
     if not stop.get('returned')or(stage=='attach'and not stop['eax']):break
    out=dict(results=results,events=events,trace=[hex(a)for a in trace],sdk_changed_addresses=locals().get('sdk_changes',[]),original_DLL_sha256=hashlib.sha256(data).hexdigest())

    out['input_profile']=dict(registry=registry_profile,osfxsr=osfxsr,caller_last_error=caller_last_error,
        nls_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in nls_directory.glob('windows-*.json')})
    out['verified_client_unavailable']=(len(results)>=2 and results[0]['stop'].get('eax')==1 and
     results[1]['stop'].get('returned') and results[1]['stop'].get('eax')==0 and
     results[0]['stop'].get('esp')==esp+16 and results[1]['stop'].get('esp')==esp+4 and
     all(all(r['registers'][i]==regs[i]for i in (3,5,6,7)) and r['seh_head']==0xffffffff for r in results[:2]) and
     results[1]['last_error']==126 and all(depth==0 for depth,spin in critical.values()) and
     word(0x3b418310)==0 and word(0x3b418314)==0)
    pe.close()
    return out

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nls-directory",type=Path,default=R.ROOT/"build/fixtures/phase20")
    parser.add_argument("--output",type=Path,default=R.ROOT/"build/fixtures/phase20/steam-observation.json")
    args=parser.parse_args()
    destination=args.output.resolve()
    if not destination.is_relative_to((R.ROOT/"build").resolve()):parser.error("Reports must stay under ignored build/.")
    result=observe(args.nls_directory);destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(dict(verified_client_unavailable=result["verified_client_unavailable"],results=result["results"]),indent=2))
    return 0 if result["verified_client_unavailable"] else 1

if __name__=="__main__":raise SystemExit(main())
