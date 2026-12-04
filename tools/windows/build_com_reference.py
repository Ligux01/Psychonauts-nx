"""Build an ordinary native Windows x86 COM reference with existing MSYS2 tools.

No installs, memory injection or security changes. Outputs stay in ignored build/.
Run from WSL: python3 tools/windows/build_com_reference.py
"""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def build(*,out=None,extended=False,crt_config=False,d3d9=False,device=False,query=False,texture=False,crt_pow=False,crt_exp=False,gamma=False,managed_texture=False):
 if managed_texture and not texture:raise ValueError('Managed texture capture requires texture capture')
 if gamma and not device:raise ValueError('Gamma capture requires device')
 if crt_exp and(not crt_config or crt_pow):raise ValueError('Exponential capture requires isolated VC90 activation')
 if crt_pow and not crt_config:raise ValueError('Power capture requires existing VC90 activation context')
 if texture and not device:raise ValueError('Texture capture requires device')
 if query and not device:raise ValueError('Query capture requires device')
 if device and not d3d9:raise ValueError("Device reference requires D3D9")
 if d3d9 and(out is None or extended or crt_config):raise ValueError("D3D9 capture requires a distinct output")
 if crt_config and(out is None or extended):raise ValueError("CRT capture requires a distinct output and no COM extension")
 out=Path(out).resolve()if out else ROOT/'build/fixtures/phase29/native-reference';out.mkdir(parents=True,exist_ok=True)
 exe=ROOT/'game/Psychonauts.exe'
 if hashlib.sha256(exe.read_bytes()).hexdigest()!='cec69da17e9a5a385f88b8667f9370bf25198a12604a4c251459f68ca077a7e3':raise ValueError('owned PE hash mismatch')
 windows=lambda p:'//wsl.localhost/Ubuntu'+str(p)
 exports={'kernel32':['GetModuleHandleA@4','LoadLibraryExA@12','FreeLibrary@4','LoadLibraryA@4','GetProcAddress@8','GetStdHandle@4','WriteFile@20','ExitProcess@4'],'user32':['CreateWindowExA@48','DestroyWindow@4'],'ole32':['CoInitialize@4','CoInitializeEx@8','CoUninitialize@0','CoCreateInstance@20'],'dinput8':['DirectInput8Create@20']}
 if extended:exports["kernel32"].append("WideCharToMultiByte@32")
 if extended:exports["oleaut32"]=["VariantInit@4","VariantClear@4","SysStringLen@4"]
 if crt_config:
  exports={'kernel32':exports['kernel32']+['GetModuleFileNameA@12','CreateActCtxA@4','ActivateActCtx@8','DeactivateActCtx@8','ReleaseActCtx@4','GetFileAttributesA@4','GetLastError@0','SetLastError@4']}
  (out/'vc90.manifest').write_bytes((ROOT/'build/fixtures/phase24/vc90.manifest').read_bytes())
 if d3d9:exports={"kernel32":exports["kernel32"]+["InitializeCriticalSection@4","DeleteCriticalSection@4"],"d3d9":["Direct3DCreate9@4"]}
 if device:exports["user32"]=["CreateWindowExA@48","DestroyWindow@4"]
 commands=[]
 def run(args):
  commands.append(list(map(str,args)));p=subprocess.run(args,capture_output=True,text=True)
  if p.returncode:raise RuntimeError(p.stdout+p.stderr)
  return p.stdout
 for dll,names in exports.items():
  path=out/(dll+'.def');path.write_text('LIBRARY '+dll+'.dll\nEXPORTS\n'+'\n'.join(names)+'\n')
  run(['/mnt/c/msys64/ucrt64/bin/dlltool.exe','-m','i386','-f','--32','-k','-d',windows(path),'-l',windows(out/(dll+'.a'))])
 source=ROOT/('tools/windows/capture_crt_exp.c'if crt_exp else'tools/windows/capture_crt_pow.c'if crt_pow else'tools/windows/capture_d3d9_factory.c'if d3d9 else'tools/windows/capture_crt_config.c'if crt_config else'tools/windows/capture_com_sequence.c');obj=out/'probe.o';binary=out/'probe.exe'
 snapshot=out/'authored-source';snapshot.mkdir(exist_ok=True)
 for item in [source,*sorted(source.parent.glob('*.h'))]:
  saved=snapshot/item.name
  if saved.exists()and saved.read_bytes()!=item.read_bytes():raise ValueError('Reference source snapshot differs; use a fresh output label')
  if not saved.exists():saved.write_bytes(item.read_bytes())
 run(['/mnt/c/msys64/ucrt64/bin/gcc.exe','-m32','-O1','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables',*(['-DDXDIAG_EXTENDED_REFERENCE']if extended else[]),*(['-DDEVICE_REFERENCE']if device else[]),*(['-DQUERY_REFERENCE']if query else[]),*(['-DTEXTURE_REFERENCE']if texture else[]),*(['-DGAMMA_REFERENCE']if gamma else[]),*(['-DMANAGED_TEXTURE_REFERENCE']if managed_texture else[]),'-c',windows(source),'-o',windows(obj)])
 run(['ld','-mi386pe','--entry','_probe_entry','--subsystem','console','--image-base','0x10000000','-o',str(binary),str(obj),*[str(out/(name+'.a'))for name in exports]])
 binary.chmod(binary.stat().st_mode|0o100);capture=run([str(binary)]);result=json.loads(capture)
 assert result['pointer_bytes']=='00000004'and result['complete']
 (out/'capture.json').write_text(capture);(out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
 (out/'identity.json').write_text(json.dumps(dict(trig_extension_sha256=hashlib.sha256((source.parent/"crt_trig_reference.h").read_bytes()).hexdigest()if crt_pow else None,buffer_extension_sha256=hashlib.sha256((source.parent/"d3d9_buffer_reference.h").read_bytes()).hexdigest()if managed_texture else None,managed_texture_extension_sha256=hashlib.sha256((source.parent/'d3d9_managed_texture_reference.h').read_bytes()).hexdigest()if managed_texture else None,source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),gamma_extension_sha256=hashlib.sha256((source.parent/'d3d9_gamma_reference.h').read_bytes()).hexdigest()if gamma else None,texture_extension_sha256=hashlib.sha256((source.parent/'d3d9_texture_reference.h').read_bytes()).hexdigest()if texture else None,query_extension_sha256=hashlib.sha256((source.parent/'d3d9_query_reference.h').read_bytes()).hexdigest()if query else None,device_extension_sha256=hashlib.sha256((source.parent/'d3d9_device_reference.h').read_bytes()).hexdigest()if device else None,extension_sha256=hashlib.sha256((source.parent/'dxdiag_reference.h').read_bytes()).hexdigest()if extended else None,binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),compiler_version=run(['/mnt/c/msys64/ucrt64/bin/gcc.exe','--version']).splitlines()[0]),indent=2)+'\n')
 print(json.dumps(result,indent=2))
if __name__=='__main__':build()
