import json,os,struct,subprocess,unittest
from pathlib import Path
from tools.contracts.dinput_contract import Factory
from tools.graphics.d3d9_gamma import ignore_unsupported
from tools.graphics.d3d9_caps import caps_bytes,c_config
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class GammaContracts(unittest.TestCase):
 def test_native_reference_no_capability_no_effect(self):
  d=json.loads((ROOT/'manifests/windows/d3d9_gamma_windows_reference.json').read_text())['capture'];self.assertEqual(d['gamma_reference_device_type'],'00000004');self.assertEqual(d['gamma_reference_windowed'],'00000000');self.assertEqual(d['gamma_fullscreen_supported'],'00000000');self.assertEqual(d['gamma_before_hash'],d['gamma_after_hash']);self.assertNotEqual(d['gamma_after_hash'],d['gamma_input_hash']);self.assertEqual(d['gamma_no_cap_unchanged'],'00000001');self.assertEqual(d['gamma_device_caps_hr'],'00000000');self.assertEqual(d['gamma_caps_bytes'],'00000130')
 def test_guarded_void_contract_has_no_output_or_object_effects(self):
  mem=bytearray(8192);heap=512
  def allocate(n):
   nonlocal heap
   a=heap;heap+=(n+31)&~31;return a
  def write(a,b):mem[a:a+len(b)]=b
  read=lambda a,n:bytes(mem[a:a+n]);access=lambda a,n,f:0<a and a+n<=len(mem)
  reg=Factory();device=reg.issue('IDirect3DDevice9',write,allocate);mem[2048:3584]=b'\xa5'*1536;before=bytes(mem);args=[device,0,1,2048]
  self.assertIsNone(ignore_unsupported(reg,args,0xfd180054,read,access,caps_bytes(True)));self.assertEqual(bytes(mem),before);self.assertEqual(reg.issued[device]['references'],1)
  for n,value in((1,1),(2,2),(3,0),(3,8000)):
   bad=list(args);bad[n]=value
   with self.assertRaises(ValueError):ignore_unsupported(reg,bad,0xfd180054,read,access,caps_bytes(True))
  enabled=bytearray(caps_bytes(True));struct.pack_into('<I',enabled,12,0x20000)
  with self.assertRaisesRegex(ValueError,'actual backend'):ignore_unsupported(reg,args,0xfd180054,read,access,enabled)
  self.assertEqual(bytes(mem),before)
 def test_native_arm64_void_abi_fpu_and_caps_query(self):
  out=ROOT/'build/fixtures/phase38/contracts';out.mkdir(parents=True,exist_ok=True);rows=[]
  for enabled in(False,True):
   config=c_config(True)
   if enabled:
    words=list(struct.unpack('<76I',caps_bytes(True)));words[3]|=0x20000;config=[x for x in config if not x.startswith('#define CPP_D3D9_CAPS_WORDS')]+['#define CPP_D3D9_CAPS_WORDS '+','.join(str(x)+'u'for x in words)]
   header=out/('enabled.h'if enabled else'caps.h');header.write_text('\n'.join(config)+'\n')
   for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
    cc,flags,ld,runner=target_settings(target)
    for opt in('O0','O2'):
     binary=out/(target+'-'+opt+('-enabled'if enabled else''));cmd=[cc,*flags,'-'+opt,'-DTEST_GAMMA','-DSH2_D3D9_GAMMA_NOCAP',*(['-DTEST_GAMMA_CAPS']if enabled else[]),'-std=c11','-pthread','-fno-strict-aliasing','-include',str(header),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/d3d9_device_probe.c'),*ld,'-o',str(binary)];p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=10);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,caps_enabled_guard=enabled,unit_stub=True))
  (out/'result.json').write_text(json.dumps(rows,indent=2)+'\n')
