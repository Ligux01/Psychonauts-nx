"""Reached VC90 missing configuration path, independent Windows error capture."""
import json,os,tempfile,unittest,subprocess,time
from tools.validation import validate_recomp as V;from tools.validation import validate_sh2_backend as S
from tools.pipeline.arm64_audit import target_settings
from pathlib import Path
from unittest.mock import patch
from tools.contracts.crt_config_contract import ConfigStreams
from tools.contracts import userdata_contract as U
ROOT=Path(__file__).resolve().parents[1]
class MissingConfiguration(unittest.TestCase):
 def setUp(self):
  self.root=U.new_namespace();self.env=patch.dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(self.root));self.env.start();self.addCleanup(self.env.stop)
 def test_actual_missing_file_matches_windows_errors_and_does_not_create_stream(self):
  r=json.loads((ROOT/'manifests/windows/crt_config_windows_reference.json').read_text())['capture'];self.assertEqual(int(r['fopen_null'],16),1)
  stream=ConfigStreams(0x1000);before=set(self.root.iterdir());self.assertEqual(stream.open(0x1000,b'C:\\Psychonauts\\DisplaySettings.ini',b'r'),0)
  self.assertEqual((stream.errno,stream.doserrno),(int(r['errno'],16),int(r['doserrno'],16)));self.assertEqual(stream.events[-1]['last_error'],int(r['last_error'],16));self.assertEqual(set(self.root.iterdir()),before)
 def test_unknown_modes_paths_thread_and_present_overlay_fail_before_effects(self):
  stream=ConfigStreams(0x1000)
  for tib,path,mode in((0x2000,b'DisplaySettings.ini',b'r'),(0x1000,b'DisplaySettings.ini',b'w'),(0x1000,b'..\\escape.ini',b'r'),(0x1000,b'C:\\Other\\DisplaySettings.ini',b'r')):
   with self.assertRaises(ValueError):stream.open(tib,path,mode)
   self.assertEqual((stream.errno,stream.doserrno,stream.events),(0,0,[]))
  fixture=self.root/'PrEsEnT.ini';fixture.write_bytes(b'keep')
  with self.assertRaises(ValueError):stream.open(0x1000,b'present.INI',b'r')
  self.assertEqual(fixture.read_bytes(),b'keep');self.assertEqual(stream.events,[])

 def test_native_arm64_missing_contract_and_before_effects_guards(self):
  out=ROOT/'build/fixtures/phase31/config-contracts';out.mkdir(exist_ok=True);started=time.monotonic();cases=[]
  kernel=(S.SH2/'src/win32/kernel32.c').read_text()
  for name,dest in(('static int match_ci(','sh2_file_path.inc'),('size_t rt_fread(','sh2_file_read.inc')):
   begin=kernel.index(name);end=kernel.index('\n}',begin)+2;(out/dest).write_text('#define GPTR(va) ((void *)XBOX_PTR(va))\n'+kernel[begin:end]+'\n#undef GPTR\n')
  directory=(ROOT/'runtime/guest/directory_fixture.h').read_text();begin=directory.index('static int cpp_find_path(');end=directory.index('\n}',begin)+2;(out/'config_find_path.inc').write_text(directory[begin:end])
  for target in(('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-DBUILD_ROOT='+json.dumps(str(ROOT/'build')),'-I',str(out),'-I',str(ROOT/'tests/recomp'),str(ROOT/'tests/recomp/crt_config_probe.c'),*ld,'-o',str(binary)];subprocess.run(cmd,check=True,capture_output=True)
    env=dict(os.environ,PSYCHONAUTS_USERDATA_ROOT=str(U.new_namespace()));r=subprocess.run([*runner,str(binary)],env=env,capture_output=True,text=True);self.assertEqual((r.returncode,r.stdout.strip()),(0,'0 2 2 2'),r.stderr)
    for case in('mode','escape','thread'):
     r=subprocess.run([*runner,str(binary),case],env=env,capture_output=True);self.assertEqual(r.returncode,88,(target,opt,case,r.stderr))
    owned=U.new_namespace();fixture=owned/'dISPLAYsETTINGS.INI';fixture.write_bytes(b'keep');env['PSYCHONAUTS_USERDATA_ROOT']=str(owned);r=subprocess.run([*runner,str(binary)],env=env,capture_output=True);self.assertEqual(r.returncode,88);self.assertEqual(fixture.read_bytes(),b'keep')
    env['PSYCHONAUTS_USERDATA_ROOT']=str(U.new_namespace());env['PSYCHONAUTS_GAME_ROOT']=str(out/'absent-root');r=subprocess.run([*runner,str(binary)],env=env,capture_output=True);self.assertEqual(r.returncode,88)
    cases.append(dict(target=target,opt=opt,command=cmd,guards=5))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-started,cases=cases),indent=2)+'\n')
