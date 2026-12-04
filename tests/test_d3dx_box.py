import json,os,subprocess,time,unittest
from pathlib import Path
from tools.graphics.d3dx_box import level
from tools.pipeline.arm64_audit import target_settings
ROOT=Path(__file__).resolve().parents[1]
class ReachedBoxFilter(unittest.TestCase):
 def test_python_defined_pixels_match_native_windows_all_levels(self):
  ref=json.loads((ROOT/'manifests/windows/d3dx_box_windows_reference.json').read_text())['capture']
  for pattern in range(5):
   self.assertEqual(ref['box%d_hr'%pattern],'00000000');seed=0x12345678;data=bytearray()
   for y in range(64):
    for x in range(64):
     seed=(1664525*seed+1013904223)&0xffffffff
     value=(x+y)&255 if pattern==0 else seed>>24 if pattern==1 else (2 if x&1 and y&1 else 0)if pattern==2 else (255 if x==y==0 else 0)if pattern==3 else (x+3*y)&7
     data.append(value)
   width=64;pitch=64
   for n in range(1,7):
    dest_pitch=(width//2+3)&~3;rows=level(data,width,width,pitch,dest_pitch);pixels=b''.join(rows)
    self.assertEqual(pixels,bytes.fromhex(ref['box%d_level%d'%(pattern,n)]))
    data=b''.join(row+b'\xa5'*(dest_pitch-len(row))for row in rows);width//=2;pitch=dest_pitch
 def test_256_chain_matches_native_windows_hashes(self):
  ref=json.loads((ROOT/'manifests/windows/d3d9_mip256_windows_reference.json').read_text())['capture']
  self.assertEqual(ref['mip256_box_hr'],'00000000');self.assertEqual(ref['mip256_levels'],'00000009')
  seed=0x12345678;data=bytearray()
  for _ in range(256*256):
   seed=(1664525*seed+1013904223)&0xffffffff;data.append(seed>>24)
  width=pitch=256
  for n in range(1,9):
   dp=(width//2+3)&~3;rows=level(data,width,width,pitch,dp);h=2166136261
   for value in b''.join(rows):h=((h^value)*16777619)&0xffffffff
   self.assertEqual('%08X'%h,ref['mip256_hash%d'%n])
   data=b''.join(row+bytes(dp-len(row))for row in rows);width//=2;pitch=dp
 def test_native_arm64_exact_box_pixels_and_failure_effects(self):
  out=ROOT/'build/fixtures/phase47/box-abi';out.mkdir(parents=True,exist_ok=True);rows=[];start=time.monotonic()
  for target in (('native','aarch64')if os.environ.get('PSYCHONAUTS_RUN_ARM64_TESTS')=='1'else('native',)):
   cc,flags,ld,runner=target_settings(target)
   for opt in ('O0','O2'):
    binary=out/(target+'-'+opt);cmd=[cc,*flags,'-'+opt,'-std=c11','-Wall','-Wextra','-Werror','-I',str(ROOT/'runtime/d3d9'),str(ROOT/'tests/recomp/d3dx_box_probe.c'),*ld,'-o',str(binary)]
    p=subprocess.run(cmd,capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run([*runner,str(binary)],capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stderr);rows.append(dict(target=target,opt=opt,command=cmd))
  (out/'result.json').write_text(json.dumps(dict(seconds=time.monotonic()-start,cases=rows),indent=2)+chr(10))
