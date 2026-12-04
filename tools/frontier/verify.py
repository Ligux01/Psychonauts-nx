if __name__!='__main__':raise ImportError('Run this script directly; importing it would start a game run.')
import hashlib,json,sys,time
from pathlib import Path
from tools.contracts.cpp_startup_contract import CppStartup
from tools.pipeline.engine_feedback import run
out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=False)
compare=CppStartup.compare
def audit(self,native,original,vector,case,index):
 d=compare(self,native,original,vector,case,index)
 if d:(out/'first-mismatch.json').write_text(json.dumps(dict(differences=d,original_stop=original.get('stop'),original_registers=original.get('state',[])[:9],native_registers=native.get('registers'),native_error=native.get('error'),native_stop=native.get('extra',[])[375:378])))
 return d
CppStartup.compare=audit
start=time.monotonic();result=dict(status='running')
try:
 r=run(out.resolve(),json.load(open('build/game-code/whole-game/discovery.json')),advance=False,validate=True,profile=Path('manifests/profiles/engine_frame_profile.json').resolve())
 assert len(r['native_comparisons'])==8 and all(not c['differences'] for c in r['native_comparisons'])
 result.update(status='passed',compiled=r['compiled_ranges'],starts=len(r['executed_addresses']),rets=len(r['returned_addresses']),instructions=r.get('original_instructions'),blocker=r['blocker'],comparisons=len(r['native_comparisons']),profile_sha256=r['profile_sha256'])
except BaseException as e:
 result.update(status='failed',error=repr(e)[:800]);raise
finally:
 result['seconds']=time.monotonic()-start
 (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result),flush=True)
