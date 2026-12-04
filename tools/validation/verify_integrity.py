from pathlib import Path
import json,hashlib,subprocess,sys,datetime,re

def main():
 r=Path(__file__).resolve().parents[2]
 import argparse
 parser=argparse.ArgumentParser(description='Cryptographic input/artifact audit against a completed frozen gate')
 parser.add_argument('--out',type=Path,required=True);parser.add_argument('--label',default='full');parser.add_argument('--report',default='final-integrity.json');args=parser.parse_args();out=args.out.resolve()
 if not out.is_relative_to((r/'build').resolve())or not re.fullmatch(r'[A-Za-z0-9_.-]+',args.label)or not re.fullmatch(r'[A-Za-z0-9_.-]+\.json',args.report):parser.error('Audit outputs must stay under build/ with simple names')
 if(out/args.report).exists():parser.error('Integrity evidence already exists; choose --report NEW.json')
 def digest(p):
  h=hashlib.sha256()
  with p.open('rb')as f:
   for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
  return h.hexdigest()
 def command(args):return subprocess.check_output(list(map(str,args)),cwd=r,text=True).strip()
 old=json.loads((r/'build/fixtures/phase13/before.json').read_text())['game'];game_changes=[]
 for n,row in old.items():
  p=r/n
  if not p.exists()or p.stat().st_size!=row['size']or p.stat().st_mtime_ns!=row['mtime']or digest(p)!=row['sha256']:game_changes.append(n)
 actual={str(p.relative_to(r))for p in (r/'game').rglob('*')if p.is_file()};game_changes+=sorted(actual-set(old))
 oldrefs=json.loads((r/'build/fixtures/phase21/before.json').read_text())['refs'];refs={n:dict(head=command(['git','-C',r/n,'rev-parse','HEAD']),status=command(['git','-C',r/n,'status','--porcelain']))for n in oldrefs}
 preserved=json.loads((r/'build/fixtures/phase26/preserved.json').read_text());preserved_changes=[]
 for n,row in preserved.items():
  p=r/n
  if not p.exists()or p.stat().st_size!=row['bytes']or digest(p)!=row['sha256']:preserved_changes.append(n)
  if n.startswith('logs/'):
   a=r/'build/fixtures/phase26/logs'/Path(n).name
   if not a.exists()or digest(a)!=row['sha256']:preserved_changes.append('phase26-archive/'+n)
 for n,row in json.loads((r/'build/fixtures/phase25/preserved.json').read_text()).items():
  if n.startswith('logs/'):
   p=r/'build/fixtures/phase25/logs'/Path(n).name
   if not p.exists()or digest(p)!=row['sha256']:preserved_changes.append('phase25-archive/'+n)
 old_bulk=json.loads((r/'build/fixtures/phase26/new-artifacts.json').read_text())[0]['files'];saved_changes=[]
 for n,row in old_bulk.items():
  p=r/'build/fixtures/phase27/preserved-phase26-bulk'/n
  if not p.exists()or p.stat().st_size!=row['bytes']or digest(p)!=row['sha256']:saved_changes.append(n)
 indexed=command(['git','ls-files']).splitlines();private=[n for n in indexed if n.split('/')[0]in{'game','build','references','logs','generated'}]
 full=json.loads((out/(args.label+'-result.json')).read_text());frozen=json.loads((out/(args.label+'-frozen.json')).read_text());source_changes=[n for n,h in frozen.items()if not(r/n).exists()or digest(r/n)!=h]
 source_file_set_changed={str(p.relative_to(r))for d in ('tools','tests','diagnostics','runtime','manifests')for p in(r/d).rglob('*')if p.is_file()and '__pycache__'not in str(p)}!=set(frozen)
 source_state=hashlib.sha256(json.dumps(frozen,sort_keys=True,separators=(',',':')).encode()).hexdigest();candidate=json.loads((out/(args.label+'-candidate.json')).read_text())
 artifacts={};bulk=r/'build/game-code/whole-game/objects'
 for n in old_bulk:
  p=bulk/n;artifacts[str(p.relative_to(r))]=dict(bytes=p.stat().st_size,sha256=digest(p))
 probe=json.loads((r/'build/fixtures/phase27/bulk-runtime/report.json').read_text())
 for row in probe['comparisons']:
  p=r/'build/fixtures/phase27/bulk-runtime'/(row['target']+'-'+row['driver_optimization']);key=str(p.relative_to(r))
  if key not in artifacts:artifacts[key]=dict(bytes=p.stat().st_size,sha256=digest(p))
  assert artifacts[key]['sha256']==row['binary_sha256']
  assert digest(bulk/('psychonauts-'+row['target']+'-O2.o'))==row['bulk_object_sha256']
 (out/(Path(args.report).stem+'-artifacts.json')).write_text(json.dumps(artifacts,indent=2)+'\n')
 addresses=[int(a,16)for a in re.findall(r'\{ 0x([0-9A-Fa-f]+)u, \(recomp_func_t\)',(bulk/'dispatch.c').read_text())]
 report=dict(timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),game_files=len(old),game_bytes=sum(x['size']for x in old.values()),game_changes=game_changes,executable_sha256=digest(r/'game/Psychonauts.exe'),references_unchanged=refs==oldrefs,references=refs,preserved_files=len(preserved),preserved_changes=preserved_changes,preserved_phase26_bulk_changes=saved_changes,bulk_preservation_method='Bit-identical cached-object reconstruction; current links intentionally differ after dispatch sorting',indexed_private=private,indexed_files=len(indexed),frozen_execution_files=len(frozen),source_changes=source_changes,source_file_set_changed=source_file_set_changed or full.get('source_file_set_changed',True),source_state_sha256=source_state,candidate_matches=source_state==candidate['source_state_sha256'],full_successful=full['successful'],full_tests=full['tests'],baseline_tests=full['baseline_test_ids'],retained_baseline_tests=full['retained_baseline_test_ids'],dispatch_entries=len(addresses),dispatch_unique_and_sorted=addresses==sorted(set(addresses)),new_nro=False,physical_switch_test=False)
 (out/args.report).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2));sys.exit(bool(game_changes or refs!=oldrefs or preserved_changes or saved_changes or private or source_changes or not report['candidate_matches']or not full['successful']or addresses!=sorted(set(addresses))or full['skips']or source_file_set_changed or full.get('source_file_set_changed',True)))

if __name__=="__main__":main()
