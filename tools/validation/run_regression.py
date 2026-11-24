import sys,time,json,unittest,hashlib,os,datetime,argparse,re,faulthandler
from pathlib import Path
r=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description="Measured focused tests or complete frozen regression; logs remain in build/.")
parser.add_argument('--out',type=Path,required=True);parser.add_argument('--label',default='full');parser.add_argument('--baseline',type=Path);parser.add_argument('modules',nargs='*')
args=parser.parse_args();sys.path[:0]=[str(r/'build/recomp-deps'),str(r),str(r/'tests')];os.chdir(r)
sys.dont_write_bytecode=True;faulthandler.enable();os.environ.setdefault('PYTHONDONTWRITEBYTECODE','1');os.environ.setdefault('PYTHONFAULTHANDLER','1');os.environ.setdefault('TMPDIR',str(r/'build/tmp'));(r/'build/tmp').mkdir(parents=True,exist_ok=True)
os.environ['PYTHONPATH']=os.pathsep.join([str(r/'build/recomp-deps'),str(r),str(r/'tests'),os.environ.get('PYTHONPATH','')])
out=args.out.resolve();label=args.label;modules=args.modules
if not out.is_relative_to((r/'build').resolve())or not re.fullmatch(r'[A-Za-z0-9_.-]+',label):parser.error('Output must be under build/ and label must be a simple name')
if not modules and (args.baseline is None or not args.baseline.is_file()):parser.error('Full gate requires --baseline LOG to retain previous test IDs')
if not modules and any(os.environ.get(k)!='1'for k in('PSYCHONAUTS_RUN_REAL_TESTS','PSYCHONAUTS_RUN_ARM64_TESTS')):parser.error('Full gate requires real and ARM64 tests enabled')
out.mkdir(parents=True,exist_ok=True)
if any((out/(label+suffix)).exists()for suffix in('.log','-result.json','-frozen.json')):parser.error('Evidence label already exists; choose a new label')
progress=dict(stage='loading',passed=0,current=None)
def publish(stage,current=None):
    progress.update(stage=stage,current=current,timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    (out/(label+'-progress.json')).write_text(json.dumps(progress)+'\n')
    print(json.dumps(progress),flush=True)

import resource,functools,threading
from tools.contracts import cpp_startup_contract as CPP;from tools.contracts import guest_process as GP;from tools.validation import validate_sh2_backend as SB;from tools.validation import validate_sh2_calls as SC;from tools.pipeline import automatic_startup as AUTO;from tools.validation import validate_recomp as VR;from tools.contracts import startup_fixture as SF
metrics={};metric_lock=threading.Lock();builds=[];build_events=[]
def record(name,seconds):
    with metric_lock:
        row=metrics.setdefault(name,dict(calls=0,seconds=0.0));row['calls']+=1;row['seconds']+=seconds
def instrument(owner,name,label):
    original=getattr(owner,name)
    @functools.wraps(original)
    def wrapped(*args,**kw):
        started=time.monotonic()
        try:return original(*args,**kw)
        finally:record(label(*args,**kw) if callable(label) else label,time.monotonic()-started)
    setattr(owner,name,wrapped)
from tools.validation import validate_manifest as WM
for owner,name in ((WM.M,'validate'),(WM.D,'discover_real'),(WM.P,'configure'),(WM.S,'make_translator'),(WM.S,'load_backend'),(CPP.CppStartup,'prepare_runtime')):instrument(owner,name,'setup_'+name)
instrument(SF,'get','immutable_fixture_get')
instrument(CPP.CppStartup,'oracle','original_x86_oracle')
instrument(CPP.CppStartup,'compare','complete_register_memory_trace_comparison')
instrument(GP,'unicorn_snapshot','unicorn_full_memory_snapshot')
instrument(GP,'unicorn_process','unicorn_process_setup')
instrument(SB,'native',lambda *a,**kw:'qemu_native_execution_and_protocol' if kw.get('runner') else 'x86_64_native_execution_and_protocol')
instrument(AUTO,'prepare','startup_preparation')
command=VR.command
@functools.wraps(command)
def timed_command(args,*rest,**kw):
    start=time.monotonic()
    try:return command(args,*rest,**kw)
    finally:
        compiler=str(args[0])
        if compiler.endswith(('gcc','cc')):
            phase='dependency_scan' if '-M' in args else 'c_compile' if '-c' in args else 'native_link'
            record(phase,time.monotonic()-start)
VR.command=timed_command
compile_group=SC.compile_group
@functools.wraps(compile_group)
def timed_compile(*args,**kw):
    started=time.monotonic();utc=datetime.datetime.now(datetime.timezone.utc).isoformat()
    result=compile_group(*args,**kw)
    build_events.append(dict(name="builds",parent=label,target=kw.get("target","native"),start_utc=utc,end_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),seconds=time.monotonic()-started))
    if kw.get('incremental'):
        path=Path(args[2])/('build-cache-'+kw.get('target','native')+'.json')
        if path.exists():
            row=json.loads(path.read_text());builds.append({k:v for k,v in row.items() if k!='object_keys'})
    return result
SC.compile_group=timed_compile

class Result(unittest.TextTestResult):
    timings=[]
    def addSuccess(self,test):
        super().addSuccess(test);progress['passed']+=1
    def addFailure(self,test,err):
        super().addFailure(test,err);publish('FAIL',test.id())
    def addError(self,test,err):
        super().addError(test,err);publish('ERROR',test.id())
    def startTest(self,test):
        self.began=time.monotonic();super().startTest(test)
    def stopTest(self,test):
        self.timings.append(dict(test=test.id(),seconds=time.monotonic()-self.began));super().stopTest(test)
class Suite(unittest.TestSuite):
    setup=[]
    last_class=None
    def _handleClassSetUp(self,test,result):
        name=test.__class__.__module__+'.'+test.__class__.__name__
        if name!=Suite.last_class:Suite.last_class=name;publish('class_setup',name)
        before=time.monotonic();super()._handleClassSetUp(test,result);elapsed=time.monotonic()-before
        if elapsed>.01:self.setup.append(dict(test_class=test.__class__.__module__+"."+test.__class__.__name__,seconds=elapsed))
loader=unittest.TestLoader();loader.suiteClass=Suite
suite=loader.loadTestsFromNames(modules) if modules else loader.discover(str(r/"tests"))
if loader.errors:parser.error("Test selection/import failed before execution: "+"; ".join(loader.errors))
def ids(node):
    if isinstance(node,unittest.TestCase):return [node.id()]
    return [value for child in node for value in ids(child)]
import re
current_ids=set(ids(suite));old_ids=set(re.findall(r'^\w+ \(([^)]+)\)',(args.baseline.read_text()if args.baseline else ''),re.M))
if not modules and (not old_ids or not args.baseline.read_text().strip().endswith('OK')):raise ValueError('Baseline must be a complete successful verbose gate log')
if not modules and old_ids-current_ids:raise ValueError('Existing regression tests disappeared: '+str(sorted(old_ids-current_ids)))
files=[p for d in ("tools","tests","diagnostics","runtime","manifests") for p in (r/d).rglob("*") if p.is_file() and "__pycache__" not in str(p)]

frozen={str(p.relative_to(r)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
(out/(label+"-frozen.json")).write_text(json.dumps(frozen,indent=2))
source_identity=hashlib.sha256(json.dumps(frozen,sort_keys=True,separators=(',',':')).encode()).hexdigest()
import subprocess
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=r,text=True).strip()
index=Path(subprocess.check_output(['git','rev-parse','--git-path','index'],cwd=r,text=True).strip())
(out/(label+'-candidate.json')).write_text(json.dumps(dict(source_state_sha256=source_identity,head=head,index_sha256=hashlib.sha256(index.read_bytes()).hexdigest(),baseline=str(args.baseline)if args.baseline else None),indent=2)+'\n')
publish('frozen',source_identity)

start=time.monotonic()
with (out/(label+".log")).open("w",buffering=1) as log:
    result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=Result).run(suite)
report=dict(tests=result.testsRun,successful=result.wasSuccessful(),failures=len(result.failures),errors=len(result.errors),skips=len(result.skipped),wall_seconds=time.monotonic()-start,tests_by_time=sorted(result.timings,key=lambda x:-x["seconds"]),class_setup_by_time=sorted(Suite.setup,key=lambda x:-x["seconds"]),source_changes=[name for name,digest in frozen.items() if hashlib.sha256((r/name).read_bytes()).hexdigest()!=digest])
report['baseline_test_ids']=len(old_ids);report['retained_baseline_test_ids']=len(old_ids&current_ids);report['added_test_ids']=sorted(current_ids-old_ids)
for module in list(sys.modules.values()):
    cls=getattr(module,'OriginalEngineDirectory',None)if module else None
    if cls is not None and hasattr(cls,'oracles'):report['directory_oracle_reuse']=dict(computed=len(cls.oracles),reused=cls.oracle_hits)
report['source_state_sha256']=hashlib.sha256(json.dumps(frozen,sort_keys=True,separators=(',',':')).encode()).hexdigest()
current_files={str(p.relative_to(r))for d in ('tools','tests','diagnostics','runtime','manifests')for p in(r/d).rglob('*')if p.is_file()and '__pycache__'not in str(p)}
report['source_file_set_changed']=current_files!=set(frozen)
report['fixture_cache_note']='These counters can be reset by tests; not whole-run hit/miss totals. Setup timings are measured separately.'
report.update(build_stages=build_events,stage_metrics=metrics,build_cache_runs=builds,fixture_cache=dict(SF.STATS),peak_self_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,largest_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
(out/(label+"-result.json")).write_text(json.dumps(report,indent=2))
publish('complete')
print(json.dumps({k:report[k]for k in ('tests','successful','failures','errors','skips','wall_seconds','source_changes','source_state_sha256')},indent=2),flush=True)
sys.exit(not result.wasSuccessful() or bool(report["source_changes"])or report["source_file_set_changed"]or(not modules and bool(report["skips"])))
