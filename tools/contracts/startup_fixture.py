"""Bounded in-process reuse of immutable decoded startup fixtures.

Oracle executions, service providers, vectors and native runs remain fresh.
No Unicorn object, file handle, result or mutable adapter is cached.
"""
import copy,hashlib,json,os
from collections import OrderedDict
from tools.pipeline import automatic_startup as B;from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
_CACHE=OrderedDict()
STATS=dict(hits=0,misses=0)
def clear():_CACHE.clear();STATS.update(hits=0,misses=0)
def fingerprint(count,budgets,data):
    # Rehash content, not mtimes: same-size edits and transitive source changes
    # invalidate. Include every local preparation/oracle module and upstream
    # Python module, manifests and the trusted function-boundary table.
    paths=[p for base in (V.ROOT/'tools',W.S.XR/'tools',V.ROOT/'manifests') for p in sorted(base.rglob('*')) if p.is_file() and p.suffix in ('.py','.json')]
    paths.append(B.R.DECOMP/'engine/functions.csv')
    inputs=[(str(p),V.digest(p)) for p in paths]
    if budgets.get("directory_services"):
        from tools.contracts.directory_contract import SNAPSHOT,load
        load()
        inputs.append((str(SNAPSHOT),V.digest(SNAPSHOT)))
    return hashlib.sha256(json.dumps([count,budgets,hashlib.sha256(data).hexdigest(),inputs,
        sorted((k,v) for k,v in os.environ.items() if k.startswith('PSYCHONAUTS_'))],sort_keys=True).encode()).hexdigest()
def get(count,budgets):
    import capstone as C,pefile
    from tools.contracts.cpp_startup_contract import CppStartup
    data=B.R.verify_input()
    for repo,pin in ((W.S.SH2,W.S.PIN),(B.R.DECOMP,B.R.MAP_REVISION)):
        if V.command(['git','-C',repo,'rev-parse','HEAD'],V.ROOT).strip()!=pin:raise ValueError('Fixture reference revision changed')
    key=fingerprint(count,budgets,data)
    row=_CACHE.get(key)
    if row is not None and row['path'].exists() and V.digest(row['path'])==row['manifest_hash']:
        STATS['hits']+=1;_CACHE.move_to_end(key)
        plan=copy.deepcopy(row['plan']);manifest=copy.deepcopy(row['manifest'])
        M.CONTRACTS[B.ID]=copy.deepcopy(row['contract']);M.validate(manifest)
        adapter=CppStartup(plan,manifest,copy.deepcopy(row['base']))
        from tools.contracts import cpp_startup_contract as T
        T.INITIALIZER=adapter
        return adapter,plan,row['path'],row['code'],row['instructions']
    STATS['misses']+=1
    plan,path=B.prepare(count,**budgets);adapter=W.process_adapter(B.ID);manifest=M.load(path)
    pe=pefile.PE(data=data)
    try:code={int(f['address'],16):pe.get_data(int(f['address'],16)-0x400000,f['size']) for f in manifest['functions'].values()}
    finally:pe.close()
    md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
    instructions={a:list(md.disasm(raw,a)) for a,raw in code.items()}
    _CACHE[key]=dict(plan=copy.deepcopy(plan),manifest=copy.deepcopy(manifest),contract=copy.deepcopy(M.CONTRACTS[B.ID]),base=copy.deepcopy(adapter.base),path=path,manifest_hash=V.digest(path),code=code,instructions=instructions)
    _CACHE.move_to_end(key)
    while len(_CACHE)>3:_CACHE.popitem(last=False)
    return adapter,plan,path,code,instructions
