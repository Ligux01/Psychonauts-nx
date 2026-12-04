"""Prepare owned synthetic capture inputs beneath ignored build/. No DLL copying."""
import json
from tools.validation.validate_recomp import ROOT
def prepare():
    out=ROOT/'build/fixtures/phase24';out.mkdir(parents=True,exist_ok=True)
    for filename,fixture in [('format-cases.json','vc90_snprintf.json'),('secure-format-cases.json','vc90_vsprintf_s.json')]:
        rows=json.loads((ROOT/'tests/data'/fixture).read_text())['results']
        (out/filename).write_text(json.dumps([{k:row[k]for k in ('id','format','args','count')}for row in rows],indent=2))
    rows=json.loads((ROOT/'tests/data/vc90_null_queries.json').read_text())['exports']['_snprintf']
    (out/'null-format-cases.json').write_text(json.dumps([{k:row[k]for k in ('id','format','args','count')}for row in rows],indent=2))
    (out/'vc90.manifest').write_text('''<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity version="1.0.0.0" processorArchitecture="x86" name="Psychonauts.Owned.FormatProbe" type="win32"/><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.VC90.CRT" version="9.0.30729.9635" processorArchitecture="x86" publicKeyToken="1fc8b3b9a1e18e3b"/></dependentAssembly></dependency></assembly>''')
    matrix=out/'format-matrix';matrix.mkdir(exist_ok=True)
    (matrix/'vc90.manifest').write_bytes((out/'vc90.manifest').read_bytes())
    rows=json.loads((ROOT/'tests/data/vc90_format_matrix.json').read_text())['results']
    cases=[{k:row[k]for k in ('id','format','args','count')}for row in rows]
    for name in ('format-cases.json','secure-format-cases.json'):(matrix/name).write_text(json.dumps(cases,indent=2))
    return out
if __name__=='__main__':print(prepare())
