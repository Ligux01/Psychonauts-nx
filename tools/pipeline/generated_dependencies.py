"""Fresh dependency scans shared only across equivalent generated TU headers.

No persistent dependency cache: each build/optimization scans the real common
closure again. Per-function source/header contents remain separate object inputs.
Host sources, unity units, preprocessor bodies, macro includes and file-sensitive
closures take the existing complete fresh-scan path.
"""
import os,re,shlex
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
SENSITIVE=re.compile(r'\b(?:__FILE__|__FILE_NAME__|__BASE_FILE__|__TIMESTAMP__|__DATE__|__TIME__|__COUNTER__)\b')
INCLUDE=re.compile(r'^\s*#\s*include(?:_next)?\s+(.+)',re.M)
DECLS=re.compile(r'(?:\s*void\s+[A-Za-z_]\w*\(void\);\s*)*\Z')
def generated_body(body):
 # These definitions occur after the shared header, and cannot add includes.
 # Keep the translator's x87 macros on the fast path; other directives fall back.
 return all(re.match(r'^\s*#\s*(?:define|undef)\s+fp_(?:push|pop|top|st|st1)\b',line)
            for line in re.findall(r'^\s*#.*$',body,re.M))
def scan(sources,prologue,compiler,flags,includes,cwd,run,commands,stats):
 def fresh(items):
  calls=[[compiler,*flags,*includes,'-M',*map(str,items[n:n+128])]for n in range(0,len(items),128)];commands.extend(calls)
  with ThreadPoolExecutor(max_workers=min(4,os.cpu_count()or 1))as pool:outputs=list(pool.map(lambda args:run(args,cwd),calls))
  rows={}
  for output in outputs:
   for line in output.replace('\\\n','').splitlines():
    name,sep,deps=line.partition(':')
    if not sep or name in rows:raise ValueError('Ambiguous compiler dependency rule')
    rows[name]=shlex.split(deps)
  if set(rows)!={p.stem+'.o'for p in items}:raise ValueError('Incomplete compiler dependency scan')
  stats['dependency_sources_fresh']=stats.get('dependency_sources_fresh',0)+len(items)
  return rows
 family=[]
 for src in sources:
  hdr=src.with_suffix('.h');prefix='#define RECOMP_GENERATED_CODE\n#include "'+hdr.name+'"\n'
  if not src.name.startswith('function-')or not hdr.is_file():continue
  try:body=src.read_text();text=hdr.read_text()
  except (OSError,UnicodeError):continue
  if body.startswith(prefix)and generated_body(body[len(prefix):])and text.startswith(prologue)and DECLS.fullmatch(text[len(prologue):]):family.append(src)
 if len(family)<2:return fresh(sources)
 rep=family[0];rows=fresh([rep]);deps=rows[rep.stem+'.o'];own={rep.resolve(),rep.with_suffix('.h').resolve()}
 common=[n for n in deps if Path(n).resolve()not in own]
 family_names={p.name for p in family}|{p.with_suffix('.h').name for p in family}
 safe=True
 try:texts=[prologue]+[Path(n).read_text()for n in common]
 except (OSError,UnicodeError):return fresh(sources)
 for text in texts:
  if SENSITIVE.search(text):safe=False;break
  # C removes escaped newlines and comments before recognizing directives.
  pp=text.replace('\\\n','')
  pp=re.sub(r'/\*.*?\*/|//[^\n]*',' ',pp,flags=re.S)
  for include in INCLUDE.findall(pp):
   literal=re.match(r'[<"]([^>"]+)[>"]',include)
   if not literal or Path(literal[1]).name in family_names:safe=False;break
  if not safe:break
 if not safe:
  stats['dependency_projection_fallback']=stats.get('dependency_projection_fallback',0)+1
  return fresh(sources)
 for src in family:rows[src.stem+'.o']=[*common,str(src),str(src.with_suffix('.h'))]
 family_set=set(family)
 rows.update(fresh([p for p in sources if p not in family_set]))
 stats['dependency_sources_projected']=stats.get('dependency_sources_projected',0)+len(family)-1
 return rows
