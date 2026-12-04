"""Readonly Windows namespace facts and independent enumeration oracle.

The immutable metadata is captured by real Windows/x86, not invented from POSIX
ctime. Native providers verify returned paths/type/size against the owned tree.
"""
import json,hashlib,struct,functools,os
from pathlib import Path
from tools.validation.validate_recomp import ROOT
SNAPSHOT=ROOT/'build/fixtures/phase25/windows-game-find.json'
def identity(root):
    return [(str(f.relative_to(root)),f.is_dir(),f.stat().st_size if f.is_file()else 0,f.stat().st_mtime_ns)for f in sorted(root.rglob('*'))if not f.is_symlink()]
def load():
    root=ROOT/'game';path=SNAPSHOT.with_name('namespace-identity.json');now=identity(root)
    if any(f.is_symlink()for f in root.rglob('*')):raise ValueError('Readonly namespace does not admit links')
    if path.exists():
        if json.loads(path.read_text())!=[list(x)for x in now]:raise ValueError('Owned namespace changed; recapture metadata')
    else:path.write_text(json.dumps(now,separators=(',',':')))
    result=json.loads(SNAPSHOT.read_text(encoding='utf-8-sig'));assert result['pointer_bits']==32
    for directory in result['directories']:
        for row in directory['entries']:
            raw=bytes.fromhex(row['data']);name=raw[44:304].split(b'\0')[0].decode('ascii');assert name==row['name'] and len(raw)==320
            row['header']=raw[:36].hex();row['alternate']=raw[304:318].split(b'\0')[0].decode('ascii')
    seen=set()
    for directory in result['directories']:
        relative=directory['path'];folder=root/relative
        if normalize(relative.encode())!=relative or relative.lower()in seen or not folder.is_dir():raise ValueError('invalid captured directory')
        seen.add(relative.lower());actual={f.name for f in folder.iterdir()};captured=set()
        for row in directory['entries']:
            name=row['name'];header=bytes.fromhex(row['header']);attr=struct.unpack_from('<I',header)[0]
            if attr&0x400:raise ValueError('reparse entry unsupported')
            if name in ('.','..'):continue
            if '/'in name or '\\'in name or name in captured:raise ValueError('invalid captured entry')
            captured.add(name);f=folder/name
            hi,lo=struct.unpack_from('<II',header,28)
            if f.is_symlink()or bool(attr&16)!=f.is_dir()or(not(attr&16)and(not f.is_file()or f.stat().st_size!=(hi<<32|lo))):raise ValueError('captured entry changed')
        if actual!=captured:raise ValueError('captured directory membership changed')
    expected={''}|{str(f.relative_to(root))for f in root.rglob('*')if f.is_dir()}
    if seen!={x.lower()for x in expected}:raise ValueError('captured directory set changed')
    return result
def emit(snapshot,destination):
    dirs=snapshot['directories'];rows=[]
    for i,d in enumerate(dirs):
        for row in d['entries']:
            fields=','.join(str(x)for x in bytes.fromhex(row['header']))
            rows.append('{%du,{%s},%s,%s}'%(i,fields,json.dumps(row['name']),json.dumps(row['alternate'])))
    source='struct cpp_find_entry {uint32_t directory;unsigned char header[36];char name[260],alternate[14];};\n'
    source+='static const char *const cpp_find_directories[]={'+','.join(json.dumps(d['path'])for d in dirs)+'};\n'
    source+='static const struct cpp_find_entry cpp_find_entries[]={'+','.join(rows)+'};\n'
    (Path(destination)/'directory_data.inc').write_text(source)
def expression(pattern):
    p=pattern.lower().rstrip('.') if not pattern.endswith('*.') else pattern.lower()
    if p in ('*','*.*'):return '*'
    out=[]
    for i,c in enumerate(p):
        if c=='.' and i==len(p)-1 and i and p[i-1]=='*':out[-1]='<'
        elif c=='.' and i+1<len(p) and p[i+1] in '*?':out.append('"')
        elif c=='?':out.append('>')
        elif c=='*'and i+1<len(p)and p[i+1]=='.':out.append('<')
        else:out.append(c)
    return ''.join(out)
def match(pattern,name):
    p=expression(pattern);s=''if name in ('.','..')else name.lower()
    @functools.lru_cache(None)
    def walk(i,j):
        if i==len(p):return j==len(s)
        c=p[i]
        if c=='*':return walk(i+1,j)or(j<len(s)and walk(i,j+1))
        if c=='<':return walk(i+1,j)or(j<len(s)and (s[j]!='.'or j<s.rfind('.'))and walk(i,j+1))
        if c=='>':return walk(i+1,j+(j<len(s)and s[j]!='.'))
        if c=='"':return (j==len(s)and walk(i+1,j))or(j<len(s)and s[j]=='.'and walk(i+1,j+1))
        return j<len(s)and c==s[j]and walk(i+1,j+1)
    return walk(0,0)
def normalize(text,cwd=b'C:\\Psychonauts'):
    text=text.replace(b'\\',b'/');cwd=cwd.replace(b'\\',b'/')
    if b':'in text:
        if text[:len(cwd)].lower()!=cwd.lower()or(text[len(cwd):len(cwd)+1]not in (b'',b'/')):raise ValueError('outside readonly drive')
        text=text[len(cwd):].lstrip(b'/')
    elif text.startswith(b'/'):raise ValueError('outside readonly drive')
    parts=[]
    for item in text.split(b'/'):
        if item in (b'',b'.'):continue
        if item==b'..':
            if not parts:raise ValueError('outside readonly root')
            parts.pop();continue
        if any(c<32 or c>=128 or c in b':"< >|'.replace(b' ',b'')for c in item):raise ValueError('unsupported path')
        parts.append(item)
    return b'/'.join(parts).decode('ascii')
class Search:
    def __init__(self,snapshot):self.directories=snapshot['directories'];self.handles={};self.serial=0
    def attributes(self,path):
        path=normalize(path)
        if not path or any(c in path for c in '*?')or any(c.endswith(('.', ' '))for c in path.split('/')):raise ValueError('unreviewed attribute path')
        parent,_,name=path.rpartition('/')
        directory=next((d for d in self.directories if d['path'].lower()==parent.lower()),None)
        if directory is None:return 0xffffffff,3
        entries=[r for r in directory['entries']if r['name'].lower()==name.lower()or(r.get('alternate')and r['alternate'].lower()==name.lower())]
        if len(entries)>1:raise ValueError('ambiguous attribute path')
        return (struct.unpack_from('<I',bytes.fromhex(entries[0]['header']))[0],None)if entries else(0xffffffff,2)
    def first(self,pattern):
        path=normalize(pattern);parent,_,mask=path.rpartition('/')
        if not mask:return 0xffffffff,2,None
        directory=next((d for d in self.directories if d['path'].lower()==parent.lower()),None)
        if directory is None:return 0xffffffff,3,None
        entries=[dict(r,directory=directory['path'])for r in directory['entries']if match(mask,r['name'])or(r.get('alternate')and match(mask,r['alternate']))]
        if not entries:return 0xffffffff,2,None
        if len(self.handles)>=8 or self.serial>0x100000:raise ValueError('search handle capacity')
        h=0x0f090100+16*self.serial;self.serial+=1;self.handles[h]=iter(entries)
        _,_,row=self.next(h);return h,None,row
    def next(self,h):
        if h not in self.handles:return 0,6,None
        row=next(self.handles[h],None)
        return (1,None,row)if row is not None else(0,18,None)
    def close(self,h):
        if h not in self.handles:return 0,6
        del self.handles[h];return 1,None
    @staticmethod
    def writes(row):
        return [(0,bytes.fromhex(row['header'])),(44,row['name'].encode()+b'\0'),(304,row['alternate'].encode()+b'\0')]

def ascii_stricmp(left,right):
    for i in range(max(len(left),len(right))+1):
        a=left[i]if i<len(left)else 0;b=right[i]if i<len(right)else 0
        if a>=128 or b>=128:raise ValueError('unreviewed locale byte')
        x=a+32 if 65<=a<=90 else a;y=b+32 if 65<=b<=90 else b
        if x!=y or not a or not b:return (x-y)&0xffffffff
    raise AssertionError('missing terminator')
