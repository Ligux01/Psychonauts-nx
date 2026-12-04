"""Owned writable leaf-file namespace; independent host oracle for Win32 I/O.

Reset means allocate a fresh marked directory. Existing directories are retained.
Unreviewed subdirectories, flags and metadata enumeration stop before effects.
"""
import os,stat,tempfile
from pathlib import Path
from tools.validation.validate_recomp import ROOT
from tools.contracts.directory_contract import normalize
MARKER=b'Psychonauts-NX isolated userdata v1\n'
ARITIES={'WriteFile':5,'FlushFileBuffers':1,'SetEndOfFile':1,'GetFileSize':2,'CloseHandle':1}
def new_namespace():
 base=ROOT/'build/fixtures/phase26/userdata';base.mkdir(parents=True,exist_ok=True)
 root=Path(tempfile.mkdtemp(prefix='run-',dir=base));(root/'.nx-owner').write_bytes(MARKER);return root
def root_path():
 root=Path(os.environ['PSYCHONAUTS_USERDATA_ROOT'])
 if root.is_symlink()or not root.resolve().is_relative_to((ROOT/'build').resolve())or root.resolve()==(ROOT/'build').resolve():raise ValueError('userdata ownership root')
 marker=root/'.nx-owner'
 if marker.is_symlink()or marker.read_bytes()!=MARKER:raise ValueError('userdata ownership marker')
 return root.resolve()
# Crash-safe writes (runtime/guest/userdata_fixture.h): a handle with write access works on
# NAME.nx-new (a copy of NAME, empty for CREATE_ALWAYS), every handle opened meanwhile shares it,
# and the last close renames it via NAME.nx-done over NAME. The game never sees those names.
def pending_name(name):
 return name.lower().endswith(('.nx-new','.nx-done'))and len(name)>len('.nx-new')
def leaf_name(raw):
 name=normalize(raw)
 if not name or '/'in name or any(c in name for c in '*?')or name.endswith(('.', ' '))or name.lower() in ('.nx-owner','.nx-deleted','.nx-deleted.new')or pending_name(name):raise ValueError('unreviewed userdata path')
 # DOS device aliases have no ordinary file contract.
 if name.split('.')[0].upper()in {'CON','PRN','AUX','NUL',*('COM'+str(i)for i in range(1,10)),*('LPT'+str(i)for i in range(1,10))}:raise ValueError('device path')
 return name
def resolve(raw):
 name=leaf_name(raw);root=root_path();matches=[x for x in root.iterdir()if x.name.lower()==name.lower()]
 if len(matches)>1:raise ValueError('ambiguous userdata case')
 path=matches[0]if matches else root/name
 if matches and(path.is_symlink()or not path.is_file()):raise ValueError('userdata link/type')
 return path,bool(matches)
def invoke(ref,name,args,text,read,put,check):
 def output(address,count):
  if not address or not check(address,count):raise ValueError('userdata pointer')
 def item(handle):
  i=(handle-0x0f080100)//16
  return ref.file_handles[i]if handle>=0x0f080100 and(handle-0x0f080100)%16==0 and i<len(ref.file_handles)else None
 if name=='CreateFileA':
  _,access,share,security,creation,flags,template=args
  if access not in(0x40000000,0x80000000,0xc0000000)or share&~3 or security or creation not in(2,3)or flags!=0x80 or template or(creation==2 and not access&0x40000000):raise ValueError('unreviewed userdata CreateFile flags')
  path,exists=resolve(text(args[0]));index=next((i for i,x in enumerate(ref.file_handles)if not x['words'][0]),len(ref.file_handles))
  if index>=8:raise ValueError('file handle capacity')
  for x in ref.file_handles:
   if x.get('userdata')and x['file']and str(x['path']).lower()==str(path).lower():
    old=x['words'][6];sh=x['share']
    if(access&0x80000000 and not sh&1)or(access&0x40000000 and not sh&2)or(old&0x80000000 and not share&1)or(old&0x40000000 and not share&2):ref.file_totals[1]+=1;return 0xffffffff,32
  copy=str(path)+'.nx-new';pending=any(x.get('userdata')and x['file']and x.get('pending')and str(x['path']).lower()==str(path).lower()for x in ref.file_handles)
  exists=exists or pending
  if not exists and creation==3:ref.file_totals[1]+=1;return 0xffffffff,2
  if pending:
   fd=os.open(copy,os.O_RDWR|os.O_NOFOLLOW)
   if creation==2:os.ftruncate(fd,0)
  elif access&0x40000000:
   fd=os.open(copy,os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
   if exists and creation==3:os.write(fd,Path(path).read_bytes());os.lseek(fd,0,os.SEEK_SET)
   pending=True
  else:
   fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
  file=os.fdopen(fd,'r+b'if pending else'rb',buffering=0);size=os.fstat(file.fileno()).st_size;h=0x0f080100+16*index
  x=dict(file=file,path=str(path),userdata=True,pending=pending,share=share,words=[1,h,0,0,size&0xffffffff,size>>32,access,flags])
  if index==len(ref.file_handles):ref.file_handles.append(x)
  else:ref.file_handles[index]=x
  ref.file_totals[0]+=1;return h,(183 if exists else 0)if creation==2 else None
 x=item(args[0])
 if x is None or not x['file']:return (0xffffffff if name=='GetFileSize'else 0),6
 if not x.get('userdata'):raise ValueError('unreviewed non-userdata handle')
 file=x['file'];access=x['words'][6]
 if name in('WriteFile','ReadFile'):
  h,buffer,count,returned,overlap=args
  if overlap or count>8*1024*1024:raise ValueError('unreviewed asynchronous/large IO')
  output(returned,4)
  if count and not check(buffer,count,1 if name=='WriteFile'else 3):raise ValueError('userdata buffer pointer')
  put(returned,[0])
  if not access&(0x40000000 if name=='WriteFile'else 0x80000000):return 0,5
  if name=='WriteFile':
   raw=read(buffer,count);n=file.write(raw);ref.file_totals[7]=(ref.file_totals[7]+n)&0xffffffff
  else:
   raw=file.read(count);n=len(raw)
   if raw:ref.userdata_write(buffer,raw)
   total=ref.file_totals[4]+(ref.file_totals[5]<<32)+n;ref.file_totals[4:6]=[total&0xffffffff,total>>32];ref.file_totals[3]+=1
  put(returned,[n]);position=file.tell();size=os.fstat(file.fileno()).st_size;x['words'][2:6]=[position&0xffffffff,position>>32,size&0xffffffff,size>>32];return 1,None
 if name=='FlushFileBuffers':
  if not access&0x40000000:return 0,5
  file.flush();os.fsync(file.fileno());return 1,None
 if name=='SetEndOfFile':
  if not access&0x40000000:return 0,5
  file.truncate(file.tell());size=os.fstat(file.fileno()).st_size;x['words'][4:6]=[size&0xffffffff,size>>32];return 1,None
 if name=='GetFileSize':
  if args[1]:output(args[1],4)
  size=os.fstat(file.fileno()).st_size
  if args[1]:put(args[1],[size>>32])
  return size&0xffffffff,None
 if name=='CloseHandle':
  if x.get('pending'):file.flush();os.fsync(file.fileno())
  file.close();x['file']=None;x['words'][0]=0;ref.file_totals[2]+=1
  if x.pop('pending',False)and not any(y.get('userdata')and y['file']and y.get('pending')and y['path'].lower()==x['path'].lower()for y in ref.file_handles):
   done=x['path']+'.nx-done';os.rename(x['path']+'.nx-new',done)
   if os.path.lexists(x['path']):os.unlink(x['path'])
   os.rename(done,x['path'])
  return 1,None
 raise ValueError('unreviewed userdata service')

def guard_enumeration(pattern):
 from tools.contracts.directory_contract import match
 path=normalize(pattern);parent,_,mask=path.rpartition('/')
 if not parent and any(f.name not in ('.nx-owner','.nx-deleted','.nx-deleted.new')and not pending_name(f.name)and match(mask,f.name)for f in root_path().iterdir()):raise ValueError('userdata enumeration needs typed Windows metadata')
