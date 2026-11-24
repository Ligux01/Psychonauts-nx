"""Reached VC90 fopen(r) missing-file path; successful streams remain guarded.

No FILE pointer is issued on failure. Guest CRT errors are separate from host
errno and apply only to the currently supported original startup thread.
"""
from tools.contracts import userdata_contract as U
class ConfigStreams:
 def __init__(self,tib):self.tib=tib;self.errno=0;self.doserrno=0;self.events=[]
 def open(self,tib,path,mode):
  if tib!=self.tib or not tib:raise ValueError('unadmitted CRT guest thread')
  if mode!=b'r':raise ValueError('unadmitted CRT stream mode')
  name=U.leaf_name(path);_,exists=U.resolve(path)
  if exists:raise ValueError('existing userdata CRT stream is not yet admitted')
  root=U.ROOT/'game'
  if not root.is_dir()or root.is_symlink():raise ValueError('unavailable owned game root')
  matches=[p for p in root.iterdir()if p.name.lower()==name.lower()]
  if matches:raise ValueError('existing/ambiguous packaged CRT stream is not yet admitted')
  self.errno=self.doserrno=2;self.events.append(dict(name=name,mode='r',result=0,errno=2,doserrno=2,last_error=2));return 0
