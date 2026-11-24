"""Finite shared clock inputs; units and conversion are independent of game code."""
import struct
from tools.contracts import guest_process as P;from tools.contracts import initializer_spec as J
BASE=J.CRT+0x300
MAGIC=0x54494D45
MAX_EVENTS=64
BILLION=1_000_000_000
MASK=(1<<64)-1
PROFILES=("standard","retry","wrap","high","threshold","engine","matrix")
def profile(name,index=0):
    if name not in PROFILES:raise ValueError("Unknown timing profile.")
    if name=="matrix":name=PROFILES[index%5]
    qhz,thz,qbase,tbase=1_000_000_000,2_400_000_000,1_000_000_000+index*1000003,5_000_000_000+index*999983
    times=[0,1000,60_000_000,60_001_000]
    if name=="engine":times+=[60_001_000+1_000_000*i for i in range(1,61)]
    if name=="retry":times=[0,1000,20_000_000,20_001_000,21_000_000,21_001_000,101_000_000,101_001_000]
    if name=="threshold":times=[0,1000,50_000_000,50_001_000,51_000_000,51_001_000,151_000_000,151_001_000]
    if name=="wrap":
        qhz,qbase,tbase=10_000_000,(1<<32)-15_000_000,(1<<64)-5_000_000_000
        times=[0,1000,3_000_000_000,3_000_001_000]
    if name=="high":times=[(1<<60)+v for v in times];qbase=12345;tbase=(1<<63)+17;thz=3_600_000_000
    return dict(qpc_hz=qhz,tsc_hz=thz,qpc_epoch=qbase,tsc_epoch=tbase,times_ns=times)
def validate(d):
    ts=d["times_ns"];qhz=d["qpc_hz"];thz=d["tsc_hz"]
    if not 0<qhz<=0xffffffff or not 0<thz<=0xffffffff or not 1<=len(ts)<=MAX_EVENTS:raise ValueError("clock_frequency_or_count")
    if not 0<=d["qpc_epoch"]<(1<<63) or not 0<=d["tsc_epoch"]<=MASK:raise ValueError("clock_epoch")
    if any(not 0<=t<(1<<63) for t in ts) or any(b<=a for a,b in zip(ts,ts[1:])):raise ValueError("clock_nonmonotonic")
    q=[d["qpc_epoch"]+t*qhz//BILLION for t in ts]
    cycles=[t*thz//BILLION for t in ts]
    if q[-1]>=(1<<63) or any(b<=a for a,b in zip(q,q[1:])) or any(b<=a for a,b in zip(cycles,cycles[1:])):raise ValueError("clock_progress_or_overflow")
    if cycles[-1]-cycles[0]>=(1<<63):raise ValueError("clock_ambiguous_tsc_wrap")
    return d
def write(p,m,name,index):
    d=validate(profile(name,index));off=P.memory_offset(p,BASE,32+8*MAX_EVENTS,P.R|P.W)
    raw=struct.pack("<4I2Q",MAGIC,d["qpc_hz"],d["tsc_hz"],len(d["times_ns"]),d["qpc_epoch"],d["tsc_epoch"])
    raw+=struct.pack("<"+"Q"*len(d["times_ns"]),*d["times_ns"])
    m[off:off+32+8*MAX_EVENTS]=raw+bytes(32+8*MAX_EVENTS-len(raw))
def read(u):
    magic,qhz,thz,count,qbase,tbase=struct.unpack("<4I2Q",u.mem_read(BASE,32))
    if magic!=MAGIC or not 1<=count<=MAX_EVENTS:raise ValueError("clock_magic_or_count")
    ts=list(struct.unpack("<"+"Q"*count,u.mem_read(BASE+32,count*8)))
    return validate(dict(qpc_hz=qhz,tsc_hz=thz,qpc_epoch=qbase,tsc_epoch=tbase,times_ns=ts))
def tick_ms(d,consumed):
    """GetTickCount: the shared clock at the latest consumed sample, without consuming one."""
    index=min(max(consumed-1,0),len(d["times_ns"])-1)
    return (d["qpc_epoch"]*1000//d["qpc_hz"]+d["times_ns"][index]//1_000_000)&0xffffffff
def value(d,index,kind):
    if not 0<=index<len(d["times_ns"]):raise ValueError("clock_exhausted")
    hz,epoch=(d["qpc_hz"],d["qpc_epoch"]) if kind==1 else (d["tsc_hz"],d["tsc_epoch"])
    return (epoch+d["times_ns"][index]*hz//BILLION)&MASK
