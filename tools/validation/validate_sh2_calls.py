#!/usr/bin/env python3
"""Synthetic multi-function differential validation of the existing SH2 ABI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.validation import validate_sh2_backend as S
from tools.validation import validate_recomp as V
from tools.pipeline import prepare_executable as P
from tools.pipeline.arm64_audit import target_settings, binary_name, ToolchainUnavailable, lto_enabled, lto_compile_flags, lto_link_flags

BUILD=V.ROOT/"build/test-work/sh2-calls"
OBJECT_CACHE=V.ROOT/"build/cache/native-object-cache"
SEED=0x50535943
NAMES=("caller_direct","caller_indirect","callee_cdecl","callee_stdcall")


def build(*,indirect_frame_fix=True,target="native"):
    import capstone
    if V.command(["git","-C",S.SH2,"rev-parse","HEAD"],V.ROOT).strip()!=S.PIN:
        raise RuntimeError("SH2 revision changed.")
    BUILD.mkdir(parents=True,exist_ok=True)
    V.command(["as","--32","-o",BUILD/"fixture.o",V.ROOT/"tests/recomp/sh2_calls.S"],BUILD)
    V.command(["ld","-m","elf_i386","-Ttext",hex(V.CODE),"-e","caller_direct",
               "-o",BUILD/"fixture.elf",BUILD/"fixture.o"],BUILD)
    V.command(["objcopy","-O","binary","--only-section=.text",BUILD/"fixture.elf",BUILD/"fixture.bin"],BUILD)
    symbols=V.command(["nm","-S","--defined-only",BUILD/"fixture.elf"],BUILD)
    functions={}
    for line in symbols.splitlines():
        fields=line.split()
        if len(fields)==4 and fields[3] in NAMES:
            functions[fields[3]]={"start":int(fields[0],16),"size":int(fields[1],16)}
    if set(functions)!=set(NAMES):raise RuntimeError("Missing synthetic symbols.")
    code=(BUILD/"fixture.bin").read_bytes()
    V.write_synthetic_pe(code,BUILD/"fixture.exe")
    P.prepare_file(BUILD/"fixture.exe",BUILD/"fixture.xbe")
    config,xbe=P.configure(BUILD/"fixture.xbe")
    _,translator=S.load_backend()
    db={v["start"]:{"start":hex(v["start"]),"end":v["start"]+v["size"],
                   "size":v["size"],"_addr":v["start"],"name":f"sub_{v['start']:08X}"}
        for v in functions.values()}
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    md.detail=True
    instructions={}
    for name,fn in functions.items():
        start=fn["start"];raw=code[start-V.CODE:start-V.CODE+fn["size"]]
        ins=list(md.disasm(raw,start))
        if sum(i.size for i in ins)!=fn["size"]:raise RuntimeError("Incomplete fixture decoding.")
        instructions[name]=ins
    ft=S.make_translator(xbe.raw_data,db,trace_functions=set(db),indirect_frame_fix=indirect_frame_fix)
    header=S.XR/"templates/runtime/recomp_types.h"
    bodies=[]
    for start,info in sorted(db.items()):
        body=ft.translate_function(start,info)
        if not body or "RECOMP_UNIMPL" in body:raise RuntimeError("Unsupported fixture translation.")
        symbol=re.search(r"void\s+(\w+)\(void\)",body)
        if not symbol:raise RuntimeError("Unexpected generated ABI.")
        bodies.append((start,symbol.group(1),body))
    config_text=(
        "\n".join(f"#define {n.upper()} 0x{functions[n]['start']:x}u" for n in NAMES)+
        f"\n#define CODE_LO 0x{V.CODE:x}u\n#define CODE_HI 0x{V.CODE+len(code):x}u\n")
    commands=compile_group(bodies,translator,BUILD,config_text,target=target)
    return code,functions,instructions,commands


def whole_game_objects(folder,destination,compiler,cflags,header,target,opt):
    """Objects that add the whole-game build (tools/pipeline/regenerate_game.py --live-calls) to a
    start-up program: every translated function unit, and that build's dispatch table renamed
    to bulk_lookup so the start-up table stays authoritative for its own functions."""
    folder=Path(folder)/"objects"
    units=sorted(folder.glob("unit-*-%s-%s.o"%(target,opt)))
    if not units:raise ValueError("No whole-game objects for %s %s in %s"%(target,opt,folder))
    renamed=[("recomp_"+name,"bulk_"+name)for name in("lookup","dispatch_init","dispatch_flat_bytes","get_count","call_all")]
    table=destination/("bulk-dispatch-%s-%s.o"%(target,opt))
    V.command([compiler,"-std=c11",*cflags,"-"+opt,*["-D%s=%s"%pair for pair in renamed],
               "-I",str(header.parent),"-I",str(folder),"-c",str(folder/"dispatch.c"),"-o",str(table)],destination)
    return [*units,table]

def sound_dll_objects(folder,destination,compiler,cflags,header,target,opt):
    """The sound DLLs' objects (tools/sound/build_dlls.py, roadmap M6) for the game program: their
    units and their dispatch table renamed to sound_lookup (runtime/guest/sound_dll_fixture.h)."""
    folder=Path(folder)/"objects"
    units=sorted(folder.glob("unit-*-%s-%s.o"%(target,opt)))
    if not units:raise ValueError("No sound DLL objects for %s %s in %s"%(target,opt,folder))
    renamed=[("recomp_"+name,"sound_"+name)for name in("lookup","dispatch_init","dispatch_flat_bytes","get_count","call_all")]
    table=destination/("sound-dispatch-%s-%s.o"%(target,opt))
    V.command([compiler,"-std=c11",*cflags,"-"+opt,*["-D%s=%s"%pair for pair in renamed],
               "-I",str(header.parent),"-I",str(folder),"-c",str(folder/"dispatch.c"),"-o",str(table)],destination)
    return [*units,table]

def headless(target):
    """True when a desktop game program is built without a GPU (PSYCHONAUTS_HEADLESS=1)."""
    return target=="native"and os.environ.get("PSYCHONAUTS_HEADLESS")=="1"and bool(os.environ.get("PSYCHONAUTS_GAME_PROGRAM"))

def headless_binary(binary):
    """Path of the headless variant of a desktop game program binary."""
    return binary.with_name(binary.name+"-headless")

def graphics_host_objects(destination,compiler,cflags,target,opt):
    """Objects and link flags of the in-process graphics host (runtime/d3d9/) and the Bink
    movie code (runtime/video/) for the game program: SDL2, OpenGL and FFmpeg on the desktop
    target; the no-GPU variant for ARM64 under QEMU, with FFmpeg's decoder when the aarch64
    libraries are installed (then the program must be linked dynamically: third value False).
    An object is rebuilt only when its command or any file in the host's source folders changed."""
    from tools.graphics import native_host as N
    # Horizon (target "switch"): SDL2 with Mesa's OpenGL like the desktop, FFmpeg from the
    # Switch portlibs, and the program's entry, runtime/switch/switch_main.c.
    switch=target=="switch"
    # PSYCHONAUTS_HEADLESS=1 (desktop only): the no-GPU platform, for fast runs that hunt
    # stops; the program is linked as a separate "-headless" binary (see headless_binary).
    gpu=target=="switch" or(target=="native"and not headless(target))
    # Bink pictures need FFmpeg; without it the run stops at the first decoded frame.
    ffmpeg=N.ffmpeg_flags(target)
    decoder=ffmpeg is not None
    folders=[N.D3D9,N.SHADERS,N.SHADERS/"vendor",N.VIDEO]+([V.ROOT/"runtime/switch"]if switch else[])
    inputs=[(str(p.relative_to(V.ROOT)),V.digest(p))for folder in folders for p in sorted(folder.iterdir())if p.suffix in(".c",".cpp",".h")]
    objects=[]
    if switch:
        from tools.pipeline.arm64_audit import switch_paths
        cxx=str(switch_paths()[1])
        cxx_target=[flag for flag in cflags if not flag.startswith("-Wno-error")]
    else:cxx,cxx_target="g++",[]
    sources=[*N.host_sources(gpu),*N.video_sources(decoder)]+([V.ROOT/"runtime/switch/switch_main.c",V.ROOT/"runtime/switch/profile_sampler.c"]if switch else[])
    for source in sources:
        obj=destination/("d3d9-%s-%s-%s%s.o"%(source.stem,target,opt,"-nogpu"if headless(target)else""))
        if source.suffix==".cpp":args=[cxx,*cxx_target,*N.CXX_FLAGS,"-O2","-c",str(source),"-o",str(obj)]
        elif source.parent==N.VIDEO:args=[compiler,"-std=c11",*cflags,"-"+opt,"-Wall","-Wextra","-Werror",*(ffmpeg[0]if decoder else[]),"-c",str(source),"-o",str(obj)]
        elif switch:args=[compiler,"-std=c11",*cflags,"-"+opt,"-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)]
        else:args=[compiler,"-std=c11",*cflags,"-"+opt,"-Wall","-Wextra","-Werror",*(N.sdl_flags()[0]if gpu else["-DPSYCH_D3D9_NO_GPU"]),"-c",str(source),"-o",str(obj)]
        key=hashlib.sha256(json.dumps([args,inputs]).encode()).hexdigest()
        stamp=obj.with_suffix(".key")
        if not obj.exists()or not stamp.exists()or stamp.read_text()!=key:
            V.command(args,destination,timeout=300);stamp.write_text(key)
        objects.append(obj)
    if switch:
        # libnx last: SDL2, EGL and FFmpeg call into it.
        return objects,[*N.SWITCH_SDL_LIBRARIES,*(ffmpeg[1]if decoder else[]),"-lpthread","-lm","-lnx"],True
    return (objects,([*N.sdl_flags()[1],"-lstdc++"]if gpu else[])+(ffmpeg[1]if decoder else[])+["-lpthread"],
            gpu or not decoder)

def compile_group(bodies,translator,destination,config_text,*,target="native",preamble="",incremental=False,library=False,unit_bytes=0,optimizations=("O0","O2"),keep_going=False):
    """Existing separate-object build, with optional content/dependency cache."""
    import shlex,shutil,time
    began=time.monotonic()
    compiler,cflags,ldflags,runner=target_settings(target)
    destination.mkdir(parents=True,exist_ok=True)
    header=S.XR/"templates/runtime/recomp_types.h"
    def write(path,text):
        if not path.exists() or path.read_text()!=text:path.write_text(text)
    declarations="\n".join(l.removeprefix("extern ") for l in header.read_text().splitlines()
                            if l.startswith("extern ") and "(" not in l)
    prologue='#include "recomp_types.h"\n'+preamble
    names={name for _,name,_ in bodies}
    write(destination/"recomp_funcs.h",prologue+"\n".join(f"void {name}(void);" for _,name,_ in bodies)+"\n")
    batch=object.__new__(translator.BatchTranslator)
    # Keep the actual SH2 emitter and function-address dispatch.
    # SH2 binary lookup requires monotonic VA order. Bulk failure guards are
    # appended after original bodies and can have lower addresses than them.
    dispatch_bodies=sorted(bodies,key=lambda row:row[0])
    if len({row[0]for row in dispatch_bodies})!=len(dispatch_bodies):raise ValueError("Duplicate original dispatch address")
    batch._write_dispatch_table(dispatch_bodies,destination/"dispatch.c","recomp_funcs.h")
    sources=[];members={}
    for start,name,body in bodies:
        path=destination/f"function-{start:08x}.c"
        include="recomp_funcs.h"
        if incremental:
            include=f"function-{start:08x}.h"
            refs=names&set(re.findall(r"\b[A-Za-z_]\w*\b",body))
            write(destination/include,prologue+"\n".join(f"void {n}(void);" for n in sorted(refs))+"\n")
        write(path,'#define RECOMP_GENERATED_CODE\n#include "'+include+'"\n'+body)
        sources.append(path);members[path.stem]=[start]
    if unit_bytes:
        if not library or not 256<=unit_bytes<=65536:raise ValueError("Unity units require a bounded library build")
        units={}
        for src,(start,_,_) in zip(sources,bodies):units.setdefault(start//unit_bytes,[]).append(src)
        sources=[]
        for bucket,children in sorted(units.items()):
            unit=destination/("unit-%08x.c"%(bucket*unit_bytes))
            write(unit,"\n".join('#include "'+child.name+'"'for child in children)+"\n")
            members[unit.stem]=[a for child in children for a in members[child.stem]];sources.append(unit)
    write(destination/"globals.c",'#define RECOMP_GENERATED_CODE\n#include "recomp_types.h"\n'+declarations+"\n")
    write(destination/"calls_config.h",config_text)
    cache=OBJECT_CACHE
    stats={"compiled":0,"reused":0,"linked":0,"links_reused":0,"object_keys":{}}
    if library:stats.update(source_keys={},invalidation_reasons={},recompiled_function_addresses={},failures=[],compiled_addresses={},compilation_frontiers={},units=len(sources),link_seconds=0.0,compile_seconds=0.0,failure_cache_hits=0,boundary_compiled=0,boundary_reused=0)
    if incremental:
        if not cache.resolve().is_relative_to((V.ROOT/"build").resolve()):raise ValueError("Object cache must stay in ignored build/.")
        cache.mkdir(parents=True,exist_ok=True)
    previous={}
    prior=destination/("build-cache-"+target+".json")
    if library and prior.exists():
        try:previous=json.loads(prior.read_text()).get("source_keys",{})
        except ValueError:pass
    compiler_hash=None
    if incremental:
        tool_paths=[Path(shutil.which(compiler) or compiler).resolve()]
        for tool in ("cc1","as"):
            name=V.command([compiler,"-print-prog-name="+tool],destination).strip()
            tool_paths.append(Path(shutil.which(name) or name).resolve())
        compiler_hash=[(str(path),V.digest(path)) for path in tool_paths]
    hashes={}
    commands=[]
    def digest(path):
        key=(str(path),path.stat().st_mtime_ns,path.stat().st_size)
        if key not in hashes:hashes[key]=V.digest(path)
        return hashes[key]
    def valid(path,key):
        meta=path.with_suffix(path.suffix+".json")
        if not path.exists() or not meta.exists():return False
        try:return json.loads(meta.read_text())=={"key":key,"sha256":V.digest(path)}
        except (ValueError,OSError):return False
    def save(path,artifact,key):
        shutil.copyfile(artifact,path)
        path.with_suffix(path.suffix+".json").write_text(json.dumps({"key":key,"sha256":V.digest(path)},sort_keys=True)+"\n")
    dependency_inputs={}
    resolved_destination=destination.resolve()
    all_sources=sources+[destination/"dispatch.c",destination/"globals.c"]+([]if library else[V.ROOT/"runtime/guest/sh2_calls_host.c"])
    # Roadmap M2: functions the start-up build has not translated come from a whole-game build.
    whole_game=None if library else os.environ.get("PSYCHONAUTS_WHOLE_GAME")
    # Roadmap M6: the translated sound DLLs, when the program is built with them.
    sound_dlls=os.environ.get("PSYCHONAUTS_SOUND_DLLS") if whole_game and os.environ.get("PSYCHONAUTS_GAME_PROGRAM") else None
    for opt in optimizations:
        if opt not in ("O0","O2"):raise ValueError("Unreviewed optimization")
        objects=[];object_keys=[];compiled_addresses=[];recompiled_addresses=[]
        if library:stats["source_keys"][opt]={}
        active_sources=list(all_sources)
        dependencies={}
        if incremental:
            # GCC emits one make rule per input on stdout (with -MF it only
            # retains the final input). Bound batches to keep argv/output small.
            # Rescan every header on every build, retaining added-header and
            # transitive-dependency invalidation without persistent scan caches.
            dep_flags=["-std=c11",*cflags,"-"+opt,"-fwrapv","-fno-strict-aliasing",
                       "-DRECOMP_ABI_CHECK","-Werror=implicit-function-declaration"]
            # The defines the host source is compiled with below, so its scan follows the same
            # branches (the program's graphics host, not the earlier diagnostics' backends).
            if whole_game:dep_flags.append("-DSH2_WHOLE_GAME")
            if sound_dlls:dep_flags.append("-DSH2_SOUND_DLLS")
            if os.environ.get("PSYCHONAUTS_GAME_PROGRAM"):dep_flags+=["-DSH2_GAME_PROGRAM","-DPSYCH_D3D9_NATIVE"]
            dep_includes=["-I",str(header.parent),"-I",str(destination)]
            from tools.pipeline.generated_dependencies import scan
            dependencies=scan(all_sources,prologue,compiler,dep_flags,dep_includes,destination,V.command,commands,stats)
        def plan(src):
            obj=destination/(src.stem+"-"+target+"-"+opt+".o")
            flags=["-std=c11",*cflags,"-"+opt,"-fwrapv","-fno-strict-aliasing",
                   "-DRECOMP_ABI_CHECK","-Werror=implicit-function-declaration",*lto_compile_flags(opt)]
            includes=["-I",str(header.parent),"-I",str(destination)]
            if src.name=="sh2_calls_host.c" and whole_game:flags.append("-DSH2_WHOLE_GAME")
            if src.name=="sh2_calls_host.c" and sound_dlls:flags.append("-DSH2_SOUND_DLLS")
            if src.name=="sh2_calls_host.c" and os.environ.get("PSYCHONAUTS_GAME_PROGRAM"):
                # game_state.h is included only in program mode, which the dependency scan does not
                # see; its hash in the flags makes every change to it rebuild the host.
                state=destination/"game_state.h"
                # The program carries its own graphics host (roadmap D5); the harness still
                # talks to the Python one over a socket.
                flags+=["-DSH2_GAME_PROGRAM","-DSH2_GAME_STATE_SHA256=0x"+V.digest(state)[:16],"-DPSYCH_D3D9_NATIVE"]
            args=[compiler,*flags,*includes,"-c",str(src),"-o",str(obj)]
            key=None;cached=None
            if incremental:
                if src.stem+".o"not in dependencies:
                    output=V.command([compiler,*dep_flags,*dep_includes,"-M",str(src)],destination)
                    dependencies[src.stem+".o"]=shlex.split(output.replace("\\\n","").partition(":")[2])
                deps=dependencies[src.stem+".o"]
                inputs=[]
                for name in sorted(set(deps)):
                    if name not in dependency_inputs:
                        path=Path(name).resolve()
                        label=str(path.relative_to(resolved_destination)) if path.is_relative_to(resolved_destination) else str(path)
                        dependency_inputs[name]=(label,digest(path))
                    inputs.append(dependency_inputs[name])
                key=hashlib.sha256(json.dumps([compiler_hash,target,flags,inputs,"generated-path-map-v1"],sort_keys=True).encode()).hexdigest()
                cached=cache/(key+".o")
                args.insert(1,"-ffile-prefix-map="+str(destination)+"=generated")
            return obj,flags,includes,args,key,cached
        # Parallel compilation (PSYNX_BUILD_JOBS, default 8; 1 = serial as before): the sources this
        # loop would compile are compiled first, side by side, into the object cache, under the same
        # commands and keys; the loop below then takes them from the cache and counts them as
        # compiled. A source that fails here is left to the loop, which records the failure.
        prefetched=set()
        build_jobs=int(os.environ.get("PSYNX_BUILD_JOBS","8"))
        if incremental and build_jobs>1:
            pending=[]
            for src in active_sources:
                p_obj,_,_,p_args,p_key,p_cached=plan(src)
                if valid(p_cached,p_key):continue
                if library and (cache/(p_key+".failure.json")).exists():continue
                pending.append((p_args,p_obj,p_cached,p_key))
            if len(pending)>1:
                from concurrent.futures import ThreadPoolExecutor
                def prefetch(job):
                    p_args,p_obj,p_cached,p_key=job
                    try:V.command(p_args,destination,timeout=600)
                    except V.ValidationError:return None
                    save(p_cached,p_obj,p_key);return p_key
                with ThreadPoolExecutor(build_jobs) as pool:
                    prefetched.update(k for k in pool.map(prefetch,pending) if k)
        for src in active_sources:
            obj,flags,includes,args,key,cached=plan(src)
            if library:stats["source_keys"][opt][src.name]=key
            if incremental and valid(cached,key) and key in prefetched:
                shutil.copyfile(cached,obj);commands.append(args)
                if library:
                    old=previous.get(opt,{}).get(src.name)
                    reason="artifact_missing_or_modified"if old==key else"dependency_flags_or_toolchain_changed"if old else"no_previous_source_key"
                    stats["invalidation_reasons"][reason]=stats["invalidation_reasons"].get(reason,0)+1
                stats["compiled"]+=1;recompiled_addresses.extend(members.get(src.stem,[]))
            elif incremental and valid(cached,key):
                shutil.copyfile(cached,obj);stats["reused"]+=1
            else:
                if library:
                    old=previous.get(opt,{}).get(src.name)
                    reason="artifact_missing_or_modified"if old==key else"dependency_flags_or_toolchain_changed"if old else"no_previous_source_key"
                    stats["invalidation_reasons"][reason]=stats["invalidation_reasons"].get(reason,0)+1
                commands.append(args)
                compile_began=time.monotonic()
                failure=cache/(key+".failure.json")if incremental and library else None
                try:
                    if failure is not None and failure.exists():
                        prior=json.loads(failure.read_text())
                        if prior.get("key")==key and prior.get("sha256")==hashlib.sha256(prior.get("diagnostic","").encode()).hexdigest():
                            stats["failure_cache_hits"]+=1;raise V.ValidationError(prior["diagnostic"])
                    V.command(args,destination)
                except V.ValidationError as exc:
                    if not(library and keep_going):raise
                    stats["compile_seconds"]+=time.monotonic()-compile_began
                    diagnostic=destination/(src.stem+"-"+target+"-"+opt+".failure.txt");diagnostic.write_text(str(exc))
                    if failure is not None:failure.write_text(json.dumps(dict(key=key,diagnostic=str(exc),sha256=hashlib.sha256(str(exc).encode()).hexdigest())))
                    stats["failures"].append(dict(source=src.name,opt=opt,addresses=members.get(src.stem,[]),diagnostic=str(diagnostic)))
                    if src.stem.startswith("unit-"):
                        active_sources.extend(destination/("function-%08x.c"%a)for a in members[src.stem])
                    continue
                if library:stats["compile_seconds"]+=time.monotonic()-compile_began
                stats["compiled"]+=1;recompiled_addresses.extend(members.get(src.stem,[]))
                if incremental:save(cached,obj,key)
            objects.append(obj);object_keys.append(key);compiled_addresses.extend(members.get(src.stem,[]))
        stats["object_keys"][opt]=object_keys
        if library:
            missing={a:name for a,name,_ in bodies if a not in compiled_addresses}
            stats["compilation_frontiers"][opt]=sorted(missing)
            if missing:
                guard=destination/("compile-frontiers-"+target+"-"+opt+".c")
                write(guard,'#include "recomp_funcs.h"\n'+"\n".join('void %s(void){recomp_unimpl("C compilation failure",0x%08Xu);__builtin_trap();}'%(name,a)for a,name in sorted(missing.items())))
                obj=guard.with_suffix('.o')
                raw=V.command([compiler,*flags,*includes,"-M",guard],destination).replace("\\\n","")
                deps=shlex.split(raw.partition(":")[2]);inputs=[(str(Path(name).resolve().relative_to(resolved_destination))if Path(name).resolve().is_relative_to(resolved_destination)else str(Path(name).resolve()),digest(Path(name).resolve()))for name in sorted(set(deps))]
                guard_key=hashlib.sha256(json.dumps([compiler_hash,target,flags,inputs,"compile-frontier-v1"],sort_keys=True).encode()).hexdigest();cached_guard=cache/(guard_key+".o")
                if incremental and valid(cached_guard,guard_key):shutil.copyfile(cached_guard,obj);stats["boundary_reused"]+=1
                else:
                    V.command([compiler,*flags,*includes,"-ffile-prefix-map="+str(destination)+"=generated","-c",guard,"-o",obj],destination);stats["boundary_compiled"]+=1
                    if incremental:save(cached_guard,obj,guard_key)
                objects.append(obj)
            link_began=time.monotonic()
            archive=destination/("libpsychonauts-"+target+"-"+opt+".a")
            # Rebuild archive membership explicitly so removed/failed units cannot linger.
            temporary=archive.with_suffix(".new.a")
            if temporary.exists():temporary.unlink()
            ar=V.command([compiler,"-print-prog-name=ar"],destination).strip()
            V.command([ar,"rcs",temporary,*objects],destination);temporary.replace(archive)
            linked=destination/("psychonauts-"+target+"-"+opt+".o")
            V.command([compiler,*cflags,*(["-fno-lto"]if lto_enabled(opt)else[]),"-r","-nostdlib",*objects,"-o",linked],destination)
            stats["recompiled_function_addresses"][opt]=sorted(set(recompiled_addresses))
            stats["compiled_addresses"][opt]=sorted(set(compiled_addresses));stats["linked"]+=1
            stats["link_seconds"]+=time.monotonic()-link_began
        else:
            binary=destination/binary_name(opt,target)
            if headless(target):binary=headless_binary(binary)
            if whole_game:objects=[*objects,*whole_game_objects(whole_game,destination,compiler,cflags,header,target,opt)]
            if sound_dlls:objects=[*objects,*sound_dll_objects(sound_dlls,destination,compiler,cflags,header,target,opt)]
            libraries=[];link_flags=ldflags
            if os.environ.get("PSYCHONAUTS_GAME_PROGRAM"):
                host_objects,libraries,static_ok=graphics_host_objects(destination,compiler,cflags,target,opt)
                objects=[*objects,*host_objects]
                if sound_dlls:
                    sound=["-lopenal","-lvorbisfile","-lvorbis","-logg"]  # openal_bridge.h, vorbis_bridge.h
                    # Static Switch libraries resolve in order: OpenAL plays through SDL2, so it goes first.
                    libraries=[*sound,*libraries] if target=="switch" else [*libraries,*sound]
                # The aarch64 FFmpeg libraries are shared only: link dynamically; qemu-aarch64
                # takes the multiarch loader and libraries under /lib and /usr/lib/aarch64-linux-gnu.
                if not static_ok:link_flags=[flag for flag in ldflags if flag!="-static"]
            if target=="switch":link_flags=[*link_flags,"-Wl,-Map="+str(binary)+".map"]
            # PSYNX_LTO=1: the link optimizes across the -O2 objects with the compile's target flags.
            if lto_enabled(opt):link_flags=[*link_flags,*cflags,*lto_link_flags(opt)]
            args=[compiler,*link_flags,*objects,"-lm",*libraries,"-o",binary]
            # Always link current system libraries, retaining the existing proof boundary.
            # A whole-game link (about 13,000 objects; static on ARM64 unless FFmpeg is linked)
            # needs more than the default minute.
            commands.append(list(map(str,args)));V.command(args,destination,timeout=(3600 if lto_enabled(opt) else 900) if whole_game else 60);stats["linked"]+=1
    stats["elapsed_seconds"]=round(time.monotonic()-began,3)
    if incremental:(destination/("build-cache-"+target+".json")).write_text(json.dumps(stats,indent=2)+"\n")
    return commands

def make_vector(name,index,code,functions):
    rng=random.Random(SEED^index^int(name=="caller_indirect"))
    a,b=V.EDGES[index] if index<len(V.EDGES) else (rng.getrandbits(32),rng.getrandbits(32))
    regs=[rng.getrandbits(32) for _ in range(8)]
    regs[4]=V.ESP
    memory=bytearray(rng.randbytes(V.ARENA))
    memory[V.CODE:V.CODE+len(code)]=code
    target=functions["callee_stdcall"]["start"]
    struct.pack_into("<5I",memory,V.ESP,V.STOP,a,b,V.SCRATCH,target)
    return regs,0x202|(rng.getrandbits(12)&V.FULL_FLAGS),0x37F,bytes(memory)


def oracle(entry,vector,functions,instructions):
    from unicorn import (Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,
                         UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC)
    from unicorn import x86_const as X
    regs,flags,cw,memory=vector
    addresses={i.address for ins in instructions.values() for i in ins}
    starts={fn["start"] for fn in functions.values()}
    calls={i.address:i.address+i.size for ins in instructions.values() for i in ins if i.mnemonic=="call"}
    returns={i.address for ins in instructions.values() for i in ins if i.mnemonic=="ret"}
    trace=[];accesses=[];violations=[];nesting=[];deepest=0;entries=[]
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,V.ARENA);u.mem_write(0,memory)
    u.mem_protect(V.CODE,0x1000,UC_PROT_READ|UC_PROT_EXEC)
    ids=[getattr(X,"UC_X86_REG_"+n) for n in ("EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI")]
    for reg,value in zip(ids,regs):u.reg_write(reg,value)
    u.reg_write(X.UC_X86_REG_EFLAGS,flags);u.reg_write(X.UC_X86_REG_FPCW,cw)
    u.reg_write(X.UC_X86_REG_FPSW,0);u.reg_write(X.UC_X86_REG_FPTAG,0xFFFF)
    def hook_code(uc,address,size,_):
        nonlocal deepest
        trace.append(address)
        if address not in addresses:violations.append("outside_decoded_code");uc.emu_stop();return
        if address in starts:entries.append(address)
        if address in calls:
            nesting.append(calls[address]);deepest=max(deepest,len(nesting))
        if address in returns:
            destination=struct.unpack("<I",uc.mem_read(uc.reg_read(X.UC_X86_REG_ESP),4))[0]
            expected=nesting.pop() if nesting else V.STOP
            if destination!=expected:violations.append("return_chain");uc.emu_stop()
    def hook_access(uc,access,address,size,value,_):
        accesses.append((access,address,size))
        stack=regs[4]-52<=address and address+size<=regs[4]+20
        output=V.SCRATCH<=address and address+size<=V.SCRATCH+40
        if not stack and not output:violations.append("outside_contract_memory");uc.emu_stop()
        if access==17 and not ((regs[4]-52<=address and address+size<=regs[4]) or output):
            violations.append("argument_overwrite");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook_code)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_access)
    try:u.emu_start(entry,V.STOP,count=300,timeout=1_000_000)
    except UcError:return {"error":"oracle_execution"}
    if violations or nesting or u.reg_read(X.UC_X86_REG_EIP)!=V.STOP:
        return {"error":"oracle_contract","violations":violations}
    state=[u.reg_read(reg) for reg in ids]+[u.reg_read(X.UC_X86_REG_EFLAGS)]
    return {"state":state,"memory":bytes(u.mem_read(0,V.ARENA)),"trace":trace,
            "entries":entries,"deepest":deepest+1}


def compare(native,original,vector,entry,functions):
    if "error" in native or "error" in original:return ["execution_error"]
    differences=[]
    if any(native["registers"][i]!=original["state"][i] for i in (0,1,2,3,4,6,7)):
        differences.append("registers")
    if native["df"]!=((original["state"][8]>>10)&1):differences.append("direction_flag")
    if native["memory"]!=original["memory"]:differences.append("memory")
    for result in (native["registers"],original["state"]):
        if result[4]!=vector[0][4]+4:differences.append("return_stack")
        if any(result[i]!=vector[0][i] for i in (3,6,7)):differences.append("callee_saved")
    expected=[1,2,2,2 if entry==functions["caller_indirect"]["start"] else 0]
    if native["extra"]!=expected:differences.append("native_call_trace")
    if len(original["entries"])!=3 or original["deepest"]!=2:differences.append("oracle_call_trace")
    # Supplemental formula from this original synthetic fixture, not translated game logic.
    a,b=struct.unpack_from("<2I",vector[3],vector[0][4]+4)
    def operation(x,y):return (x-y if x&0x80000000 else x+y)&0xFFFFFFFF
    value=(operation(a,b)+operation(b,a))&0xFFFFFFFF
    value^=0x2468ACE0 if value&0x80000000 else 0x13579BDF
    if native["registers"][0]!=value or original["state"][0]!=value:differences.append("return_value")
    # Both independent executions must preserve the audited argument/frame contract.
    output=V.SCRATCH
    for result in (native,original):
        memory=result["memory"]
        if (struct.unpack_from("<I",memory,output)[0]!=operation(a,b) or
            struct.unpack_from("<I",memory,output+16)[0]!=operation(b,a)):
            differences.append("arguments_and_results")
        if any(struct.unpack_from("<I",memory,output+offset)[0]!=vector[0][4]-4 for offset in (8,24)):
            differences.append("caller_frame_chain")
        if struct.unpack_from("<I",memory,vector[0][4]-4)[0]!=vector[0][5]:
            differences.append("saved_entry_ebp")
        allowed=set(range(vector[0][4]-52,vector[0][4]))
        allowed.update(output+off+i for off in (0,4,8,16,20,24,32,36) for i in range(4))
        if any(x!=y and pos not in allowed for pos,(x,y) in enumerate(zip(memory,vector[3]))):
            differences.append("write_contract")
    return differences


def run_validation(random_count=128,*,indirect_frame_fix=True,target="native"):
    report={"target":target,"compilation_attempted":False,"execution_attempted":False,"blocked":False,"indirect_frame_fix":indirect_frame_fix,"seed":SEED,"random_count":random_count,"results":[],"success":False,"stage_error":None,
            "not_observed":["architectural post-return EBP","arithmetic EFLAGS","architectural native EIP"]}
    BUILD.mkdir(parents=True,exist_ok=True)
    try:
        compiler,cflags,ldflags,runner=target_settings(target)
        watched=[S.XR/"tools/recomp/translator.py",S.XR/"tools/recomp/lifter.py",
                 S.XR/"templates/runtime/recomp_types.h"]
        hashes={str(p):V.digest(p) for p in watched}
        report["compilation_attempted"]=True
        code,functions,instructions,commands=build(indirect_frame_fix=indirect_frame_fix,target=target)
        report.update({"compile_commands":commands,"functions":functions,"source_hashes":hashes})
        for opt in ("O0","O2"):
            for mode in ("binary","flat"):
                env=dict(os.environ)
                env.pop("PSYCHONAUTS_TEST_FLAT",None)
                if mode=="flat":env["PSYCHONAUTS_TEST_FLAT"]="1"
                for name in ("caller_direct","caller_indirect"):
                    row={"optimization":opt,"dispatch":mode,"caller":name,"passed":0,"failed":0,"errors":0,
                         "ebp_bridge_disagreements":0,"examples":[]}
                    covered=set()
                    for index in range(len(V.EDGES)+random_count):
                        vector=make_vector(name,index,code,functions);entry=functions[name]["start"]
                        original=oracle(entry,vector,functions,instructions)
                        report["execution_attempted"]=True
                        actual=S.native(BUILD/binary_name(opt,target),vector,entry,extra_words=4,env=env,runner=runner)
                        delta=compare(actual,original,vector,entry,functions)
                        key="errors" if "error" in actual or "error" in original else ("failed" if delta else "passed")
                        row[key]+=1
                        if "error" not in original:covered.update(original["trace"])
                        if "error" not in original and "error" not in actual:
                            row["ebp_bridge_disagreements"]+=actual["registers"][5]!=original["state"][5]
                        if delta and len(row["examples"])<2:
                            row["examples"].append({"index":index,"delta":delta,
                                "native_error":actual.get("error"),"oracle_error":original.get("error"),
                                "exit_code":actual.get("exit_code")})
                    callee="callee_cdecl" if name=="caller_direct" else "callee_stdcall"
                    required={i.address for n in (name,callee) for i in instructions[n]}
                    row["all_instructions_exercised"]=covered==required
                    if covered!=required:row["errors"]+=1
                    report["results"].append(row)
        report["sources_unchanged"]=all(V.digest(p)==hashes[str(p)] for p in watched)
    except ToolchainUnavailable as exc:
        report["blocked"]=True;report["stage_error"]=str(exc)
    except Exception:
        import traceback
        (BUILD/"private-error.txt").write_text(traceback.format_exc())
        report["stage_error"]="Build/validation failed; diagnostics under ignored build/test-work/sh2-calls."
    report["totals"]={k:sum(row[k] for row in report["results"]) for k in ("passed","failed","errors")}
    report["success"]=bool(report["results"]) and not report["stage_error"] and report.get("sources_unchanged") and not(report["totals"]["failed"] or report["totals"]["errors"])
    (BUILD/("arm64-results.json" if target=="aarch64" else "results.json" if indirect_frame_fix else "unmodified-control.json")).write_text(json.dumps(report,indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--random-count",type=int,default=128)
    parser.add_argument("--target",choices=("native","aarch64"),default="native")
    args=parser.parse_args()
    if args.random_count<0:parser.error("Count must be nonnegative.")
    report=run_validation(args.random_count,target=args.target)
    print(json.dumps({k:report[k] for k in ("totals","stage_error","success")},indent=2))
    return 0 if report["success"] else 2 if report["blocked"] else 1


if __name__=="__main__":sys.exit(main())
