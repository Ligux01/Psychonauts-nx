#!/usr/bin/env python3
"""Bounded real C++ startup using SH2 discovery, translation and differential tests."""
import argparse
import copy
import json
import os
from pathlib import Path
import sys
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.pipeline import automatic_worklist as A;from tools.pipeline import function_manifest as M;from tools.validation import validate_manifest as W
from tools.validation import validate_real_function as R;from tools.validation import validate_recomp as V
ID="crt-cpp-auto-v1"
# Only executed new services have reviewed ABIs. Latent imports stop at entry.
from tools.contracts.userdata_contract import ARITIES as USERDATA_ARITIES
from tools.contracts.tls_contract import ARITIES as TLS_ARITIES
ABI_ONLY={"D3DXFilterTexture","EnterCriticalSection","LeaveCriticalSection","InitializeCriticalSection","Direct3DCreate9","fopen","_mbctoupper","CoUninitialize","WideCharToMultiByte","SysStringLen","VariantClear","VariantInit","DirectInput8Create","CoInitialize","CoCreateInstance"} # Default stop-only ABIs; DirectInput is opt-in.
SIGNATURES={"D3DXMatrixPerspectiveFovRH":5,"D3DXMatrixInverse":3,"D3DXMatrixRotationQuaternion":2,"D3DXVec4Transform":3,"VirtualFree":3,"sprintf":2,"LoadLibraryA":1,"FreeLibrary":1,"exit":1,"strncmp":3,"D3DXGetShaderConstantTable":2,"GetFileTime":4,"GetTickCount":0,"D3DXCreateBuffer":2,"isalpha":1,"isdigit":1,"isspace":1,"isalnum":1,"iscntrl":1,"islower":1,"ispunct":1,"isupper":1,"isxdigit":1,"toupper":1,"_strlwr":1,"strrchr":2,"realloc":2,"free":1,"_setjmp3":2,"D3DXFilterTexture":4,"EnterCriticalSection":1,"LeaveCriticalSection":1,"InitializeCriticalSection":1,"DeleteCriticalSection":1,"Direct3DCreate9":1,"fopen":2,"_mbctoupper":1,"CoUninitialize":0,"WideCharToMultiByte":8,"SysStringLen":1,"VariantClear":1,"VariantInit":1,"CoCreateInstance":5,"CoInitialize":1,"DirectInput8Create":5,"GetKeyboardLayout":1,"tolower":1,"_splitpath":5,"_decode_pointer":1,"_onexit":1,"__getmainargs":5,"_aligned_malloc":2,"_aligned_free":1,"memset":3,"strncpy":3,"VirtualAlloc":4,"QueryPerformanceFrequency":1,"QueryPerformanceCounter":1,"_getcwd":2,"GetModuleHandleA":1,"GetProcAddress":2,"GetDiskFreeSpaceA":5,"_ismbblead":1,"SteamAPI_Init":0,"SteamAPI_RegisterCallback":2,"SteamAPI_UnregisterCallback":1,"strstr":2,"strtok":2,"CreateMutexA":3,"GetLastError":0,"LoadStringA":4,"LoadImageA":6,"RegisterClassExA":1,"GetDesktopWindow":0,"CreateWindowExA":12,"DefWindowProcA":4,"DestroyWindow":1,"PostQuitMessage":1,"ValidateRect":2,"SetCursor":1,"getenv":1,"_strnicmp":3,"memcpy":3,"GetVersionExA":1,"CreateFileA":7,"ReadFile":5,"SetFilePointer":4,"memmove":3,"strtod":2,"_ltoa":3}

def prepare(count=4,*,max_functions=48,max_bytes=16384,max_instructions=4096,max_image_write_bytes=4096,timing_profile=None,continue_crt=False,extra_roots=(),steam_profile=None,window_profile=None,indirect_edges=(),advance_mul=False,engine_services=False,directory_services=False,userdata_services=False,tls_services=False,guest_ui_language=None,path_services=False,guest_keyboard_layout=None,dinput_services=False,com_services=False,dxdiag_profile=None,crt_config_services=False,d3d9_services=False,d3d9_identity=False,d3d9_caps=False,d3d9_device=False,d3d9_queries=False,d3d9_textures=False,crt_pow_services=False,d3d9_gamma=False,d3d9_shader_profile=None,d3d9_managed_textures=False,guarded_layouts=None,managed_texture_formats=None,d3dx_filter_services=False,crt_exp_services=False,d3d9_cubes=False,expanded_startup=False,d3d9_buffers=False,crt_pow_hemisphere=False,crt_trig_services=False,d3dx_rotation_services=False,function_pointer_sites=(),function_pointer_targets=(),d3dx_vector_services=False,d3dx_inverse_services=False,d3dx_projection_services=False):
    import pefile
    if type(d3d9_identity)is not bool or(d3d9_identity and not d3d9_services):raise ValueError("Explicit D3D9 identity policy required")
    if type(d3d9_services)is not bool or(d3d9_services and not com_services):raise ValueError("D3D9 requires existing COM provenance")
    if type(crt_config_services)is not bool or(crt_config_services and not userdata_services):raise ValueError("CRT configuration requires owned userdata services")
    if dxdiag_profile is not None and(dxdiag_profile!="d3d9-abi-9.0c" or not com_services):raise ValueError("Explicit supported diagnostic ABI profile required")
    if type(com_services)is not bool or(com_services and not dinput_services):raise ValueError("COM requires DirectInput engine profile")
    if type(dinput_services)is not bool or(dinput_services and not path_services):raise ValueError("DirectInput requires path engine profile")
    if guest_keyboard_layout is not None and (not tls_services or type(guest_keyboard_layout)is not int or not 0<guest_keyboard_layout<=0xffffffff):raise ValueError("Explicit guest keyboard layout required")
    if type(path_services)is not bool or(path_services and not tls_services):raise ValueError("Path services require TLS engine profile")
    if guest_ui_language is not None and (not tls_services or type(guest_ui_language)is not int or not 0<guest_ui_language<=65535):raise ValueError("Explicit guest UI LANGID required")
    if type(tls_services)is not bool or(tls_services and not userdata_services):raise ValueError("TLS requires userdata engine profile")
    if type(userdata_services)is not bool or(userdata_services and not directory_services):raise ValueError("Userdata requires directory profile")
    if type(directory_services)is not bool or(directory_services and not engine_services):raise ValueError("Directory services require engine profile")
    if type(engine_services) is not bool or (engine_services and not advance_mul):raise ValueError("Engine services require the reviewed MUL continuation profile")
    if type(advance_mul) is not bool or (advance_mul and not window_profile):raise ValueError("MUL continuation requires the bounded application profile")
    from tools.contracts import guest_timing as GT
    if timing_profile is not None and (timing_profile not in GT.PROFILES or count<1633):
        raise ValueError("Timing requires a known profile and the actual timer callback.")
    if type(count) is not int or not 1<=count<=1648:raise ValueError("Batch requires an explicit 1..1648 callback prefix.")
    if type(max_image_write_bytes) is not int or not 1<=max_image_write_bytes<=(1048576 if expanded_startup is True else 65536):raise ValueError("Invalid bounded image-write footprint.")
    if type(continue_crt) is not bool or (continue_crt and (not timing_profile or count!=1648)):
        raise ValueError("CRT continuation requires the complete table and explicit timing.")
    if steam_profile is not None:
        if steam_profile!="client-unavailable" or not continue_crt:raise ValueError("Steam requires an explicit supported provider and continued CRT.")
        from tools.contracts.steam_dependency import verify_input
        verify_input()
    if indirect_edges and not window_profile:raise ValueError("Observed vtable edges require the bounded application profile")
    if window_profile is not None:
        from tools.contracts import window_contract as WC
        if window_profile!=WC.PROFILE or steam_profile!="client-unavailable":
            raise ValueError("Window creation requires the verified continued application profile")
    if extra_roots and not continue_crt:raise ValueError("Extra reachable roots require continued CRT execution.")
    if len(extra_roots)>(4096 if expanded_startup is True and advance_mul else 256 if advance_mul else 64 if window_profile else 32) or any(type(a) is not int or not 0<a<2**32 for a in extra_roots):raise ValueError("Invalid incremental roots.")
    base=M.load(V.ROOT/"manifests/functions/crt_c_initialization.json")
    pe=pefile.PE(data=R.verify_input())
    try:
        data_imports={i.name.decode():hex(i.address) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name and i.name.decode()=="_acmdln"}
        seeds=[];slots={};cursor=0x7004DC
        required=count+(count<1648)
        while len(seeds)<required:
            if cursor>=0x701EA0:raise ValueError("Unexpected table end.")
            a=int.from_bytes(pe.get_data(cursor-pe.OPTIONAL_HEADER.ImageBase,4),"little")
            if a:seeds.append(a);slots[a]=cursor
            cursor+=4
    finally:pe.close()
    group="cpp-auto-"+str(count)+(("-timing-"+timing_profile) if timing_profile else "")+("-crt" if continue_crt else "")+("".join("-"+format(a,"x") for a in sorted(set(extra_roots))))+("-steam-"+steam_profile if steam_profile else "")+("-window-v1"if window_profile else"")+("-vc"+__import__("hashlib").sha256(json.dumps(indirect_edges,sort_keys=True).encode()).hexdigest()[:12]if indirect_edges else"")
    function_pointer_sites=tuple(int(a,0)if isinstance(a,str)else a for a in function_pointer_sites)
    if function_pointer_sites:group+="-fp"+"".join("-%x"%a for a in sorted(function_pointer_sites))
    if advance_mul:group+="-mul32-v1"
    if engine_services:group+="-engine-services-v1"
    if directory_services:group+="-directory-v1"
    if userdata_services:group+="-userdata-v1"
    if type(d3d9_caps)is not bool or(d3d9_caps and not d3d9_identity):raise ValueError("Explicit D3D9 caps profile required")
    if type(d3d9_device)is not bool or(d3d9_device and not d3d9_caps):raise ValueError("Device requires approved caps")
    if d3d9_device:group+="-owned-gl-device"
    if type(d3d9_queries)is not bool or(d3d9_queries and not d3d9_device):raise ValueError("Queries require owned device")
    if d3d9_queries:group+="-occlusion-query"
    if type(d3d9_textures)is not bool or(d3d9_textures and not d3d9_queries):raise ValueError("Textures require query-enabled device")
    if d3d9_textures:group+="-rt-texture"
    if type(crt_pow_services)is not bool or(crt_pow_services and not d3d9_textures):raise ValueError("Power contract requires reached texture profile")
    if crt_pow_services:group+="-pow-one"
    if type(crt_exp_services)is not bool or(crt_exp_services and managed_texture_formats!=[50,21]):raise ValueError("Exponential contract requires reached managed resource profile")
    if crt_exp_services:group+="-exp-finite"
    if type(d3d9_cubes)is not bool or(d3d9_cubes and not crt_exp_services):raise ValueError("Cube profile requires reached exponential texture path")
    if d3d9_cubes:group+="-cube-xrgb"
    if type(d3d9_buffers)is not bool or(d3d9_buffers and not d3d9_cubes):raise ValueError("Vertex buffer profile requires reached cube path")
    if d3d9_buffers:group+="-vb72"
    if type(crt_pow_hemisphere)is not bool or(crt_pow_hemisphere and not d3d9_buffers):raise ValueError("Hemisphere power requires reached vertex-buffer startup")
    if crt_pow_hemisphere:group+="-pow-hemi"
    if type(crt_trig_services)is not bool or(crt_trig_services and not crt_pow_hemisphere):raise ValueError("Trig contract requires reached sample generation")
    if crt_trig_services:group+="-trig-samples"
    if type(d3dx_projection_services) is not bool or (d3dx_projection_services and not expanded_startup):
        raise ValueError("D3DX projection requires the expanded startup profile")
    if d3dx_projection_services:group+="-d3dx-camera-projection"
    if type(d3dx_inverse_services) is not bool or (d3dx_inverse_services and not expanded_startup):
        raise ValueError("D3DX inverse requires the expanded startup profile")
    if d3dx_inverse_services:group+="-d3dx-translation-inverse"
    if type(d3dx_rotation_services) is not bool or (d3dx_rotation_services and not expanded_startup):
        raise ValueError("D3DX rotation requires the explicit expanded startup profile")
    if d3dx_rotation_services:group+="-d3dx-identity-rotation"
    if type(d3dx_vector_services) is not bool or (d3dx_vector_services and not expanded_startup):
        raise ValueError("D3DX vector transform requires the explicit expanded startup profile")
    if d3dx_vector_services:group+="-d3dx-vector-transform"
    if type(expanded_startup)is not bool or(expanded_startup and not d3d9_cubes):raise ValueError("Expanded startup requires reached cube profile")
    if expanded_startup:group+="-expanded-init"
    if type(d3d9_gamma)is not bool or(d3d9_gamma and not crt_pow_services):raise ValueError("Gamma profile requires reached power path")
    if d3d9_gamma:group+="-no-gamma-cap"
    if guarded_layouts:
        if not isinstance(guarded_layouts,dict)or len(guarded_layouts)>4:raise ValueError('Explicit guarded layout budget')
        group+='-quarantine-'+__import__('hashlib').sha256(json.dumps(guarded_layouts,sort_keys=True).encode()).hexdigest()[:12]
    if d3dx_filter_services:
        if managed_texture_formats!=[50,21]:raise ValueError('BOX filter requires the reached managed mip profile')
        group+='-d3dx-box'
    if managed_texture_formats is not None:
        if not d3d9_managed_textures or managed_texture_formats!=[50,21]:raise ValueError('Unadmitted managed texture format profile')
        group+='-managed-argb'
    if d3d9_managed_textures:
        if not d3d9_textures or not d3d9_shader_profile:raise ValueError('Managed texture profile requires the reached desktop shader/texture path')
        group+='-managed-l8'
    if d3d9_shader_profile is not None:
        from tools.graphics.d3d9_caps import CORE2
        if d3d9_shader_profile!=CORE2 or not d3d9_gamma:raise ValueError('Shader core profile requires reached desktop device path')
        group+='-sm2-core-desktop'
    if d3d9_caps:group+="-ffp-caps"
    if d3d9_identity:group+="-psynx0-identity"
    if d3d9_services:group+="-d3d9-factory"
    if crt_config_services:group+="-crt-config-r"
    if dxdiag_profile:group+="-dxdiag-9.0c"
    if com_services:group+="-com-v1"
    if dinput_services:group+="-dinput-v1"
    if tls_services:group+="-tls-v1"
    if guest_keyboard_layout is not None:group+="-keyboard-%08x"%guest_keyboard_layout
    if path_services:group+="-path-v1"
    if guest_ui_language is not None:group+="-ui-%04x"%guest_ui_language
    # Keep bounded worklist keys below filesystem NAME_MAX without losing any
    # input identity. Existing short names retain their translation/object cache.
    if len(group)>220:
        group="cpp-auto-"+str(count)+"-profile-"+__import__("hashlib").sha256(group.encode()).hexdigest()[:24]
    dest=V.ROOT/"build/cache/manifest-validation"/group
    plan=A.discover(seeds[:count],destination=dest,
        base_functions={int(f["address"],16):f for f in base["functions"].values()},
        expanded_budget=expanded_startup,pointer_sources=slots,max_functions=max_functions,max_bytes=max_bytes,max_instructions=max_instructions)
    constructor_addresses={f["address"] for f in plan["functions"]}
    if continue_crt:
        known={int(f["address"],16):f for f in base["functions"].values()}
        known.update({f["address"]:f for f in plan["functions"]})
        roots=[0x6ED480,*extra_roots]
        for a in roots:known.pop(a,None)
        more=A.discover(roots,destination=dest/"reachable",base_functions=known,
            max_functions=max_functions-len(plan["functions"]),max_bytes=max_bytes-plan["bytes"],
            max_instructions=max_instructions-plan["instructions"],defer_new_calls=True,expanded_budget=expanded_startup)
        if more["frontiers"]:raise ValueError("Incremental roots exceed trusted boundaries or budgets; see reachable/worklist.json.")
        by_address={f["address"]:f for f in plan["functions"]}
        by_address.update({f["address"]:f for f in more["functions"]})
        plan["functions"]=[by_address[a] for a in sorted(by_address)]
        plan["upgraded_ranges"]=[hex(f["address"]) for f in more["functions"] if f["address"] in {int(b["address"],16) for b in base["functions"].values()}]
        plan["discovered"]=len(set(by_address)-{int(b["address"],16) for b in base["functions"].values()})
        plan["bytes"]+=more["bytes"];plan["instructions"]+=more["instructions"]
    approved_indirect={}
    if indirect_edges:
        from tools.pipeline.indirect_targets import verify
        known={int(f["address"],16):dict(f,address=int(f["address"],16))for f in base["functions"].values()}
        known.update({f["address"]:f for f in plan["functions"]})
        approved_indirect=verify(indirect_edges,list(known.values()))
        targets=sorted({e["target"]for e in approved_indirect.values()}-known.keys())
        if targets:
            more=A.discover(targets,destination=dest/"observed-vtables",base_functions=known,
                max_functions=max_functions-len(plan["functions"]),max_bytes=max_bytes-plan["bytes"],
                max_instructions=max_instructions-plan["instructions"],defer_new_calls=True,expanded_budget=expanded_startup)
            if more["frontiers"]:raise ValueError("Observed vtable discovery exceeded trusted budgets")
            selected={f["address"]:f for f in plan["functions"]}
            selected.update({f["address"]:f for f in more["functions"]})
            plan["functions"]=[selected[a]for a in sorted(selected)]
            plan["bytes"]+=more["bytes"];plan["instructions"]+=more["instructions"]
            plan["discovered"]=len(set(selected)-{int(f["address"],16)for f in base["functions"].values()})
        for f in plan["functions"]:f["indirect_unresolved"]=[a for a in f["indirect_unresolved"]if a not in approved_indirect]
    plan["approved_indirect_edges"]=approved_indirect
    if function_pointer_sites:
        from tools.pipeline.indirect_targets import verify_function_pointer_sites
        known={int(f["address"],16):dict(f,address=int(f["address"],16))for f in base["functions"].values()}
        known.update({f["address"]:f for f in plan["functions"]})
        plan["function_pointer_sites"]=verify_function_pointer_sites(function_pointer_sites,list(known.values()))
    window_edge=None
    if window_profile:
        from tools.contracts import window_contract as WC
        window_edge=WC.provenance(plan["functions"])
        selected={f["address"]:f for f in plan["functions"]}
        if window_edge["target"]in selected:raise ValueError("Callback must have explicit unique provenance")
        known={int(f["address"],16):f for f in base["functions"].values()}
        known.update(selected)
        callback=A.discover([window_edge["target"]],destination=dest/"window-callback",
            base_functions=known,max_functions=max_functions-len(selected),
            max_bytes=max_bytes-plan["bytes"],max_instructions=max_instructions-plan["instructions"],defer_new_calls=True,expanded_budget=expanded_startup)
        if callback["frontiers"]:raise ValueError("Callback discovery exceeded boundaries/budgets")
        import capstone as CS,pefile
        pe_cb=pefile.PE(data=R.verify_input())
        try:
            node=next(f for f in callback["functions"]if f["address"]==window_edge["target"])
            decoder=CS.Cs(CS.CS_ARCH_X86,CS.CS_MODE_32);decoder.detail=True
            returns=[i for i in decoder.disasm(pe_cb.get_data(node["address"]-pe_cb.OPTIONAL_HEADER.ImageBase,node["size"]),node["address"])if i.mnemonic=="ret"]
            if not returns or any(len(i.operands)!=1 or i.operands[0].type!=CS.x86.X86_OP_IMM or i.operands[0].imm!=16 for i in returns):
                raise ValueError("Registered WNDPROC does not have the original four-argument stdcall cleanup")
        finally:pe_cb.close()
        # The pinned SH2 backend drops MUL flag provenance and cannot lower
        # the following SETO. Admit a prefix only with a compulsory pre-op trap.
        # This is not instruction support and cannot count as a completed range.
        import capstone as CS
        pe_flags=pefile.PE(data=R.verify_input())
        try:
            decoder=CS.Cs(CS.CS_ARCH_X86,CS.CS_MODE_32);decoder.detail=True
            for f in [*selected.values(),*callback["functions"]]:
                seq=list(decoder.disasm(pe_flags.get_data(f["address"]-pe_flags.OPTIONAL_HEADER.ImageBase,f["size"]),f["address"]))
                for previous,current in zip(seq,seq[1:]):
                    if (previous.mnemonic=="mul" and len(previous.operands)==1 and previous.operands[0].size==4
                        and current.mnemonic=="seto" and previous.address+previous.size==current.address and not advance_mul):
                        f["instruction_frontiers"].append(dict(address=current.address,mnemonic="seto"))
        finally:pe_flags.close()
        selected.update({f["address"]:f for f in callback["functions"]})
        plan["functions"]=[selected[a]for a in sorted(selected)]
        plan["bytes"]+=callback["bytes"];plan["instructions"]+=callback["instructions"]
        plan["discovered"]=len(set(selected)-{int(f["address"],16)for f in base["functions"].values()})
        plan["window_callback"]=window_edge
    if extra_roots:
        # New roots must connect to an already selected original CALL graph.
        nodes={f["address"]:f for f in plan["functions"]}
        reachable=constructor_addresses|{int(f["address"],16) for f in base["functions"].values()}
        changed=True
        while changed:
            previous=len(reachable)
            reachable.update(t for a in list(reachable) if a in nodes for t in [*nodes[a]["calls"],*([nodes[a]["tail_target"]] if nodes[a].get("tail_target") is not None else [])] if t in nodes)
            if window_edge and window_edge["owner"]in reachable:reachable.add(window_edge["target"])
            reachable.update(e["target"]for e in approved_indirect.values()if e["owner"]in reachable)
            if any(e["owner"]in reachable for e in plan.get("function_pointer_sites",{}).values()):reachable.update(int(a,0)if isinstance(a,str)else a for a in function_pointer_targets)
            changed=len(reachable)!=previous
        if not set(extra_roots)<=reachable:raise ValueError("Incremental root lacks a selected original CALL provenance.")
    if guarded_layouts:
        import pefile
        from tools.pipeline.guarded_layout import verify
        pe_guard=pefile.PE(data=R.verify_input())
        try:
            nodes={f['address']:f for f in plan['functions']}
            for key,request in guarded_layouts.items():
                address=int(key,0)
                if address not in nodes or address not in extra_roots:raise ValueError('Guarded layout must be an explicit connected selected root')
                node=nodes[address];raw=pe_guard.get_data(address-pe_guard.OPTIONAL_HEADER.ImageBase,node['size'])
                guards=verify(raw,address,request,exception_entries=node['exception_entries'])
                node['instruction_frontiers'].extend(dict(address=a,mnemonic='quarantined_layout')for a in guards)
        finally:pe_guard.close()
    if directory_services:
        from tools.contracts.directory_contract import load
        plan["directory_snapshot"]=load()
    plan["constructor_addresses"]=sorted(constructor_addresses)
    plan.update(d3dx_vector_services=d3dx_vector_services,d3dx_projection_services=d3dx_projection_services,d3dx_inverse_services=d3dx_inverse_services,d3dx_rotation_services=d3dx_rotation_services,crt_trig_services=crt_trig_services,crt_pow_hemisphere=crt_pow_hemisphere,d3d9_buffers=d3d9_buffers,expanded_startup=expanded_startup,d3d9_cubes=d3d9_cubes,crt_exp_services=crt_exp_services,d3dx_filter_services=d3dx_filter_services,managed_texture_formats=managed_texture_formats,guarded_layouts=guarded_layouts or {},d3d9_managed_textures=d3d9_managed_textures,d3d9_shader_profile=d3d9_shader_profile,d3d9_gamma=d3d9_gamma,crt_pow_services=crt_pow_services,d3d9_textures=d3d9_textures,d3d9_queries=d3d9_queries,d3d9_device=d3d9_device,d3d9_caps=d3d9_caps,d3d9_identity=d3d9_identity,d3d9_services=d3d9_services,crt_config_services=crt_config_services,dxdiag_profile=dxdiag_profile,com_services=com_services,dinput_services=dinput_services,guest_keyboard_layout=guest_keyboard_layout,path_services=path_services,guest_ui_language=guest_ui_language,tls_services=tls_services,userdata_services=userdata_services,directory_services=directory_services,engine_services=engine_services,advance_mul=advance_mul,window_profile=window_profile,steam_profile=steam_profile,continue_crt=continue_crt,data_imports=data_imports if continue_crt else {},timing_profile=timing_profile,full_table=count==1648,max_image_write_bytes=max_image_write_bytes,callbacks=seeds[:count],next_callback=seeds[count] if count<1648 else 0,group=group,
                slot_capacity=16 if count<=14 else (cursor-0x7004DC)//4+16)
    if plan["frontiers"]:raise ValueError("Discovery stopped at a bounded direct frontier; see worklist.json.")
    m=copy.deepcopy(base);contract=copy.deepcopy(M.CONTRACTS["crt-c-initialization-v1"])
    names={int(f["address"],16):n for n,f in m["functions"].items()}
    for f in plan["functions"]:names.setdefault(f["address"],"auto_%08x"%f["address"])
    aliases={};new_imports={};tails=dict(contract.get("import_tails",{}))
    for f in sorted(plan["functions"],key=lambda f:(f["address"] not in constructor_addresses,f["address"])):
        for imp in f["imports"]:
            name=imp["name"];site=hex(imp["site"])
            if name not in m["imports"]:
                token=0xFE000200+16*len(new_imports)
                m["imports"][name]={"dll":imp["dll"],"iat":hex(imp["iat"]),"site":site,"token":hex(token),
                                    "stack_arguments":(2 if dinput_services and name=="#2" and imp["dll"].lower()=="xinput1_3.dll" else TLS_ARITIES[name] if tls_services and name in TLS_ARITIES else USERDATA_ARITIES[name] if userdata_services and name in USERDATA_ARITIES else {"FindFirstFileA":2,"FindNextFileA":2,"FindClose":1,"_stricmp":2}.get(name) if directory_services and name in ("FindFirstFileA","FindNextFileA","FindClose","_stricmp") else {"_snprintf":3,"vsprintf_s":4,"_vsnprintf":4,"GetFileAttributesA":1}.get(name,SIGNATURES.get(name,0)) if engine_services else SIGNATURES.get(name,0))}
                new_imports[name]=m["imports"][name]
            elif site!=m["imports"][name]["site"]:aliases[site]=name
            if f["size"]==6 and imp["site"]==f["address"]:tails[names[f["address"]]]=imp["iat"]
    if os.environ.get("PSYCHONAUTS_WHOLE_GAME"):
        # Roadmap M2: with the whole game linked any import can be reached. Every function
        # import slot gets a host token, so an unimplemented one is a recorded "missing Windows
        # function" stop instead of a jump through the file's unbound table value. Data imports
        # keep their own handling. Ordinal names repeat across DLLs, so those keys carry the DLL.
        import pefile
        DATA_IMPORTS={"_acmdln","_adjust_fdiv"}
        pe_all=pefile.PE(data=R.verify_input(),fast_load=True)
        try:
            pe_all.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            bound={int(imp["iat"],16)for imp in m["imports"].values()}
            for d in pe_all.DIRECTORY_ENTRY_IMPORT:
                for i in d.imports:
                    name=i.name.decode()if i.name else"#"+str(i.ordinal)
                    if i.address in bound or name in DATA_IMPORTS:continue
                    key=name if name not in m["imports"]else d.dll.decode()+":"+name
                    token=0xFE000200+16*len(new_imports)
                    m["imports"][key]={"dll":d.dll.decode(),"iat":hex(i.address),"site":hex(i.address),"token":hex(token),
                                       "stack_arguments":SIGNATURES.get(name,0),"import_name":name}
                    new_imports[key]=m["imports"][key]
        finally:pe_all.close()
    for f in plan["functions"]:
        name=names[f["address"]]
        selected_targets={**{int(b["address"],16):True for b in base["functions"].values()},**{node["address"]:True for node in plan["functions"]}}
        deferred=[i for i in f.get("deferred_calls",[]) if i["target"] not in selected_targets]
        f["deferred_calls"]=deferred
        m["functions"][name]={"address":hex(f["address"]),"size":f["size"],"sha256":f["sha256"],
            "abi":{"status":"inferred","calling_convention":"cdecl","stack_argument_slots":0,
                   "evidence":"Automatic SH2 ABI inference; not a reviewed argument-count claim. Actual normal path checked by differential execution."},
            "dependencies":{"direct":[names[a] for a in f["calls"] if a in names],
                 "indirect":[{"site":hex(i["site"]),"targets":[i["name"]],"evidence":"Original IAT operand or CFG-proven preserved register binding."} for i in f["imports"]]},
            "memory_contract":{"reads":["Original absolute operands, initialized stack and owned CRT storage"],
                 "writes":["Observed original writes; complete initialized memory compared"],"application_writes":True,
                 "evidence":"Bounded original operands; no broad image-write permission or synthetic callback success."},
            "limitations":["Discovered ABI remains inferred; inactive error paths and exceptions are not validated."]}
        if deferred:m["functions"][name]["dependencies"]["deferred"]=[{"site":hex(i["site"]),"target":hex(i["target"]),"evidence":"Original direct CALL decoded inside the pinned mapped caller; target remains unselected and stops before its first instruction."} for i in deferred]
    for edge in approved_indirect.values():
        owner=names[edge["owner"]];target=names[edge["target"]]
        contract.setdefault("callback_dependencies",{}).setdefault(owner,[]).append(target)
    if window_edge:
        name=names[window_edge["target"]]
        m["functions"][name]["abi"]={"status":"verified","calling_convention":"stdcall","stack_argument_slots":4,
            "evidence":"Original WNDCLASSEXA +8 registration store, observed Windows WNDPROC signature and original RET 16"}
        contract.setdefault("abi_conventions",{})[name]="stdcall"
        contract.setdefault("callback_dependencies",{}).setdefault(names[window_edge["owner"]],[]).append(name)
    if continue_crt:
        root=contract["root"]
        contract["prefixes"]={n:v for n,v in contract.get("prefixes",{}).items() if n!=root}
        contract["abi_conventions"]={n:v for n,v in contract.get("abi_conventions",{}).items() if n!=root}
        m["boundaries"]={};contract["boundaries"]={}
        if expanded_startup:
            # A five-byte direct jmp leaving its own function is a tail-call thunk.
            import pefile
            image=pefile.PE(data=R.verify_input(),fast_load=True);image_base=image.OPTIONAL_HEADER.ImageBase
            for row in m["functions"].values():
                site=int(row["address"],16)
                if row["size"]!=5:continue
                raw=image.get_data(site-image_base,5)
                if raw[0]!=0xE9:continue
                goal=(site+5+int.from_bytes(raw[1:],"little",signed=True))&0xffffffff
                if not site<=goal<site+5:
                    m["boundaries"]["thunk_%08x"%site]=dict(site=hex(site),target=hex(goal),evidence="Single direct jmp thunk decoded from the original executable")
            contract["boundaries"]=dict(m["boundaries"])
    m["import_sites"]=aliases
    contract.update(imports=m["imports"],import_sites=aliases,
        arguments={n:f["abi"]["stack_argument_slots"] for n,f in m["functions"].items()},
        application_writes={n:f["memory_contract"]["application_writes"] for n,f in m["functions"].items()},
        inferred={names[f["address"]] for f in plan["functions"]},
        mapping_names={**contract.get("mapping_names",{}),**{names[f["address"]]:f["mapping_name"] for f in plan["functions"] if f["mapping_name"] is not None}},
        recovered_entries={**contract.get("recovered_entries",{}),**{names[f["address"]]:slots[f["address"]] for f in plan["functions"] if f["boundary_source"]=="bounded_pointer_recovery"}},
        exception_entries={**contract.get("exception_entries",{}),**{names[f["address"]]:f["exception_entries"] for f in plan["functions"] if f["exception_entries"]}},
        approved_indirect_edges=approved_indirect,
        closed_layout_functions={names[f["address"]]for f in plan["functions"]},
        guarded_layouts={names[int(a,0)]:request for a,request in (guarded_layouts or {}).items()},
        switch_tables={names[f["address"]]:f["closed_switches"]for f in plan["functions"]if f.get("closed_switches")},
        import_tails=tails,manual_functions=set() if continue_crt else {0x6ED555,0x6ED64D},
        runtime_direct_stops={i["site"]:i["target"] for f in plan["functions"] for i in f.get("deferred_calls",[])},
        runtime_indirect_stops=contract.get("runtime_indirect_stops",set())|{a for f in plan["functions"] for a in f["indirect_unresolved"]},
        callback_dependencies={**contract["callback_dependencies"],"crt_initterm":[names[a] for a in seeds[:count]],
                               **{names[e["owner"]]:[names[int(t,0)if isinstance(t,str)else t]for t in function_pointer_targets]for e in plan.get("function_pointer_sites",{}).values()}})
    m["groups"]={group:{"root":contract["root"],"functions":list(m["functions"]),
        "validation_contract":ID,"limitations":["Full table selected; unsupported execution stops before effects." if count==1648 else "Bounded ordered C++ batch; next target is an intentional checked stop."]}}
    contract["expanded_startup"]=expanded_startup
    M.CONTRACTS[ID]=contract
    M.validate(m)
    (dest/"manifest.json").write_text(json.dumps(m,separators=(",",":"))+"\n")
    (dest/"worklist.json").write_text(json.dumps(plan,indent=2)+"\n")
    from tools.contracts import cpp_startup_contract as T
    T.INITIALIZER=T.CppStartup(plan,m,base)
    t=T.INITIALIZER
    plan["runtime_budgets"]={"exit_capacity":t.exit_capacity,"slots":t.slot_capacity,"function_counters":t.function_capacity,
        "instructions":t.INSTRUCTION_BUDGET,"oracle_timeout_us":t.EMULATION_TIMEOUT_US,
        "image_write_bytes":t.image_write_budget,"heap_backing_bytes":t.process().get("heap_size",0),"base_block_events":1024}
    (dest/"worklist.json").write_text(json.dumps(plan,indent=2)+"\n")
    return plan,dest/"manifest.json"

def run(count=4,*,target="native",random_count=32,**budgets):
    import time
    started=time.monotonic()
    plan,path=prepare(count,**budgets)
    from contextlib import nullcontext
    from tools.graphics.window_host import WindowHost
    with WindowHost()if budgets.get("window_profile")else nullcontext():
        report=W.run_group(plan["group"],path,random_count,target=target)
    plan.update(translated=report.get("translated_functions",0),compiled=report.get("translated_functions",0) if report.get("compiled") else 0)
    if report.get("execution_attempted"):
        adapter=W.process_adapter(ID)
        plan.update(adapter.execution_summary)
    plan["candidate_translated"]=plan["discovered"] if report.get("translation_completed") else 0
    plan["candidate_compiled"]=plan["discovered"] if report.get("compiled") else 0
    plan["selected_total"]=len(W.M.CONTRACTS[ID]["arguments"])
    plan["elapsed_seconds"]=round(time.monotonic()-started,3)
    cache=report.get("build_cache",{})
    plan["performance"]={"translation_generated":report.get("translation_generated",0),
        "translation_reused":report.get("translation_reused",0),
        "object_compiles":cache.get("compiled",0),"object_reuses":cache.get("reused",0),
        "compile_seconds":cache.get("elapsed_seconds"),"oracle_evaluations":report.get("oracle_evaluations"),
        "oracle_seconds":report.get("oracle_seconds")}
    plan["validation"]={k:report[k] for k in ("totals","success","stage_error")}
    (path.parent/("worklist-native.json" if target=="native" else "worklist-arm64.json")).write_text(json.dumps(plan,indent=2)+"\n")
    report["automation"]={k:plan.get(k) for k in ("discovered","candidate_translated","candidate_compiled","selected_total","executed","returned","callbacks_completed","cpp_walker_returned","all_callbacks_returned","crt_return_reached","crt_state","startup_lock","application_wrapper_executed","stop","batch_completed","runtime_blocked","blocker","elapsed_seconds","performance")}
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--window-profile",choices=("creation-v1",))
    p.add_argument("--steam-profile",choices=("client-unavailable",))
    p.add_argument("--continue-crt",action="store_true")
    p.add_argument("--extra-root",action="append",type=lambda v:int(v,0),default=[])
    p.add_argument("--timing-profile",choices=("standard","retry","wrap","high","threshold","matrix"))
    p.add_argument("--callbacks",type=int,default=4);p.add_argument("--random-count",type=int,default=32)
    p.add_argument("--target",choices=("native","aarch64"),default="native")
    p.add_argument("--max-functions",type=int,default=48);p.add_argument("--max-bytes",type=int,default=16384);p.add_argument("--max-instructions",type=int,default=4096)
    p.add_argument("--max-image-write-bytes",type=int,default=4096)
    a=p.parse_args()
    if a.random_count<0:p.error("Count must be nonnegative.")
    try:
        r=run(a.callbacks,window_profile=a.window_profile,steam_profile=a.steam_profile,timing_profile=a.timing_profile,continue_crt=a.continue_crt,extra_roots=a.extra_root,target=a.target,random_count=a.random_count,max_functions=a.max_functions,max_bytes=a.max_bytes,max_instructions=a.max_instructions,max_image_write_bytes=a.max_image_write_bytes)
    except ValueError as exc:
        print(json.dumps({"success":False,"category":"discovery_or_resource_limit","stage_error":str(exc)},indent=2));return 1
    print(json.dumps({k:r[k] for k in ("totals","success","stage_error","automation")},indent=2))
    return 0 if r["success"] else 1
if __name__=="__main__":sys.exit(main())
