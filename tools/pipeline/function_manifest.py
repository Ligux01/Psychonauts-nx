"""Small, strict declarative catalogs; SH2 remains responsible for code recovery."""
import json
from pathlib import Path
import re
from tools.validation import validate_recomp as V
from tools.contracts import startup_spec as K;from tools.contracts import initializer_spec as J;from tools.contracts import c_initialization_spec as Q

DEFAULT=V.ROOT/"manifests/functions/verified_functions.json"
# Reviewed validation adapters bind names to independently audited input/oracle contracts.
CONTRACTS={
 "crt-lock-v1":{"root":"crt_lock","arguments":{"crt_lock":0,"seh_prolog":2,"crt_amsg_exit":1,"crt_initterm_e":2,"crt_initterm":2},
     "capture":False,"callee_entries":2,"depth":2,"process_fixture":True,"seh":True,
     "mapping_names":{"crt_lock":"","seh_prolog":"","crt_amsg_exit":"msvcr90.dll!_amsg_exit",
                      "crt_initterm_e":"msvcr90.dll!_initterm_e","crt_initterm":"msvcr90.dll!_initterm"},
     "application_writes":{"crt_lock":True,"seh_prolog":True},
     "abi_conventions":{"crt_lock":"bounded-prefix","seh_prolog":"seh-prolog"},
     "prefixes":K.CRT_LOCK_REVIEW,"imports":K.CRT_LOCK_IMPORTS,"boundaries":K.CRT_LOCK_BOUNDARIES,
     "manual_functions":{0x6ED555,0x6ED64D},"import_tails":K.CRT_LOCK_TAILS},

 "crt-startup-v1":{"root":"crt_startup","arguments":{"crt_startup":0,"seh_prolog":2},"capture":False,"callee_entries":1,"depth":2,
     "process_fixture":True,"mapping_names":{"crt_startup":"","seh_prolog":""},"seh":True,
     "application_writes":{"seh_prolog":True},"abi_conventions":{"crt_startup":"bounded-prefix","seh_prolog":"seh-prolog"},
     "prefixes":K.CRT_STARTUP_REVIEW,"imports":K.CRT_STARTUP_IMPORTS},

 "seh-prolog-v1":{"root":"seh_prolog","arguments":{"seh_prolog":2},"capture":False,"callee_entries":0,"depth":1,
     "process_fixture":True,"mapping_names":{"seh_prolog":""},"seh":True,
     "application_writes":{"seh_prolog":True},"abi_conventions":{"seh_prolog":"seh-prolog"}},
 "seh-epilog-v1":{"root":"seh_epilog","arguments":{"seh_epilog":0},"capture":False,"callee_entries":0,"depth":1,
     "process_fixture":True,"mapping_names":{"seh_epilog":""},"seh":True,
     "application_writes":{"seh_epilog":True},"abi_conventions":{"seh_epilog":"seh-epilog"}},
 "crt-prefix-v1":{"root":"crt_prefix","arguments":{"crt_prefix":0,"seh_prolog":2},"capture":False,"callee_entries":1,"depth":2,
     "process_fixture":True,"mapping_names":{"crt_prefix":"","seh_prolog":""},"seh":True,
     "application_writes":{"seh_prolog":True},"abi_conventions":{"crt_prefix":"bounded-prefix","seh_prolog":"seh-prolog"},
     "prefixes":K.CRT_PREFIX_REVIEW,"imports":K.CRT_PREFIX_IMPORTS},

 "filter-v1":{"root":"filter_initializer","arguments":{"filter_initializer":0},"capture":False,"callee_entries":0,"depth":1,
              "process_fixture":True,"imports":K.FILTER_IMPORTS,"recovered_entries":{"filter_initializer":K.FILTER_POINTER_SLOT}},
 "pe-entry-v1":{"root":"pe_entry","arguments":{"pe_entry":0,"startup_cookie":0},"capture":False,"callee_entries":1,"depth":2,
                "application_writes":{"pe_entry":False,"startup_cookie":True},"process_fixture":True,
                "mapping_names":{"pe_entry":"","startup_cookie":""},"imports":K.IMPORTS,"boundaries":K.BOUNDARIES,
                "manual_functions":{K.CRT_HANDOFF}},
 "cookie-v1":{"root":"startup_cookie","arguments":{"startup_cookie":0},"capture":False,"callee_entries":0,"depth":1,
              "application_writes":{"startup_cookie":True},"process_fixture":True,
              "mapping_names":{"startup_cookie":""},"imports":K.IMPORTS},
 "lua-tag-v1":{"root":"lua_tag","arguments":{"lua_tag":2,"luaA_indexAcceptable":2,"luaT_tag":1,"luaT_tagvalue":2},
               "capture":False,"callee_entries":3,"depth":3,"graph_trace":True,
               "reviewed_unreachable":{"luaA_indexAcceptable":[0x006AF0E8,0x006AF0EF]}},
 "proto-v1":{"root":"luaF_protook","arguments":{"luaF_protook":3,"protosize":1},"capture":False,"callee_entries":1,"depth":2,"application_writes":{"luaF_protook":True}},
 "gettop-v1":{"root":"lua_gettop","arguments":{"lua_gettop":1},"capture":False,"callee_entries":0,"depth":1},
 "index-v1":{"root":"luaA_index","arguments":{"luaA_index":2},"capture":False,"callee_entries":0,"depth":1},
 "tags-v1":{"root":"luaT_tag","arguments":{"luaT_tag":1,"luaT_tagvalue":2},"capture":True,"callee_entries":1,"depth":2},
}


# Same original ranges/dispatch, now run the reviewed import walker to the first
# unresolved callback. This does not mark that callback as a translated function.
CONTRACTS["crt-init-boundary-v1"]={**CONTRACTS["crt-lock-v1"],
 "root":"crt_init_boundary",
 "arguments":{**{n:a for n,a in CONTRACTS["crt-lock-v1"]["arguments"].items() if n!="crt_lock"},"crt_init_boundary":0},
 "mapping_names":{**{n:a for n,a in CONTRACTS["crt-lock-v1"]["mapping_names"].items() if n!="crt_lock"},"crt_init_boundary":""},
 "application_writes":{"crt_init_boundary":True,"seh_prolog":True},
 "abi_conventions":{"crt_init_boundary":"bounded-prefix","seh_prolog":"seh-prolog"},
 "prefixes":{"crt_init_boundary":K.CRT_LOCK_REVIEW["crt_lock"]},
 "manual_functions":{0x6ED555,0x6ED64D,0x6ED6BE}}


CONTRACTS["crt-first-initializer-v1"]={**CONTRACTS["crt-init-boundary-v1"],
 "root":"crt_first_initializer",
 "arguments":{**{n:a for n,a in CONTRACTS["crt-init-boundary-v1"]["arguments"].items() if n!="crt_init_boundary"},
              "crt_first_initializer":0,**{n:3 if n=="controlfp_tail" else 5 if n=="watson_tail" else 0 for n in J.RANGES}},
 "mapping_names":{**{n:a for n,a in CONTRACTS["crt-init-boundary-v1"]["mapping_names"].items() if n!="crt_init_boundary"},"crt_first_initializer":""},
 "application_writes":{"crt_first_initializer":True,"seh_prolog":True,"first_initializer":True},
 "abi_conventions":{"crt_first_initializer":"bounded-prefix","seh_prolog":"seh-prolog"},
 "prefixes":{"crt_first_initializer":K.CRT_LOCK_REVIEW["crt_lock"]},
 "recovered_entries":{"first_initializer":0x701EA8},
 "recovered_calls":J.CALL_SOURCES,"imports":J.IMPORTS,"import_tails":J.TAILS,
 "callback_dependencies":{"crt_initterm_e":["first_initializer"]},
 "runtime_indirect_stops":{0x6EDC40},
 "manual_functions":{0x6ED555,0x6ED64D,J.NEXT}}


CONTRACTS["crt-c-initialization-v1"]={**CONTRACTS["crt-first-initializer-v1"],
 "root":"crt_c_initialization",
 "arguments":{**{n:a for n,a in CONTRACTS["crt-first-initializer-v1"]["arguments"].items() if n!="crt_first_initializer"},
              "crt_c_initialization":0,**{n:0 for n in Q.RANGES}},
 "mapping_names":{**{n:a for n,a in CONTRACTS["crt-first-initializer-v1"]["mapping_names"].items() if n!="crt_first_initializer"},
                  "crt_c_initialization":"","seh_epilog":""},
 "application_writes":{"crt_c_initialization":True,"seh_prolog":True,"first_initializer":True,
                       "second_initializer":True,"sse_probe":True,"seh_epilog":True},
 "abi_conventions":{"crt_c_initialization":"bounded-prefix","seh_prolog":"seh-prolog","seh_epilog":"seh-epilog"},
 "prefixes":{"crt_c_initialization":K.CRT_LOCK_REVIEW["crt_lock"]},
 "recovered_entries":{"first_initializer":0x701EA8,"second_initializer":0x701EAC,
                      "filter_initializer":K.FILTER_POINTER_SLOT},
 "recovered_calls":Q.CALL_SOURCES,"imports":Q.IMPORTS,"exception_entries":Q.EXCEPTION_ENTRIES,
 "callback_dependencies":{"crt_initterm_e":["first_initializer","second_initializer","filter_initializer"]},
 "manual_functions":{0x6ED555,0x6ED64D,0x6ED435}}


class ManifestError(ValueError):
    pass


def require(condition,message):
    if not condition:raise ManifestError(message)


def keys(value,expected,label):
    require(isinstance(value,dict) and set(value)==set(expected),"Invalid fields: "+label)


def strings(value,label):
    require(isinstance(value,list) and bool(value) and all(isinstance(x,str) and x.strip() for x in value),
            "Expected nonempty text list: "+label)


def address(value):
    require(isinstance(value,str) and re.fullmatch(r"0x[0-9a-fA-F]{1,8}",value) is not None,"Invalid guest address.")
    return int(value,16)


def validate(manifest):
    require(isinstance(manifest,dict),"Expected manifest object.")
    version=manifest.get("schema_version")
    require(type(version) is int and version in (1,2),"Unsupported schema version.")
    keys(manifest,("schema_version","executable","revisions","functions","groups")+(("imports",) if version==2 else ())+(("boundaries",) if "boundaries" in manifest else ())+ (("import_sites",) if "import_sites" in manifest else ()),"manifest")
    boundaries=manifest.get("boundaries",{})
    require(isinstance(boundaries,dict) and len(boundaries)<=(256 if CONTRACTS.get("crt-cpp-auto-v1",{}).get("expanded_startup") is True else 4),"Invalid execution boundaries.")
    for label,boundary in boundaries.items():
        require(isinstance(label,str) and label.strip(),"Invalid boundary label.")
        keys(boundary,("site","target","evidence"),"boundary")
        address(boundary["site"]);address(boundary["target"])
        require(isinstance(boundary["evidence"],str) and boundary["evidence"].strip(),"Missing boundary evidence.")
    imports=manifest.get("imports",{})
    auto_groups=manifest["groups"]
    automatic=isinstance(auto_groups,dict) and bool(auto_groups) and all(
        isinstance(g,dict) and g.get("validation_contract")=="crt-cpp-auto-v1" for g in auto_groups.values())
    # Automatic profiles may encounter any of the supported PE's 295 IAT entries.
    # Membership, unique tokens/slots and exact PE identities are still verified.
    require(isinstance(imports,dict) and len(imports)<=(295 if automatic else 32),"Invalid import contract.")
    for name,imp in imports.items():
        require(isinstance(name,str) and name.strip(),"Invalid import name.")
        # import_name: the name in the executable, when the key had to carry the DLL to stay
        # unique (ordinal imports in whole-game builds, roadmap M2).
        keys(imp,("dll","iat","site","token","stack_arguments")+(("import_name",)if"import_name"in imp else()),"import")
        require(isinstance(imp["dll"],str) and bool(imp["dll"]),"Invalid DLL.")
        for field in ("iat","site","token"):address(imp[field])
        argc=imp["stack_arguments"]
        # The reached Win32 CreateWindowExA prototype has twelve stack words
        # (also declared by SH2). Keep prior unknown/oversized ABI controls.
        wide_window=(name=="CreateWindowExA" and imp["dll"].lower()=="user32.dll" and argc==12)
        require(type(argc) is int and (0<=argc<=8 or wide_window),"Invalid import ABI.")
    for field in ("iat","site","token"):
        require(len({imp[field] for imp in imports.values()})==len(imports),"Duplicate import "+field+".")
    aliases=manifest.get("import_sites",{})
    require(isinstance(aliases,dict),"Invalid import aliases.")
    for site,name in aliases.items():
        address(site)
        require(name in imports and site not in {i["site"] for i in imports.values()},"Invalid alias target or duplicate site.")
    keys(manifest["executable"],("sha1","sha256"),"executable")
    keys(manifest["revisions"],("sh2","decomp"),"revisions")
    for key,size in (("sha1",40),("sha256",64)):
        require(isinstance(manifest["executable"][key],str) and re.fullmatch("[0-9a-f]{"+str(size)+"}",manifest["executable"][key]) is not None,"Invalid executable digest.")
    for pin in manifest["revisions"].values():
        require(isinstance(pin,str) and re.fullmatch("[0-9a-f]{40}",pin) is not None,"Invalid revision pin.")
    functions=manifest["functions"];groups=manifest["groups"]
    require(isinstance(groups,dict) and 0<len(groups)<=16 and all(isinstance(g,dict) for g in groups.values()),"Invalid group catalog size.")
    capacity=4096 if automatic and CONTRACTS.get("crt-cpp-auto-v1",{}).get("expanded_startup") is True else 2048 if automatic else 128
    require(isinstance(functions,dict) and 0<len(functions)<=capacity,"Invalid function catalog size.")

    ranges=[]
    for name,fn in functions.items():
        require(isinstance(name,str) and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*",name) is not None,"Invalid function label.")
        keys(fn,("address","size","sha256","abi","dependencies","memory_contract","limitations"),name)
        start=address(fn["address"]);size=fn["size"]
        require(type(size) is int and 0<size<=65536 and start+size<=0x100000000,"Invalid function boundary.")
        ranges.append((start,start+size))
        require(isinstance(fn["sha256"],str) and re.fullmatch("[0-9a-f]{64}",fn["sha256"]) is not None,"Invalid range digest.")
        abi=fn["abi"];keys(abi,("status","calling_convention","stack_argument_slots","evidence"),"ABI")
        require(abi["status"] in ("verified","inferred") and abi["calling_convention"] in ("cdecl","stdcall","seh-prolog","seh-epilog","bounded-prefix"),"Unreviewed or unsupported calling convention.")
        if abi["calling_convention"]=="stdcall":require(abi["status"]=="verified","Unverified stdcall contract.")
        require(type(abi["stack_argument_slots"]) is int and 0<=abi["stack_argument_slots"]<=32,"Invalid argument contract.")
        require(isinstance(abi["evidence"],str) and bool(abi["evidence"].strip()),"Missing ABI evidence.")
        deps=fn["dependencies"];keys(deps,("direct","indirect")+(("deferred",) if "deferred" in deps else ()),"dependencies")
        deferred=deps.get("deferred",[])
        require(automatic or "deferred" not in deps,"Deferred calls require the automatic profile.")
        require(isinstance(deferred,list) and len(deferred)<=128,"Invalid deferred direct catalog.")
        for item in deferred:
            keys(item,("site","target","evidence"),"deferred direct call")
            require(start<=address(item["site"])<start+size,"Deferred CALL outside function.")
            address(item["target"])
            require(isinstance(item["evidence"],str) and item["evidence"].strip(),"Missing deferred call evidence.")
        require(isinstance(deps["direct"],list) and all(isinstance(x,str) and x in functions for x in deps["direct"]),"Unknown direct dependency.")
        require(len(set(deps["direct"]))==len(deps["direct"]),"Duplicate dependency.")
        require(isinstance(deps["indirect"],list),"Invalid indirect dependency list.")
        for item in deps["indirect"]:
            keys(item,("site","targets","evidence"),"indirect site")
            site=address(item["site"])
            require(start<=site<start+size,"Indirect site outside function.")
            require(isinstance(item["targets"],list) and bool(item["targets"]) and all(isinstance(x,str) and (x in functions or x in imports) for x in item["targets"]),"Unknown indirect target.")
            require(isinstance(item["evidence"],str) and item["evidence"].strip(),"Missing indirect-call evidence.")
        memory=fn["memory_contract"];keys(memory,("reads","writes","application_writes","evidence"),"memory contract")
        strings(memory["reads"],"reads");strings(memory["writes"],"writes")
        require(type(memory["application_writes"]) is bool,"Invalid memory write declaration.")
        require(isinstance(memory["evidence"],str) and bool(memory["evidence"].strip()),"Missing memory evidence.")
        strings(fn["limitations"],"function limitations")
    ranges.sort()
    require(all(b<=c for (a,b),(c,d) in zip(ranges,ranges[1:])),"Overlapping or duplicate function ranges.")
    for name,group in groups.items():
        require(isinstance(name,str) and re.fullmatch("[a-z][a-z0-9_-]*",name) is not None,"Invalid group label.")
        keys(group,("root","functions","validation_contract","limitations"),"group")
        selected=group["functions"]
        require(isinstance(selected,list) and bool(selected) and all(isinstance(x,str) and x in functions for x in selected),"Unknown group function.")
        require(len(selected)==len(set(selected)) and group["root"] in selected,"Invalid root or duplicate group function.")
        strings(group["limitations"],"group limitations")
        require(isinstance(group["validation_contract"],str),"Invalid validation contract ID.")
        contract=CONTRACTS.get(group["validation_contract"])
        require(contract is not None,"No reviewed validation adapter for this group.")
        deferred=[item for n in selected for item in functions[n]["dependencies"].get("deferred",[])]
        require(len({i["site"] for i in deferred})==len(deferred),"Duplicate deferred CALL site.")
        require({address(i["site"]):address(i["target"]) for i in deferred}==contract.get("runtime_direct_stops",{}),"Deferred calls conflict with execution contract.")
        require(not {address(i["target"]) for i in deferred}&{address(functions[n]["address"]) for n in selected},"Deferred target is already selected.")
        require(aliases==contract.get("import_sites",{}),"Import aliases conflict with execution contract.")
        require(imports==contract.get("imports",{}),"Imports conflict with reviewed execution contract.")
        require(boundaries==contract.get("boundaries",{}),"Boundaries conflict with reviewed execution contract.")
        for boundary in boundaries.values():
            site=address(boundary["site"])
            require(any(address(functions[n]["address"])<=site<address(functions[n]["address"])+functions[n]["size"] for n in selected),"Boundary site outside selected code.")
        require(bool(imports)==(version==2),"Version 2 requires a reviewed import contract.")
        for selected_name in selected:
            require(functions[selected_name]["abi"]["status"]=="verified" or selected_name in contract.get("inferred",set()),"Unapproved inferred ABI.")
            require(functions[selected_name]["abi"]["calling_convention"]==contract.get("abi_conventions",{}).get(selected_name,"cdecl"),
                    "Calling convention conflicts with reviewed contract.")
        require(group["root"]==contract["root"] and set(selected)==set(contract["arguments"]),"Group conflicts with reviewed validation contract.")
        for function,args in contract["arguments"].items():
            require(functions[function]["abi"]["stack_argument_slots"]==args,"Conflicting verified argument metadata.")
            require(functions[function]["memory_contract"]["application_writes"]==contract.get("application_writes",{}).get(function,False),"Conflicting application-write contract.")
        seen=set();pending=[group["root"]]
        while pending:
            function=pending.pop()
            if function in imports:continue
            if function in seen:continue
            require(function in selected,"Dependency is outside group allowlist.")
            seen.add(function)
            deps=functions[function]["dependencies"]
            pending.extend(deps["direct"])
            pending.extend(contract.get("callback_dependencies",{}).get(function,[]))
            for item in deps["indirect"]:pending.extend(item["targets"])
        require(seen==set(selected),"Group includes unreachable/unneeded functions.")
    return manifest


def _unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"Duplicate JSON key.")
        result[key]=value
    return result


def load(path=DEFAULT):
    path=Path(path).resolve()
    require(path.is_relative_to(V.ROOT.resolve()),"Manifest must stay within this workspace.")
    expanded=CONTRACTS.get("crt-cpp-auto-v1",{}).get("expanded_startup") is True
    require(path.stat().st_size<=(8 if expanded else 2)*1024*1024,"Manifest exceeds size limit.")
    try:
        manifest=json.loads(path.read_text(),object_pairs_hook=_unique_object)
    except (ValueError,UnicodeError) as exc:
        raise ManifestError("Malformed manifest JSON.") from exc
    return validate(manifest)


def import_calls(manifest):
    """All original call sites, retaining one runtime binding per actual IAT."""
    imports=manifest.get("imports",{})
    return {**{int(i["site"],16):(name,int(i["iat"],16)) for name,i in imports.items()},
            **{int(site,16):(name,int(imports[name]["iat"],16)) for site,name in manifest.get("import_sites",{}).items()}}
