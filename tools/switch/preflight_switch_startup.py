#!/usr/bin/env python3
"""Build/run the SD PE-loader diagnostic on installed Linux x86_64 and ARM64."""
import json,os,subprocess,sys,struct
from pathlib import Path
if __package__ in (None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch import prepare_switch_startup as S
from tools.pipeline.arm64_audit import target_settings
def run(*,destination=None,diagnostic="switch_startup"):
    out=Path(destination)if destination is not None else S.BUILD
    gen=out/"generated";root=S.W.V.ROOT;diag=root/"diagnostics"/diagnostic
    report=json.loads((out/"preparation.json").read_text())
    results=[]
    for target in ("native","aarch64"):
        compiler,flags,ldflags,runner=target_settings(target)
        build=out/("preflight-"+target);binary=build/"psychonauts_startup"
        command=["cmake","-S",str(diag),"-B",str(build),"-G","Ninja",
            "-DCMAKE_C_COMPILER="+compiler,"-DGENERATED="+str(gen),"-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_C_FLAGS="+" ".join(flags),"-DCMAKE_EXE_LINKER_FLAGS="+" ".join(ldflags)]
        with (out/("compile-"+target+".log")).open("w")as log:
            subprocess.run(command,cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True)
            subprocess.run(["cmake","--build",str(build),"-j","2"],cwd=root,stdout=log,stderr=subprocess.STDOUT,check=True)
        snapshot=out/("snapshot-"+target+".bin")
        register_path=out/("registers-"+target+".bin")
        env=dict(os.environ,PSYCHONAUTS_STARTUP_EXE=str(S.W.R.EXE),PSYCHONAUTS_STARTUP_SNAPSHOT=str(snapshot),
            PSYCHONAUTS_STARTUP_REGISTERS=str(register_path))
        r=subprocess.run([*map(str,runner),str(binary)],cwd=root,env=env,capture_output=True,text=True,timeout=120)
        (out/("run-"+target+".log")).write_text(r.stdout+r.stderr)
        if r.returncode or "CRT diagnostic: PASS"not in r.stdout:raise ValueError("Driver execution failed: "+target)
        expected=(out/"oracle-memory.bin").read_bytes();actual=snapshot.read_bytes()
        # Fixture snapshots include exactly the same mapped readable regions.
        if actual!=expected:raise ValueError("PE-loader driver/original-x86 memory mismatch: "+target)
        registers=struct.unpack("<9I",register_path.read_bytes())
        expected_registers=json.loads((out/"oracle-output.json").read_text())
        if any(registers[i]!=expected_registers[i]for i in (0,1,2,3,4,6,7)):
            raise ValueError("PE-loader driver/original-x86 register mismatch: "+target)
        results.append(dict(defined_registers_match=True,target=target,compiled=True,executed=True,full_guest_memory_match=True,status=0))
        print(target+": diagnostic PASS, full original-x86 guest memory matches")
    report["sd_loader_preflight"]=results
    (out/"preparation.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":
    try:run()
    except Exception:
        import traceback
        (S.BUILD/"preflight-error.txt").write_text(traceback.format_exc())
        print("Preflight failed: build/switch-startup-protection/preflight-error.txt",file=sys.stderr);sys.exit(1)
