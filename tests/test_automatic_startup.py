"""Bounded discovery and real C++ execution using the existing SH2 test runner."""
import copy
import csv
from contextlib import ExitStack
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock
from tools.pipeline import automatic_worklist as A;from tools.pipeline import automatic_startup as B
from tools.validation import validate_manifest as W;from tools.pipeline import function_manifest as M;from tools.validation import validate_recomp as V
from tools.contracts import guest_process as P;from tools.contracts import initializer_spec as J
from tools.pipeline.arm64_audit import binary_name,target_settings

class WorklistSafety(unittest.TestCase):
    def setUp(self):
        root=V.ROOT/"build/test-work/worklist-tests";root.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=root);self.addCleanup(self.temp.cleanup)
        self.work=Path(self.temp.name)
    def synthetic(self,*,sizes=(11,8),conflict=False,seed=None,**budgets):
        code=(b"\xe8"+struct.pack("<i",11)+b"\xe8"+struct.pack("<i",6)+b"\xc3").ljust(16,b"\x90")
        code+=b"\xe8"+struct.pack("<i",-21)+b"\xff\xd0\xc3"
        exe=self.work/"synthetic.exe";V.write_synthetic_pe(code,exe)
        decomp=self.work/"decomp";(decomp/"engine").mkdir(parents=True,exist_ok=True)
        with (decomp/"engine/functions.csv").open("w") as f:
            w=csv.DictWriter(f,fieldnames=["address","name","size"]);w.writeheader()
            for a,n in zip((V.CODE,V.CODE+16),sizes):w.writerow(dict(address=hex(a),name="",size=n))
            if conflict:w.writerow(dict(address=hex(V.CODE),name="conflict",size=12))
        original=V.command
        def command(args,*rest,**kw):
            if args[:1]==["git"] and str(args[2])==str(decomp):return A.R.MAP_REVISION
            return original(args,*rest,**kw)
        with ExitStack() as st:
            for name,value in (("EXE",exe),("DECOMP",decomp)):st.enter_context(mock.patch.object(A.R,name,value))
            st.enter_context(mock.patch.object(A.R,"verify_input",return_value=exe.read_bytes()))
            st.enter_context(mock.patch.object(V,"command",side_effect=command))
            return A.discover(seed or [V.CODE],destination=self.work/"output",**budgets)
    def test_deterministic_closure_cycles_duplicates_and_unresolved_indirect(self):
        a=self.synthetic();b=self.synthetic(seed=[V.CODE,V.CODE])
        self.assertEqual(a,b);self.assertEqual(a["discovered"],2)
        self.assertEqual(a["duplicate_edges"],1);self.assertEqual(a["cycles"],[[hex(V.CODE+16),hex(V.CODE)]])
        self.assertEqual(a["functions"][1]["indirect_unresolved"],[V.CODE+21])
        self.assertEqual([a[k] for k in ("translated","compiled","executed","returned")],[0]*4)
    def test_direct_frontier_defers_exact_calls_and_admits_only_explicit_seeds(self):
        r=self.synthetic(defer_new_calls=True)
        self.assertEqual(r["discovered"],1)
        self.assertEqual(r["functions"][0]["deferred_calls"],
            [dict(site=V.CODE,target=V.CODE+16),dict(site=V.CODE+5,target=V.CODE+16)])
        r=self.synthetic(seed=[V.CODE,V.CODE+16],defer_new_calls=True)
        self.assertEqual(r["discovered"],2)
        self.assertTrue(all(not f["deferred_calls"] for f in r["functions"]))

    def test_each_budget_produces_explicit_frontier(self):
        for budget in (dict(max_functions=1),dict(max_bytes=10),dict(max_instructions=1)):
            with self.subTest(budget=budget):
                r=self.synthetic(**budget);self.assertTrue(r["frontiers"])
                self.assertLessEqual(r["discovered"],1)
    def test_conflicting_interior_unknown_and_uncertain_boundaries(self):
        for kw in (dict(conflict=True),dict(seed=[V.CODE+1]),dict(sizes=(10,8))):
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.synthetic(**kw)
        r=self.synthetic(seed=[V.CODE+32]);self.assertEqual(r["frontiers"],[{"target":hex(V.CODE+32),"reason":"missing_trusted_boundary"}])
    def test_register_import_proof_rejects_partial_writes_and_conflicting_joins(self):
        import capstone as C
        md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
        for text,expected in (("a1 00 10 00 00 ff d0 c3",True),
                              ("a1 00 10 00 00 b0 00 ff d0 c3",False),
                              ("a1 00 10 00 00 74 02 31 c0 ff d0 c3",False),
                              ("a1 00 10 00 00 e8 00 00 00 00 ff d0 c3",False)):
            with self.subTest(code=text):
                self.assertEqual(bool(A.register_imports(list(md.disasm(bytes.fromhex(text),0x100)),{0x1000})),expected)
    def test_large_prefix_limits_reject_before_reading_original_input(self):
        for kwargs in (dict(count=1649),dict(count=True),dict(count=128,max_image_write_bytes=0),
                       dict(count=128,max_image_write_bytes=65537)):
            with self.subTest(kwargs=kwargs),mock.patch.object(B.R,"verify_input") as read:
                with self.assertRaises(ValueError):B.prepare(**kwargs)
                read.assert_not_called()

    def test_seh_scope_requires_readonly_single_level_record_and_instruction_entries(self):
        import capstone as C
        from types import SimpleNamespace as NS
        md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
        raw=bytes.fromhex("55 89 e5 6a ff 68 00 20 40 00 68 00 11 40 00 "
                          "64 a1 00 00 00 00 50 64 89 25 00 00 00 00 "
                          "83 ec 04 c7 45 fc 00 00 00 00 31 c0 c3 b8 01 00 00 00 c3 31 c0 c3")
        ins=list(md.disasm(raw,0x401000))
        entries=[i.address for i in ins if i.mnemonic=="ret"][-2:]
        # Entry points only need to be instruction boundaries, not whole functions.
        record=struct.pack("<III",0xffffffff,*entries)
        sections=[NS(VirtualAddress=0x1000,SizeOfRawData=0x1000,Characteristics=0x60000020),
                  NS(VirtualAddress=0x2000,SizeOfRawData=0x200,Characteristics=0x40000040)]
        pe=NS(sections=sections,get_data=lambda a,n:record)
        self.assertEqual(A.seh3_scope(ins,pe,0x400000)["entries"],entries)
        for bad in (struct.pack("<III",0,*entries),
                    struct.pack("<III",0xffffffff,entries[0],entries[0]),
                    struct.pack("<III",0xffffffff,0x401001,0x401002)):
            pe.get_data=lambda a,n,bad=bad:bad
            self.assertIsNone(A.seh3_scope(ins,pe,0x400000))
        pe.get_data=lambda a,n:record
        sections[1].Characteristics|=0x80000000
        self.assertIsNone(A.seh3_scope(ins,pe,0x400000))

    def test_invalid_budgets_and_external_output_rejected(self):
        for kw in (dict(max_functions=0),dict(max_functions=2049),dict(max_bytes=True),dict(destination=V.ROOT/"tools")):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                A.discover([V.CODE],**({"destination":self.work}|kw))

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class RealAutomaticCpp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports={}
        for count in (4,8):
            for target in ("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",):
                cls.reports[count,target]=B.run(count,target=target,random_count=32)
    def sample(self,count=8,*,target="native",opt="O0",env=None,budgets=None,memory_patch=(),case_changes=None):
        from tools.contracts.startup_fixture import get
        adapter,plan,path,code,ins=get(count,budgets or {})
        case=adapter.make_case(0);case.update(case_changes or {});v=adapter.make_vector(case,0)
        if memory_patch:
            memory=bytearray(v[3])
            for address,raw in memory_patch:
                off=P.memory_offset(adapter.process(),address,len(raw),P.R|P.W);memory[off:off+len(raw)]=raw
            v=(*v[:3],bytes(memory))
        with mock.patch.dict(os.environ,env or {}):o=adapter.oracle(code,ins,v,case,0)
        n=W.S.native(path.parent/binary_name(opt,target),v,W.K.CRT_HANDOFF,extra_words=adapter.EXTRA_WORDS,
            input_words=adapter.services(case,0),runner=target_settings(target)[3],env=env)
        return adapter,plan,case,v,o,n
    def test_both_automated_batches_compile_execute_and_match_all_modes(self):
        for key,r in self.reports.items():
            with self.subTest(batch_target=key):
                self.assertTrue(r["success"],r)
                self.assertEqual(r["totals"],{"passed":160,"failed":0,"errors":0})
                self.assertTrue(r["compiled"] and r["execution_attempted"])
                self.assertTrue(r["input_unchanged"] and r["sources_unchanged"])
    def test_first_callback_and_seven_more_genuinely_return_in_void_order(self):
        t,plan,c,v,o,n=self.sample()
        self.assertEqual(t.compare(n,o,v,c,0),[])
        self.assertEqual(o["cpp_wire"][8:12],[10,8,1,1])
        self.assertEqual([d[0] for d in o["initializer_dispatches"]][3:],[*plan["callbacks"],plan["next_callback"]])
        for i,a in enumerate(plan["callbacks"],1):
            row=o["cpp_wire"][12+16*i:28+16*i]
            self.assertEqual(row[1],a);self.assertEqual(row[11:13],[1,v[0][4]-136])
        self.assertNotEqual(o["cpp_wire"][12+16*2+13],0) # void callback EAX must not terminate the walk
        self.assertEqual(o["stop"][:2],[10,0x6EE170]);self.assertNotIn(plan["next_callback"],o["trace"])
        self.assertEqual(P.read32(t.process(),n["memory"],J.CRT+0x104),0x6EDC4C)
        self.assertNotIn(0x6EDC4C,o["trace"]) # registration is not execution at exit
        self.assertNotIn(0x6ED53D,o["trace"]) # bounded C++ table not complete
    def test_mainargs_has_owned_terminated_vectors_and_exact_original_outputs(self):
        t,plan,c,v,o,n=self.sample(4)
        for address,value in ((0x795DE4,1),(0x795DEC,J.CRT+0x200),(0x795DE8,J.CRT+0x210),(0x795DF4,0),
                              (J.CRT+0x204,0),(J.CRT+0x210,0)):
            self.assertEqual(P.read32(t.process(),n["memory"],address),value)
        off=P.memory_offset(t.process(),J.CRT+0x220,16)
        self.assertEqual(n["memory"][off:off+16],b"Psychonauts.exe\0")
        self.assertEqual([row[0] for row in o["cpp_services"]],[int(t.imports[name]["token"],16) for name in ("_decode_pointer","_onexit","__getmainargs")])
    def test_import_entry_stops_before_getmainargs_effects(self):
        plan,path=B.prepare(4);token=M.load(path)["imports"]["__getmainargs"]["token"]
        env=dict(os.environ,PSYCHONAUTS_CPP_STOP_TOKEN=token)
        t,plan,c,v,o,n=self.sample(4,env=env)
        self.assertEqual(t.compare(n,o,v,c,0),[])
        self.assertEqual(o["stop"][:2],[8,int(token,16)])
        self.assertEqual(o["cpp_wire"][9],0);self.assertNotIn(0x6ED46B,o["trace"])
    def test_special_epilogue_guard_and_corrupt_observations_fail_closed(self):
        t,plan,c,v,o,n=self.sample(4,env=dict(os.environ,PSYCHONAUTS_RAW_CPP_EPILOG="1"))
        self.assertEqual(n["exit_code"],82)
        t,plan,c,v,o,n=self.sample(4)
        for full_offset in (774+9,774+12+16+11,1042,1042+128+6):
            bad=copy.deepcopy(n);bad["extra"][full_offset-9]^=1
            self.assertIn("native_full_execution_trace",t.compare(bad,o,v,c,0))
        badn=copy.deepcopy(n);bado=copy.deepcopy(o)
        for result in (badn,bado):
            memory=bytearray(result["memory"]);P.write32(t.process(),memory,0x795DE4,0);result["memory"]=bytes(memory)
        self.assertIn("independent_CPP_data_contract",t.compare(badn,bado,v,c,0))
    def test_discovered_unexecuted_error_paths_are_not_counted_as_execution(self):
        t,plan,c,v,o,n=self.sample(8)
        self.assertEqual(plan["discovered"],14)
        self.assertEqual(len(t.addresses),30);self.assertEqual(t.execution_summary["executed"],24)
        self.assertEqual(t.execution_summary["returned"],20)
        self.assertNotIn(0x6ED272,o["trace"]);self.assertNotIn(0x6EDB3E,o["trace"])
        for name in ("_lock","_unlock","__dllonexit"):
            self.assertNotIn(int(t.imports[name]["token"],16),[row[0] for row in o["cpp_services"]])
    def test_manifest_and_real_register_import_provenance_remain_checked(self):
        plan,path=B.prepare(4);m=M.load(path)
        self.assertEqual(M.import_calls(m)[0x6ED1EE],("_decode_pointer",0x700180))
        self.assertEqual(len(m["import_sites"]),5)
        bad=copy.deepcopy(m);bad["import_sites"]["0x6ed217"]="_onexit"
        with self.assertRaises(ValueError):M.validate(bad)
        self.assertTrue(all(f["abi"]["status"]=="inferred" for n,f in m["functions"].items() if n.startswith("auto_")))

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class ScaledAutomaticCpp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports={};cls.observations={}
        cls.targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        cls._probe_builds=set()
    @classmethod
    def ensure_prefixes(cls,counts=(16,32,64)):
        # Preserve every original matrix/case; run only when a test consumes it.
        for count in counts:
            for target in cls.targets:
                if (count,target)in cls.reports:continue
                cls.reports[count,target]=B.run(count,target=target,random_count=4,max_functions=96 if count==64 else 48)
                cls._probe_builds.add((count,target))
                t=W.process_adapter(B.ID);ref=t.last_reference
                cls.observations[count,target]={"summary":dict(t.execution_summary),"events":copy.deepcopy(ref.events),
                    "services":copy.deepcopy(ref.cpp_services),"owners":copy.deepcopy(ref.service_owners),
                    "cpp_returned":ref.entry[6],"header":[ref.read(0x10000000+4*i) for i in range(4)] if t.has_heap else []}
    def test_16_32_64_prefixes_match_both_architectures_and_all_modes(self):
        self.ensure_prefixes()
        for key,report in self.reports.items():
            with self.subTest(prefix_target=key):
                self.assertTrue(report["success"],report.get("stage_error") or report.get("results"))
                self.assertEqual(report["totals"],{"passed":48,"failed":0,"errors":0})
                self.assertEqual(report["oracle_evaluations"],12)
                self.assertTrue(report["fresh_startup_per_native_case"])
    def test_64_actual_callbacks_return_with_all_function_and_block_observations(self):
        self.ensure_prefixes((64,))
        for key,data in self.observations.items():
            if key[0]!=64:continue
            summary=data["summary"];events=data["events"]
            self.assertEqual(summary["callbacks_completed"],64)
            self.assertEqual((summary["executed"],summary["returned"]),(95,91))
            self.assertEqual(summary["stop"],[10,0x6EEC40])
            self.assertEqual(summary["base_block_events"],67) # exceeds previous trace buffer
            self.assertEqual(len(events),66)
            self.assertEqual(sum(row[11]==1 for row in events),64)
            self.assertEqual([row[0] for row in events],[0x7004DC+4*i for i in range(66)])
            self.assertFalse(data["cpp_returned"])
    def test_original_array_loop_uses_the_actual_SH2_allocator_and_guest_backing(self):
        self.ensure_prefixes((32,64))
        for key,data in self.observations.items():
            if key[0]<32:continue
            summary=data["summary"]
            self.assertGreater(summary["instructions_executed"],200000)
            self.assertEqual(summary["heap_used"],32768)
            self.assertEqual(data["header"],[15,16404,0x53483248,0])
            mallocs=[row for row,owner in zip(data["services"],data["owners"]) if owner["name"]=="_aligned_malloc"]
            self.assertEqual(len(mallocs),1);self.assertEqual(mallocs[0][3:5],[16384,16])
            self.assertEqual(mallocs[0][6],0x10000020)
            self.assertLessEqual(summary["image_write_bytes"],4096)
    def probe(self,*,mutate=None,stop_malloc=False,target="native"):
        import pefile,capstone as C
        count=32 if stop_malloc else 16
        plan,path=B.prepare(count);t=W.process_adapter(B.ID);m=M.load(path)
        if (count,target)not in self._probe_builds:
            W.build(m,plan["group"],target=target);self._probe_builds.add((count,target))
        pe=pefile.PE(data=W.R.verify_input());md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
        try:code={int(f["address"],16):pe.get_data(int(f["address"],16)-0x400000,f["size"]) for f in m["functions"].values()}
        finally:pe.close()
        ins={a:list(md.disasm(raw,a)) for a,raw in code.items()}
        c=t.make_case(0);v=t.make_vector(c,0)
        if mutate is not None:
            memory=bytearray(v[3]);struct.pack_into("<I",memory,0x7004E4-t.process()["base"],mutate)
            v=(*v[:3],bytes(memory)) # loader input only: never the original file or a checkpoint
        env=dict(os.environ)
        if stop_malloc:env["PSYCHONAUTS_CPP_STOP_TOKEN"]=t.imports["_aligned_malloc"]["token"]
        with mock.patch.dict(os.environ,env):o=t.oracle(code,ins,v,c,0)
        n=W.S.native(path.parent/binary_name("O0",target),v,W.K.CRT_HANDOFF,extra_words=t.EXTRA_WORDS,
            input_words=t.services(c,0),env=env,runner=target_settings(target)[3])
        self.assertEqual(t.compare(n,o,v,c,0),[])
        return t,o,n
    def test_live_table_values_NULL_and_unresolved_targets_are_never_fabricated(self):
        t,o,n=self.probe(mutate=0x6EE0B0) # same genuine numeric function appears twice
        self.assertEqual(o["cpp_wire"][9],16)
        self.assertEqual(o["cpp_wire"][45],0x6EE0B0)
        t,o,n=self.probe(mutate=0)
        self.assertEqual(o["cpp_wire"][9],15);self.assertEqual(o["stop"][:2],[9,0x6EE270])
        t,o,n=self.probe(mutate=0x6EEC40)
        self.assertEqual(o["cpp_wire"][9],1);self.assertEqual(o["stop"][:2],[9,0x6EEC40])
        self.assertEqual(o["cpp_wire"][11],1);self.assertNotIn(0x6EEC40,o["trace"])
    def test_first_allocation_dependency_can_stop_before_any_heap_effect(self):
        for target in self.targets:
            t,o,n=self.probe(stop_malloc=True,target=target)
            self.assertEqual(o["cpp_wire"][9],20)
            self.assertEqual(o["heap_used"],0)
            off=P.memory_offset(t.process(),0x10000000,16)
            self.assertEqual(n["memory"][off:off+16],bytes(16))
    def test_incremental_cache_reuses_and_rejects_corrupted_objects(self):
        from tools.validation import validate_sh2_calls as compiler
        plan,path=B.prepare(16);m=M.load(path);dest=path.parent
        first={};W.build(m,plan["group"],progress=first)
        before={opt:W.V.digest(dest/binary_name(opt,"native")) for opt in ("O0","O2")}
        second={};W.build(m,plan["group"],progress=second)
        stats=json.loads((dest/"build-cache-native.json").read_text())
        self.assertEqual(second["translation_reused"],38)
        self.assertEqual(stats["compiled"],0);self.assertEqual(stats["reused"],82)
        key=stats["object_keys"]["O0"][0];obj=compiler.OBJECT_CACHE/(key+".o")
        original=obj.read_bytes();obj.write_bytes(bytes([original[0]^1])+original[1:])
        try:W.build(m,plan["group"])
        finally:
            # A successful rebuild already repairs the cache; restore only if a
            # command failed before that repair, retaining the original digest.
            if W.V.digest(obj)!=__import__("hashlib").sha256(original).hexdigest():obj.write_bytes(original)
        repaired=json.loads((dest/"build-cache-native.json").read_text())
        self.assertEqual(repaired["compiled"],1)
        self.assertEqual(before,{opt:W.V.digest(dest/binary_name(opt,"native")) for opt in ("O0","O2")})
        t=W.process_adapter(B.ID);old=t.preamble
        with mock.patch.object(t,"preamble",side_effect=lambda:old()+"\n/* dependency invalidation control */\n"):
            W.build(m,plan["group"])
        changed=json.loads((dest/"build-cache-native.json").read_text())
        self.assertNotEqual(changed["object_keys"]["O0"][0],stats["object_keys"]["O0"][0])
        self.assertNotEqual(changed["object_keys"]["O2"][0],stats["object_keys"]["O2"][0])
        W.build(m,plan["group"]) # restore exact production settings/artifacts


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class LargeAutomaticCpp(unittest.TestCase):
    BUDGETS={
        128:dict(max_functions=192),
        256:dict(max_functions=320,max_image_write_bytes=16384),
        512:dict(max_functions=576,max_bytes=32768,max_instructions=8192,max_image_write_bytes=16384)}
    @classmethod
    def setUpClass(cls):
        cls.reports={};cls.observations={}
        targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        for count in (128,256,512):
            for target in targets:
                report=B.run(count,target=target,random_count=4,**cls.BUDGETS[count])
                t=W.process_adapter(B.ID);ref=t.last_reference
                cls.reports[count,target]=report
                cls.observations[count,target]={"summary":dict(t.execution_summary),"events":copy.deepcopy(ref.events),
                    "services":[dict(owner,row=row) for owner,row in zip(ref.service_owners,ref.cpp_services)],
                    "cpp_returned":bool(ref.entry[6])}

    def test_large_prefixes_match_both_architectures_and_all_modes(self):
        for key,report in self.reports.items():
            with self.subTest(prefix_target=key):
                self.assertTrue(report["success"],report.get("stage_error") or report.get("results"))
                self.assertEqual(report["totals"],dict(passed=48,failed=0,errors=0))
                self.assertTrue(report["compiled"] and report["execution_attempted"])
                self.assertTrue(report["input_unchanged"] and report["sources_unchanged"])
                self.assertEqual(report["oracle_evaluations"],12)

    def test_actual_large_callback_returns_and_distinct_functions(self):
        expected={128:(162,178,171,167,0x6EF540),256:(292,308,301,296,0x6F07A0),
                  512:(548,564,557,552,0x6F2860)}
        for key,data in self.observations.items():
            count,target=key;summary=data["summary"];auto=self.reports[key]["automation"]
            discovered,compiled,executed,returned,next_target=expected[count]
            with self.subTest(prefix_target=key):
                self.assertEqual((auto["discovered"],auto["selected_total"],summary["executed"],summary["returned"]),
                                 (discovered,compiled,executed,returned))
                self.assertEqual(summary["callbacks_completed"],count)
                self.assertEqual(summary["stop"],[10,next_target])
                self.assertTrue(summary["batch_completed"]);self.assertFalse(summary["runtime_blocked"])
                self.assertFalse(data["cpp_returned"])
                self.assertEqual(sum(row[11]==1 for row in data["events"]),count)
                self.assertEqual([row[0] for row in data["events"]],[0x7004DC+4*i for i in range(count+2)])
                self.assertEqual(data["events"][-1][1],next_target)
                self.assertEqual(data["events"][-1][11],2) # pending, never completed
                self.assertEqual(summary["fp_top"],0)
                self.assertLessEqual(summary["image_write_bytes"],self.BUDGETS[count].get("max_image_write_bytes",4096))

    def test_memset_writes_real_guest_bytes_and_stops_before_effects_when_requested(self):
        targets=("native","aarch64") if (256,"aarch64") in self.reports else ("native",)
        for target in targets:
            observed=[r for r in self.observations[256,target]["services"] if r["name"]=="memset"]
            self.assertEqual(len(observed),1);event=observed[0]
            self.assertEqual((event["callback"],event["row"][2:7]),(207,[0x4EA739,0x78BB20,0,128,0x78BB20]))
            patches=((0x78BB20,b"\xa5"*128),) # diagnostic loader input, not the game file
            for stop in (False,True):
                env=dict(os.environ)
                if stop:env["PSYCHONAUTS_CPP_STOP_TOKEN"]=event["token"]
                t,plan,c,v,o,n=RealAutomaticCpp.sample(self,256,target=target,
                    budgets=self.BUDGETS[256],env=env,memory_patch=patches)
                self.assertEqual(t.compare(n,o,v,c,0),[])
                off=P.memory_offset(t.process(),0x78BB20,128)
                # Original stores after the memset return initialize twelve
                # DWORDs at offsets 76..123 to -1 and byte 124 to zero.
                expected=bytearray(128);expected[76:124]=b"\xff"*48
                self.assertEqual(n["memory"][off:off+128],b"\xa5"*128 if stop else bytes(expected))
                if stop:
                    self.assertEqual(o["cpp_wire"][9],206)
                    self.assertEqual(o["stop"][:2],[8,int(event["token"],16)])
                else:self.assertEqual(o["cpp_wire"][9],256)
                bad=copy.deepcopy(n);bad["extra"][-1]^=1
                self.assertIn("native_full_execution_trace",t.compare(bad,o,v,c,0))

    def test_original_write_footprint_limit_remains_an_explicit_stop(self):
        t,plan,c,v,o,n=RealAutomaticCpp.sample(self,256,budgets=dict(max_functions=320))
        self.assertEqual(o.get("details"),["image_write_budget"])
        self.assertEqual(t.last_reference.completed,191)
        self.assertEqual(t.execution_summary["fault_pc"],0x6EFE34)
        self.assertEqual(t.compare(n,o,v,c,0),["execution_error"])


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class FullTableAutomaticCpp(unittest.TestCase):
    """Attempt every original slot, preserving the first real runtime frontier."""
    BUDGETS=dict(max_functions=1792,max_bytes=65536,max_instructions=32768,max_image_write_bytes=32768)
    @classmethod
    def setUpClass(cls):
        cls.reports={};cls.observations={}
        targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        for target in targets:
            cls.reports[target]=B.run(1648,target=target,random_count=2,**cls.BUDGETS)
            t=W.process_adapter(B.ID);ref=t.last_reference
            cls.observations[target]={"summary":copy.deepcopy(t.execution_summary),
                "events":copy.deepcopy(ref.events),"services":copy.deepcopy(ref.cpp_services),
                "owners":copy.deepcopy(ref.service_owners),"returned":bool(ref.entry[6]),
                "reservation":ref.virtual_reservation,"counter_reads":ref.counter_reads}

    def test_full_closure_compiles_and_matches_at_the_real_frontier(self):
        for target,r in self.reports.items():
            with self.subTest(target=target):
                self.assertTrue(r["success"],r.get("stage_error") or r.get("results"))
                self.assertEqual(r["totals"],dict(passed=40,failed=0,errors=0))
                self.assertTrue(r["compiled"] and r["execution_attempted"])
                self.assertTrue(r["input_unchanged"] and r["sources_unchanged"])
                self.assertEqual(r["oracle_evaluations"],10)
                auto=r["automation"]
                self.assertEqual((auto["discovered"],auto["selected_total"]),(1715,1731))

    def test_real_callbacks_stop_before_rdtsc_without_claiming_crt_completion(self):
        for target,d in self.observations.items():
            with self.subTest(target=target):
                summary=d["summary"]
                self.assertEqual(summary["callbacks_completed"],1632)
                self.assertEqual((summary["executed"],summary["returned"]),(1690,1683))
                self.assertEqual(summary["stop"],[9,0x6A7698])
                self.assertEqual(summary["blocker"]["mnemonic"],"rdtsc")
                self.assertFalse(d["returned"]);self.assertTrue(summary["runtime_blocked"])
                self.assertFalse(summary["batch_completed"])
                self.assertEqual(sum(row[11]==1 for row in d["events"]),1632)
                self.assertEqual(d["events"][-1][1],0x6FB8E0)
                self.assertEqual([row[0] for row in d["events"]],[0x7004DC+4*i for i in range(1634)])
                self.assertEqual(summary["exit_registrations"],21)
                self.assertEqual(d["reservation"],(0x08000000,0x700000))
                self.assertEqual(d["counter_reads"],1)

    def test_additional_cpu_and_platform_contracts_are_actually_exercised(self):
        for target,d in self.observations.items():
            with self.subTest(target=target):
                records=list(zip(d["owners"],d["services"]))
                cpus=[row for owner,row in records if owner["name"]=="cpuid"]
                self.assertEqual([row[0] for row in cpus],[0x69B8BC,0x69B8C3])
                self.assertEqual([row[2] for row in cpus],[0,1])
                self.assertEqual([row[4:] for row in cpus],
                    [[4,0x756e6547,0x6c65746e,0x49656e69],[0x663,0x800,0x80000001,0x0781abfd]])
                for name,ret,cleanup in (("strncpy",0x691BB7,4),("VirtualAlloc",0x6A4B25,20),
                                         ("QueryPerformanceFrequency",0x6A7663,8),("QueryPerformanceCounter",0x6A7698,8)):
                    rows=[row for owner,row in records if owner["name"]==name]
                    self.assertEqual(len(rows),1)
                    self.assertEqual(rows[0][2],ret);self.assertEqual(rows[0][7],rows[0][1]+cleanup)

    def test_string_and_reservation_entry_stops_precede_effects(self):
        for target in self.reports:
            for name,count,ret in (("strncpy",1592,0x691BB7),("VirtualAlloc",1631,0x6A4B25)):
                plan,path=B.prepare(1648,**self.BUDGETS)
                token=M.load(path)["imports"][name]["token"]
                env=dict(os.environ,PSYCHONAUTS_CPP_STOP_TOKEN=token)
                t,plan,c,v,o,n=RealAutomaticCpp.sample(self,1648,target=target,budgets=self.BUDGETS,env=env)
                self.assertEqual(t.compare(n,o,v,c,0),[])
                self.assertEqual(o["cpp_wire"][9],count)
                self.assertEqual(o["stop"][:2],[8,int(token,16)])
                self.assertNotIn(ret,o["trace"])
                self.assertIsNone(t.last_reference.virtual_reservation)
                if name=="strncpy":
                    off=P.memory_offset(t.process(),0x793308,12)
                    self.assertEqual(n["memory"][off:off+12],v[3][off:off+12])
                # Matching final state cannot conceal corrupted execution evidence.
                bad=copy.deepcopy(n);bad["extra"][-1]^=1
                self.assertIn("native_full_execution_trace",t.compare(bad,o,v,c,0))

class GuestTimingInputs(unittest.TestCase):
    def test_profiles_have_coherent_distinct_units_and_progress(self):
        from tools.contracts import guest_timing as G
        for name in G.PROFILES:
            for index in range(10):
                d=G.validate(G.profile(name,index))
                for kind in (1,2):
                    values=[G.value(d,n,kind) for n in range(len(d["times_ns"]))]
                    self.assertTrue(all(0<((b-a)&G.MASK)<(1<<63) for a,b in zip(values,values[1:])))
                for n,t in enumerate(d["times_ns"]):
                    self.assertEqual(G.value(d,n,1),d["qpc_epoch"]+t*d["qpc_hz"]//G.BILLION)
                    self.assertEqual(G.value(d,n,2),(d["tsc_epoch"]+t*d["tsc_hz"]//G.BILLION)&G.MASK)
    def test_wrap_profile_crosses_32_bit_qpc_and_64_bit_tsc(self):
        from tools.contracts import guest_timing as G
        d=G.validate(G.profile("wrap"))
        self.assertLess(G.value(d,0,1),1<<32);self.assertGreater(G.value(d,2,1),1<<32)
        self.assertGreater(G.value(d,1,2),G.value(d,3,2))
        self.assertEqual((G.value(d,3,2)-G.value(d,1,2))&G.MASK,7200000000)
    def test_wide_multiply_is_exact_before_division(self):
        from tools.contracts import guest_timing as G
        d=G.profile("high")
        self.assertGreater(d["times_ns"][0]*d["tsc_hz"],1<<64)
        self.assertEqual((G.value(d,3,2)-G.value(d,1,2))&G.MASK,216000000)
    def test_invalid_frequencies_epochs_progress_overflow_and_exhaustion(self):
        from tools.contracts import guest_timing as G
        for patch in (dict(qpc_hz=0),dict(tsc_hz=0),dict(tsc_hz=1<<32),
                      dict(times_ns=[]),dict(times_ns=[0,0]),dict(times_ns=[1,0]),
                      dict(times_ns=[-1,2]),dict(times_ns=[0,1<<63]),
                      dict(qpc_epoch=(1<<63)-1),dict(tsc_epoch=1<<64),
                      dict(qpc_hz=1,times_ns=[0,1]),
                      dict(tsc_hz=1,times_ns=[0,1]),
                      dict(times_ns=[0,(1<<63)-1])):
            with self.subTest(patch=patch),self.assertRaises(ValueError):
                G.validate(dict(G.profile("standard"),**patch))
        with self.assertRaises(ValueError):G.profile("unknown")
        with self.assertRaises(ValueError):G.value(G.profile("standard"),4,1)

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class CompleteCrtApplication(unittest.TestCase):
    BUDGETS=dict(FullTableAutomaticCpp.BUDGETS,timing_profile="matrix",
                 continue_crt=True,extra_roots=(0x465FC0,))
    @classmethod
    def setUpClass(cls):
        from tools.contracts import cpp_startup_contract as T;from tools.contracts import guest_timing as G
        cls.reports={};cls.observations={}
        targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        old=T.CppStartup.oracle
        for target in targets:
            observed=[]
            def capture(adapter,code,instructions,vector,case,index):
                o=old(adapter,code,instructions,vector,case,index)
                ref=adapter.last_reference
                observed.append(dict(index=index,summary=copy.deepcopy(adapter.execution_summary),
                    expected_lock=hex(case["owner"]) if case["mode"]=="own" else "0x0",
                    error=o.get("error"),timing_events=o.get("timing_events_consumed"),
                    rdtsc=o.get("modeled_rdtsc"),events=copy.deepcopy(ref.events),
                    timer_scale=struct.unpack("<d",ref.u.mem_read(0x795A28,8))[0],
                    sqrt_calls=sum(x["name"]=="_CIsqrt" for x in ref.service_owners),
                    trace_points=sorted(set(o.get("trace",[]))&{0x6ED53D,0x6ED53F,0x6ED5BB,0x465FC0,0x534680,0x534695}),
                    final_pc=ref.u.reg_read(__import__("unicorn").x86_const.UC_X86_REG_EIP)))
                return o
            with mock.patch.object(T.CppStartup,"oracle",capture):
                cls.reports[target]=B.run(1648,target=target,random_count=2,**cls.BUDGETS)
            cls.observations[target]=observed

    def test_original_startup_matches_native_in_all_modes_and_profiles(self):
        for target,r in self.reports.items():
            with self.subTest(target=target):
                self.assertTrue(r["success"],r.get("stage_error") or r.get("results"))
                self.assertEqual(r["totals"],dict(passed=40,failed=0,errors=0))
                self.assertTrue(r["compiled"] and r["execution_attempted"])
                self.assertTrue(r["input_unchanged"] and r["sources_unchanged"])
                self.assertEqual(r["oracle_evaluations"],10)
                self.assertEqual((r["automation"]["discovered"],r["automation"]["selected_total"]),(1716,1732))

    def test_all_original_callbacks_return_before_original_crt_handoff(self):
        for target,rows in self.observations.items():
            self.assertEqual(len(rows),10)
            for d in rows:
                with self.subTest(target=target,index=d["index"]):
                    a=d["summary"];self.assertIsNone(d["error"])
                    self.assertEqual(a["callbacks_completed"],1648)
                    for key in ("all_callbacks_returned","cpp_walker_returned","crt_return_reached",
                                "application_call_executed","application_wrapper_executed"):
                        self.assertTrue(a[key],key)
                    self.assertEqual((a["crt_state"],a["startup_lock"]),(2,d["expected_lock"]))
                    self.assertEqual([r[0] for r in d["events"]],[0x7004DC+4*i for i in range(1649)])
                    self.assertEqual(sum(r[11]==1 for r in d["events"]),1648)
                    self.assertEqual(d["trace_points"],sorted([0x6ED53D,0x6ED53F,0x6ED5BB,0x465FC0,0x534680,0x534695]))
                    self.assertEqual((a["executed"],a["returned"]),(1714,1706))

    def test_real_timer_retries_units_scale_and_wrap(self):
        from tools.contracts import guest_timing as G
        for target,rows in self.observations.items():
            for d in rows:
                with self.subTest(target=target,index=d["index"]):
                    name=G.PROFILES[d["index"]%5];profile=G.profile(name,d["index"])
                    retry=name in ("retry","threshold")
                    self.assertEqual(d["timing_events"],8 if retry else 4)
                    self.assertEqual(d["rdtsc"],[0x6A7698,0x6A76D6]*(2 if retry else 1))
                    self.assertEqual(d["sqrt_calls"],5 if retry else 1)
                    self.assertAlmostEqual(d["timer_scale"],1/profile["tsc_hz"],delta=1e-24)

    def test_first_application_dependency_is_real_steam_call_without_a_return(self):
        for target,rows in self.observations.items():
            for d in rows:
                with self.subTest(target=target,index=d["index"]):
                    b=d["summary"]["blocker"]
                    self.assertEqual((b["name"],b["dll"],b["executed_call_site"],b["return_address"]),
                        ("SteamAPI_Init","steam_api.dll","0x534695","0x53469b"))
                    self.assertEqual(d["summary"]["live_optional_callback"],"0x0")
                    self.assertEqual(d["summary"]["stop"],[8,int(b["token"],16)])
                    self.assertTrue(d["summary"]["runtime_blocked"])
                    self.assertNotIn("0x534680",d["summary"]["returned_addresses"])

    def test_bad_and_exhausted_clock_profiles_stop_at_original_boundaries(self):
        from tools.contracts import guest_timing as G
        mutations=[
            (G.BASE,struct.pack("<I",0),8,"QueryPerformanceFrequency"),
            (G.BASE+4,struct.pack("<I",0),8,"QueryPerformanceFrequency"),
            (G.BASE+40,struct.pack("<Q",0),8,"QueryPerformanceFrequency"),
            (G.BASE+16,struct.pack("<Q",(1<<63)-1),8,"QueryPerformanceFrequency"),
            (G.BASE+12,struct.pack("<I",1),9,0x6A7698),
            (G.BASE+12,struct.pack("<I",2),8,"QueryPerformanceCounter")]
        for target in self.reports:
            for address,raw,reason,name in mutations:
                with self.subTest(target=target,address=hex(address),value=raw.hex()):
                    t,plan,c,v,o,n=RealAutomaticCpp.sample(self,1648,target=target,
                        budgets=self.BUDGETS,memory_patch=((address,raw),))
                    self.assertEqual(t.compare(n,o,v,c,0),[])
                    token=int(t.imports[name]["token"],16) if isinstance(name,str) else name
                    self.assertEqual(o["stop"][:2],[reason,token])
                    self.assertEqual(o["cpp_wire"][9],1632)
                    self.assertFalse(t.execution_summary["application_call_executed"])
                    bad=copy.deepcopy(n);bad["extra"][-1]^=1
                    self.assertIn("native_full_execution_trace",t.compare(bad,o,v,c,0))

    def test_windows_volume_profiles_fail_closed_without_skipping_callbacks(self):
        for target in self.reports:
            for address,raw,name in (
                (J.CRT+0x720,struct.pack("<I",0),"GetModuleHandleA"),
                (J.CRT+0x740,struct.pack("<I",0),"GetDiskFreeSpaceA")):
                t,plan,c,v,o,n=RealAutomaticCpp.sample(self,1648,target=target,
                    budgets=self.BUDGETS,memory_patch=((address,raw),))
                self.assertEqual(t.compare(n,o,v,c,0),[])
                self.assertEqual(o["stop"][:2],[8,int(t.imports[name]["token"],16)])
                self.assertEqual(o["cpp_wire"][9],1635)
                self.assertFalse(t.execution_summary["application_call_executed"])

    def test_cpp_eh_metadata_proves_only_guarded_exception_entries(self):
        import capstone as C,pefile
        pe=pefile.PE(data=W.R.verify_input())
        try:
            md=C.Cs(C.CS_ARCH_X86,C.CS_MODE_32);md.detail=True
            ins=list(md.disasm(pe.get_data(0x465FC0-0x400000,172),0x465FC0))
            scope=A.cxx_scope(ins,pe,0x400000)
            self.assertEqual(scope["table"],0x77BAA0)
            self.assertIn(0x46601F,scope["entries"])
            self.assertNotIn(0x466039,scope["entries"]) # legitimate normal branch
            get=pe.get_data
            def corrupted(rva,length=None):
                b=get(rva,length)
                return bytes(4)+b[4:] if rva==0x77BAA0-0x400000 else b
            with mock.patch.object(pe,"get_data",side_effect=corrupted):
                self.assertIsNone(A.cxx_scope(ins,pe,0x400000))
        finally:pe.close()

    def test_explicit_low_stack_input_faults_without_claiming_completion(self):
        # Deliberately retain the old 512-byte stress input as a fault control.
        # The later original string helper genuinely exhausts that stack.
        from tools.contracts import cpp_startup_contract as T
        old=T.CppStartup.make_case
        def low(adapter,index):
            c=old(adapter,index);c["esp"]=W.K.STACK+0x200;return c
        for target in self.reports:
            with mock.patch.object(T.CppStartup,"make_case",low):
                t,plan,c,v,o,n=RealAutomaticCpp.sample(self,1648,target=target,budgets=self.BUDGETS)
            self.assertIn("error",o);self.assertIn("error",n)
            self.assertEqual(t.last_reference.completed,1635)
            self.assertEqual(t.execution_summary["fault_pc"],0x40AF43)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class ApplicationClientAbsent(unittest.TestCase):
    """Reuse the original automatic-startup runner, not a second harness."""
    sample=RealAutomaticCpp.sample
    budgets=dict(timing_profile="standard",continue_crt=True,steam_profile="client-unavailable",
        extra_roots=(0x465FC0,0x4659C0,0x6ED330,0x465680),max_functions=1792,
        max_bytes=65536,max_instructions=32768,max_image_write_bytes=32768)
    @classmethod
    def setUpClass(cls):
        cls.targets=("native","aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS")=="1" else ("native",)
        plan,path=B.prepare(1648,**cls.budgets)
        for target in cls.targets:W.build(M.load(path),plan["group"],target=target)
    def test_actual_failure_branch_stack_probe_mutex_and_resource_frontier(self):
        for target in self.targets:
            for opt in ("O0","O2"):
                for flat in (False,True):
                    with self.subTest(target=target,opt=opt,flat=flat):
                        env=dict(os.environ)
                        if flat:env["PSYCHONAUTS_TEST_FLAT"]="1"
                        else:env.pop("PSYCHONAUTS_TEST_FLAT",None)
                        t,plan,c,v,o,n=self.sample(1648,target=target,opt=opt,env=env,budgets=self.budgets)
                        self.assertEqual(t.compare(n,o,v,c,0),[])
                        summary=t.execution_summary
                        self.assertTrue(summary["all_callbacks_returned"])
                        self.assertEqual(summary["crt_state"],2);self.assertEqual(summary["startup_lock"],"0x0")
                        self.assertEqual(summary["blocker"]["name"],"GetDesktopWindow")
                        self.assertEqual(summary["blocker"]["site"],"0x465b51")
                        for address in (0x4659c0,0x6ed330,0x465680):self.assertIn(address,o["trace"])
                        self.assertEqual(summary["executed"],1717)
                        self.assertEqual(summary["returned"],1709)
                        steam=int(t.imports["SteamAPI_Init"]["token"],16)
                        rows=[row for row in o["cpp_services"] if row[0]==steam]
                        self.assertEqual(len(rows),1);self.assertEqual(rows[0][6],0)
                        mutex=int(t.imports["CreateMutexA"]["token"],16)
                        rows=[row for row in o["cpp_services"] if row[0]==mutex]
                        self.assertEqual(len(rows),1);self.assertNotEqual(rows[0][6],0)
    def test_twelve_argument_window_import_does_not_relax_unknown_abi_limits(self):
        plan,path=B.prepare(1648,**self.budgets);manifest=M.load(path)
        self.assertEqual(manifest["imports"]["CreateWindowExA"]["stack_arguments"],12)
        for argc in (9,10,11,13,True):
            bad=copy.deepcopy(manifest);bad["imports"]["CreateWindowExA"]["stack_arguments"]=argc
            with self.subTest(argc=argc),self.assertRaises(ValueError):M.validate(bad)
        bad=copy.deepcopy(manifest);bad["imports"]["CreateWindowExA"]["dll"]="KERNEL32.dll"
        with self.assertRaises(ValueError):M.validate(bad)
    def test_decoded_icons_and_retained_class_match_native_windows_observations(self):
        paths=[V.ROOT/"build/fixtures/phase20"/name for name in
            ("windows-icon.json","windows-icon-143.json","windows-class.json")]
        if not all(p.exists()for p in paths):self.skipTest("requires local resource/class observations")
        t,plan,c,v,o,n=self.sample(1648,opt="O2",budgets=self.budgets)
        self.assertEqual(t.compare(n,o,v,c,0),[])
        actual=n["extra"][-(2064+80):]
        for slot,(path,identifier,dimension)in enumerate(zip(paths[:2],(142,143),(32,16))):
            observation=json.loads(path.read_text());offset=1032*slot
            self.assertTrue(observation["returned_icon"]and observation["icon"])
            self.assertEqual(observation["hotspot"],[dimension//2]*2)
            self.assertEqual(actual[offset:offset+8],
                [1,0x0f060100+16*slot,0x400000,identifier,dimension,dimension,dimension//2,dimension//2])
            bitmap=struct.pack("<%dI"%(dimension*dimension),*actual[offset+8:offset+8+dimension*dimension])
            self.assertEqual(bitmap,bytes(observation["rgba"]))
            self.assertEqual(actual[offset+8+dimension*dimension:offset+1032],[0]*(1024-dimension*dimension))
        registered=json.loads(paths[2].read_text())
        self.assertTrue(registered["registered"]and registered["retrieved"]and registered["preserves_definition"])
        self.assertEqual(registered["callback_messages"],[])
        self.assertEqual((registered["duplicate_return"],registered["duplicate_error"]),(0,1410))
        definition=actual[2064:]
        self.assertEqual(definition[:5],[1,0xc001,48,0x40,0x465e00])
        self.assertEqual(definition[8],0x0f060100);self.assertEqual(definition[13],0x0f060110)
        self.assertNotIn(0x465e00,o["trace"]) # registration itself does not call WNDPROC
    def test_explicit_desktop_reaches_real_create_window_call_in_all_modes(self):
        for target in self.targets:
            for opt in ("O0","O2"):
                for flat in (False,True):
                    env=dict(os.environ)
                    if flat:env["PSYCHONAUTS_TEST_FLAT"]="1"
                    else:env.pop("PSYCHONAUTS_TEST_FLAT",None)
                    with self.subTest(target=target,opt=opt,flat=flat):
                        t,plan,c,v,o,n=self.sample(1648,target=target,opt=opt,env=env,
                            budgets=self.budgets,case_changes={"desktop_bounds":[0,0,1280,720]})
                        self.assertEqual(t.compare(n,o,v,c,0),[])
                        blocker=t.execution_summary["blocker"]
                        self.assertEqual(blocker["name"],"CreateWindowExA")
                        self.assertEqual(blocker["site"],"0x465b77")
                        self.assertEqual(blocker["arguments"][:1],["0x0"])
                        self.assertEqual(blocker["arguments"][3:8],["0xc00000","0x0","0x0","0x280","0x1e0"])
                        self.assertEqual(blocker["arguments"][8:],[hex(0x0f070100),"0x0","0x400000","0x0"])
                        self.assertNotIn(0x465e00,o["trace"])
                        self.assertEqual(t.execution_summary["callbacks_completed"],1648)
    def test_icon_and_class_import_stops_preserve_original_prior_boundaries(self):
        for name,icons in (("LoadImageA",0),("RegisterClassExA",2)):
            plan,path=B.prepare(1648,**self.budgets);t=W.process_adapter(B.ID)
            env=dict(os.environ,PSYCHONAUTS_CPP_STOP_TOKEN=t.imports[name]["token"])
            t,plan,c,v,o,n=self.sample(1648,opt="O2",env=env,budgets=self.budgets)
            self.assertEqual(t.compare(n,o,v,c,0),[])
            self.assertEqual(o["stop"][:2],[8,int(t.imports[name]["token"],16)])
            self.assertEqual(sum(o["icon_wire"][i]for i in(0,1032)),icons)
            self.assertEqual(o["class_wire"],[0]*80)
            self.assertNotIn(0x465e00,o["trace"])
    def test_actual_string_resources_match_independent_windows_observation(self):
        evidence=V.ROOT/"build/fixtures/phase20/windows-resources.json"
        if not evidence.exists():self.skipTest("requires local resource-only Windows observation")
        t,plan,c,v,o,n=self.sample(1648,opt="O2",budgets=self.budgets)
        self.assertEqual(t.compare(n,o,v,c,0),[])
        observed=json.loads(evidence.read_text())
        self.assertEqual(observed["acp"],1252)
        destinations={111:0x783a58,109:0x785a60,110:0x784a60}
        for row in observed["observations"]:
            if row["capacity"]!=4096:continue
            off=P.memory_offset(t.process(),destinations[row["id"]],row["length"]+1,P.R)
            self.assertEqual(n["memory"][off:off+row["length"]+1],bytes(row["buffer"][:row["length"]+1]))
    def test_unknown_steam_context_stops_before_the_sdk_result(self):
        t,plan,c,v,o,n=self.sample(1648,budgets=self.budgets,memory_patch=((J.CRT+0x764,struct.pack("<I",5)),))
        self.assertEqual(t.compare(n,o,v,c,0),[])
        self.assertEqual(o["stop"][:2],[8,int(t.imports["SteamAPI_Init"]["token"],16)])
        self.assertNotIn(0x4659c0,o["trace"])
    def test_generic_stack_abi_rejection_is_retained(self):
        for target in self.targets:
            t,plan,c,v,o,n=self.sample(1648,target=target,opt="O2",budgets=self.budgets,
                env=dict(os.environ,PSYCHONAUTS_RAW_STACK_PROBE="1"))
            self.assertEqual(n["exit_code"],82)
    def test_stack_probe_fault_is_preserved_at_o0_and_o2(self):
        for target in self.targets:
            for opt in ("O0","O2"):
                t,plan,c,v,o,n=self.sample(1648,target=target,opt=opt,budgets=self.budgets,
                    case_changes={"esp":W.K.STACK+0x1000})
                self.assertIn("error",o)
                self.assertIn(0x6ed357,o.get("trace",[]))
                self.assertNotEqual(n.get("exit_code",0),0)
