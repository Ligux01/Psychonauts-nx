"""Bounded discovery tests with original synthetic fixtures and optional real input."""
import hashlib
import importlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from tools.pipeline import discover_sh2_functions as D
from tools.validation import validate_recomp as V
from tools.pipeline import prepare_executable as P

class BoundedDiscoveryTests(unittest.TestCase):
    def setUp(self):
        root=V.ROOT/"build/test-work/discovery-tests";root.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=root)
        self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)

    def fixture(self,code):
        pe=self.work/"fixture.exe";xbe=self.work/"fixture.xbe"
        V.write_synthetic_pe(code,pe);P.prepare_file(pe,xbe)
        return xbe,{"name":"synthetic","entry":V.CODE,"size":len(code),
                    "sha256":hashlib.sha256(code).hexdigest()}

    def test_real_upstream_boundary_and_abi_components(self):
        path,spec=self.fixture(bytes.fromhex("55 89 e5 8b 45 08 5d c3"))
        result=D.analyze(path,[spec])
        self.assertFalse(result["blocked"])
        self.assertEqual(result["functions"][0]["end"],V.CODE+8)
        self.assertEqual(result["decoded_instructions"],5)
        self.assertEqual(result["abi"][0]["frame_type"],"standard_frame")

    def test_changed_function_identity_is_rejected(self):
        path,spec=self.fixture(b"\xc3");spec["sha256"]="0"*64
        with self.assertRaises(ValueError):D.analyze(path,[spec])

    def test_duplicate_and_overlapping_ranges_are_rejected(self):
        path,spec=self.fixture(bytes.fromhex("90 c3"))
        for other in (dict(spec),dict(spec,entry=V.CODE+1)):
            with self.subTest(other=other),self.assertRaises(ValueError):D.analyze(path,[spec,other])

    def test_explicit_quarantine_is_not_certified_executable_code(self):
        code=bytes.fromhex('eb 07 b8 01000000 ff d0 c3');path,spec=self.fixture(code)
        with self.assertRaises(ValueError):D.analyze(path,[spec])
        spec['guarded_layout']=dict(size=len(code),sha256=spec['sha256'],spans=[[V.CODE+2,V.CODE+9]])
        spec['runtime_indirect_stops']={V.CODE+7}
        result=D.analyze(path,[spec]);self.assertFalse(result['blocked'])
        row=result['functions'][0];self.assertEqual(row['guarded_instructions'],[V.CODE+2,V.CODE+7]);self.assertFalse(row['all_bytes_reachable']);self.assertIn('not certified',row['embedded_data'])
        bad=dict(spec,exception_entries=[V.CODE+2])
        with self.assertRaises(ValueError):D.analyze(path,[bad])

    def test_unreachable_embedded_bytes_are_not_treated_as_verified_code(self):
        path,spec=self.fixture(bytes.fromhex("eb 02 90 90 c3"))
        with self.assertRaises(ValueError):D.analyze(path,[spec])

    def test_exact_reviewed_dead_jump_chain_is_accepted_and_labeled(self):
        path,spec=self.fixture(bytes.fromhex("eb 04 eb 00 eb 00 c3"))
        spec["reviewed_unreachable_jumps"]=[V.CODE+2,V.CODE+4]
        result=D.analyze(path,[spec])
        row=result["functions"][0]
        self.assertFalse(row["all_bytes_reachable"])
        self.assertEqual(row["reviewed_unreachable_jumps"],[V.CODE+2,V.CODE+4])

    def test_review_does_not_allow_dead_data_calls_cycles_or_extra_sites(self):
        for raw,sites in (("eb 02 90 90 c3",[2,3]),("eb 02 eb fe c3",[2]),
                          ("eb 02 eb 00 c3",[2,4]),("eb 02 eb 00 c3",[])):
            path,spec=self.fixture(bytes.fromhex(raw))
            spec["reviewed_unreachable_jumps"]=[V.CODE+offset for offset in sites]
            with self.subTest(raw=raw,sites=sites),self.assertRaises(ValueError):D.analyze(path,[spec])

    def test_reviewed_terminal_jump_boundary_is_explicit_and_exact(self):
        path,spec=self.fixture(bytes.fromhex("eb 20"))
        with self.assertRaises(ValueError):D.analyze(path,[spec])
        spec["verified_boundaries"]={V.CODE:V.CODE+34}
        result=D.analyze(path,[spec])
        self.assertFalse(result["blocked"])
        self.assertEqual(result["execution_boundaries"],[{"site":V.CODE,"target":V.CODE+34}])

    def test_unreviewed_or_indirect_terminal_boundary_never_becomes_a_stop(self):
        for raw,approved in (("eb 20",{V.CODE:V.CODE+35}),("ff e0",{}),("75 20 c3",{V.CODE:V.CODE+34})):
            path,spec=self.fixture(bytes.fromhex(raw));spec["verified_boundaries"]=approved
            try:result=D.analyze(path,[spec])
            except ValueError:continue
            self.assertTrue(result["blocked"]);self.assertEqual(result["execution_boundaries"],[])

    def test_trailing_bytes_after_return_are_rejected(self):
        path,spec=self.fixture(bytes.fromhex("c3 90"))
        with self.assertRaises(ValueError):D.analyze(path,[spec])

    def test_direct_and_indirect_dependencies_are_recorded_without_following(self):
        for code,key in ((bytes.fromhex("e8 fb 01 00 00 c3"),"direct_unresolved"),
                         (bytes.fromhex("ff d0 c3"),"indirect_unresolved")):
            path,spec=self.fixture(code)
            result=D.analyze(path,[spec])
            self.assertTrue(result["blocked"]);self.assertEqual(len(result[key]),1)
            self.assertEqual(len(result["functions"]),1)
            self.assertEqual(result["analyzed_bytes"],len(code))

    def test_external_conditional_transfer_blocks_translation(self):
        path,spec=self.fixture(bytes.fromhex("75 20 c3"))
        result=D.analyze(path,[spec])
        self.assertTrue(result["blocked"]);self.assertEqual(len(result["external_transfers"]),1)

    def test_abi_reader_cannot_escape_the_allowlist(self):
        path,spec=self.fixture(bytes.fromhex("90 c3"))
        analyzer=importlib.import_module("_psychonauts_xboxrecomp.abi_analysis.analyzer")
        def outside(self):
            return self.xbe.read_bytes_at_va(V.CODE+32,4)
        with mock.patch.object(analyzer.AbiAnalyzer,"analyze_all",outside):
            with self.assertRaises(ValueError):D.analyze(path,[spec])

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for owned executable integration")
class BoundedRealIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=D.run_validation()
        if cls.report["stage_error"]:raise RuntimeError(cls.report["stage_error"])

    def test_discovery_stays_within_two_verified_functions(self):
        catalog=self.report["catalog"]
        self.assertFalse(catalog["blocked"])
        self.assertEqual(catalog["analyzed_bytes"],68)
        self.assertEqual(catalog["decoded_instructions"],29)
        self.assertEqual({row["name"] for row in catalog["functions"]},{"lua_gettop","luaA_index"})
        self.assertTrue(all(row["all_bytes_reachable"] for row in catalog["functions"]))
        self.assertEqual(catalog["direct_unresolved"],[])
        self.assertEqual(catalog["indirect_unresolved"],[])

    def test_recovered_catalog_actually_drives_native_execution(self):
        self.assertTrue(self.report["success"])
        self.assertEqual(self.report["totals"],{"passed":2144,"failed":0,"errors":0})
        self.assertTrue(all(row["discovered_catalog_used"] for row in self.report["results"]))
        self.assertTrue(all(row["input_unchanged"] and row["sources_unchanged"] for row in self.report["results"]))

    def test_abi_output_is_labeled_heuristic_not_a_proven_signature(self):
        for row in self.report["catalog"]["abi"]:
            self.assertIn("heuristic_confidence",row)
            self.assertIn("heuristic_notes",row)
            self.assertEqual(row["calling_convention"],"cdecl")
            self.assertEqual(row["upstream_estimated_params"],0)
            self.assertEqual(row["estimated_params"],1 if int(row["address"],16)==D.R.ENTRY else 2)
            self.assertNotIn("verified_stack_argument_slots",row)

if __name__=="__main__":unittest.main()
