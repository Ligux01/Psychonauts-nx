"""Synthetic read-only startup inventory and conservative reachability tests."""
from pathlib import Path
import tempfile
import struct
import unittest
import pefile
from tools.pipeline import analyze_startup as A
from tools.validation import validate_recomp as V


class StartupAnalysisTests(unittest.TestCase):
    def fixture(self,raw):
        root=V.ROOT/"build/test-work/startup-tests";root.mkdir(parents=True,exist_ok=True)
        temporary=tempfile.TemporaryDirectory(dir=root);self.addCleanup(temporary.cleanup)
        path=Path(temporary.name)/"fixture.exe";V.write_synthetic_pe(raw,path)
        pe=pefile.PE(str(path));self.addCleanup(pe.close)
        return pe,path

    def test_return_and_unreachable_bytes_are_distinguished(self):
        pe,path=self.fixture(bytes.fromhex("eb 02 90 90 c3"));before=path.read_bytes()
        ins,digest=A.decode_range(pe,V.CODE,5);reachable,outside=A.reachable_instructions(ins,V.CODE)
        self.assertEqual(reachable,{V.CODE,V.CODE+4});self.assertEqual(outside,set())
        self.assertEqual(path.read_bytes(),before)

    def test_both_conditional_outcomes_are_potential_not_dynamic_reachability(self):
        pe,_=self.fixture(bytes.fromhex("75 01 c3 c3"))
        ins,_=A.decode_range(pe,V.CODE,4)
        reachable,outside=A.reachable_instructions(ins,V.CODE)
        self.assertEqual(reachable,{V.CODE,V.CODE+2,V.CODE+3})

    def test_direct_dependencies_are_bounded_and_not_executed(self):
        pe,_=self.fixture(bytes.fromhex("e8 01 00 00 00 c3 c3"))
        mapping=[{"address":hex(V.CODE),"size":"6","name":""},{"address":hex(V.CODE+6),"size":"1","name":""}]
        report=A.inspect_startup(pe,mapping)
        self.assertEqual(len(report["functions"]),2)
        self.assertEqual(report["functions"][0]["calls"][0]["target"],hex(V.CODE+6))
        limited=A.inspect_startup(pe,mapping,max_depth=0)
        self.assertEqual(len(limited["functions"]),1)
        self.assertIn("Depth limit",limited["deferred"][0]["reason"])

    def test_unmapped_target_is_deferred_without_boundary_guess(self):
        pe,_=self.fixture(bytes.fromhex("e8 01 00 00 00 c3 c3"))
        report=A.inspect_startup(pe,[{"address":hex(V.CODE),"size":"6","name":""}])
        self.assertEqual(len(report["functions"]),1)
        self.assertEqual(report["deferred"][0]["reason"],"No verified mapping boundary.")

    def test_indirect_calls_remain_unresolved(self):
        pe,_=self.fixture(bytes.fromhex("ff d0 c3"))
        report=A.inspect_startup(pe,[{"address":hex(V.CODE),"size":"3","name":""}])
        self.assertEqual(len(report["functions"][0]["unresolved_indirect"]),1)

    def test_truncated_and_nonexecutable_ranges_rejected(self):
        pe,_=self.fixture(bytes.fromhex("90 c3"))
        for start,size in ((V.CODE,0),(V.CODE,4097),(0xDEAD0000,4)):
            with self.assertRaises(ValueError):A.decode_range(pe,start,size)

    def test_no_unrestricted_scan_budget(self):
        pe,_=self.fixture(bytes.fromhex("c3"))
        for extra in ({"max_depth":3},{"max_functions":25},{"max_bytes":32769}):
            with self.subTest(extra=extra),self.assertRaises(ValueError):A.inspect_startup(pe,[],**extra)

    def test_initializer_inventory_preserves_slots_and_mapping_uncertainty(self):
        pe,path=self.fixture(struct.pack("<II",0,V.CODE+4));before=path.read_bytes()
        rows=[{"calls":[{"site":hex(V.CODE),"import":{"dll":"CRT","name":"_initterm"},
                         "adjacent_immediate_pushes":[V.CODE,V.CODE+8]}]}]
        tables=A.initializer_tables(pe,rows,[])
        self.assertEqual((tables[0]["slots"],tables[0]["nonnull_count"]),(2,1))
        self.assertEqual(tables[0]["targets"][0]["target"],hex(V.CODE+4))
        self.assertFalse(tables[0]["targets"][0]["mapped_boundary"])
        self.assertEqual(path.read_bytes(),before)

    def test_initializers_are_read_as_metadata_not_called(self):
        pe,_=self.fixture(bytes.fromhex("c3"))
        self.assertEqual(A.initializer_tables(pe,[],[]),[])
        rows=[{"calls":[{"site":hex(V.CODE),"import":{"dll":"CRT","name":"_initterm"},
                         "adjacent_immediate_pushes":[V.CODE,V.CODE+8196]}]}]
        with self.assertRaises(ValueError):A.initializer_tables(pe,rows,[])


if __name__=="__main__":unittest.main()
