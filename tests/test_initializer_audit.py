"""Read-only initializer pointer classification and bounded SH2 recovery."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import os
import json
import io
from contextlib import redirect_stdout
import unittest
from tools.pipeline import audit_initializers as A;from tools.validation import validate_recomp as V;from tools.pipeline import prepare_executable as P

class InitializerAuditTests(unittest.TestCase):
    def fake_pe(self):
        return SimpleNamespace(OPTIONAL_HEADER=SimpleNamespace(ImageBase=0x400000),
            sections=[SimpleNamespace(VirtualAddress=0x1000,Misc_VirtualSize=0x1000,SizeOfRawData=0x1000,Characteristics=0x60000020)])

    def table(self,values):
        return [{"import":{"name":"_initterm"},"begin":"0x500000","end":hex(0x500000+4*(len(values)+1)),
                 "slots":len(values)+1,"nonnull_count":len(values),"targets":[{"target":hex(v)} for v in values]}]

    def test_duplicates_are_entries_not_distinct_functions(self):
        rows=A.audit_tables(self.fake_pe(),self.table([0x401000,0x401000,0x401010]),[])
        self.assertEqual((rows[0]["nonnull_entries"],rows[0]["distinct_targets"],rows[0]["duplicate_entries"]),(3,2,1))
        self.assertEqual(rows[0]["null_entries"],1)

    def test_executable_mapping_and_interior_are_distinct_claims(self):
        rows=A.audit_tables(self.fake_pe(),self.table([0x401000,0x401001,0x500000]),
                            [{"address":"0x401000","size":"16","name":"example"}])[0]["targets"]
        self.assertTrue(rows[0]["mapped_start"])
        self.assertTrue(rows[1]["inside_other_mapping"]);self.assertFalse(rows[1]["mapped_start"])
        self.assertFalse(rows[2]["executable_address"])

    def fixture(self,raw):
        root=V.ROOT/"build/test-work/initializer-tests";root.mkdir(parents=True,exist_ok=True)
        temporary=tempfile.TemporaryDirectory(dir=root);self.addCleanup(temporary.cleanup)
        directory=Path(temporary.name);V.write_synthetic_pe(raw,directory/"fixture.exe")
        P.prepare_file(directory/"fixture.exe",directory/"fixture.xbe")
        return directory/"fixture.xbe"

    def test_closed_range_recovered_without_following_external_callees(self):
        path=self.fixture(bytes.fromhex("e8 fb 01 00 00 c3"))
        result=A.recover(path,V.CODE,V.CODE+32)
        self.assertEqual(result["size"],6)
        self.assertTrue(result["structural_boundary_closed"])
        self.assertEqual(len(result["calls"]),1)
        self.assertTrue(result["not_a_verified_translation_manifest"])

    def test_internal_dead_layout_is_not_silently_verified(self):
        path=self.fixture(bytes.fromhex("eb 02 90 90 c3"))
        result=A.recover(path,V.CODE,V.CODE+32)
        self.assertFalse(result["structural_boundary_closed"])
        self.assertFalse(result["contiguous_reachable_decode"])

    def test_external_tail_transfer_remains_unresolved(self):
        path=self.fixture(bytes.fromhex("eb 40"))
        result=A.recover(path,V.CODE,V.CODE+32)
        self.assertFalse(result["structural_boundary_closed"])
        self.assertEqual(len(result["external_transfers"]),1)

    def test_direct_dependency_seed_budget_rejects_expansion_before_pe_access(self):
        candidates=[{"calls":[{"target":hex(V.CODE+32*i),"import":None} for i in range(5)]}]
        with self.assertRaises(ValueError):A.recover_initializer_dependencies(None,None,[],candidates)

    def test_recovery_budget_is_enforced(self):
        path=self.fixture(bytes.fromhex("c3"))
        for limit in (V.CODE,V.CODE+513):
            with self.assertRaises(ValueError):A.recover(path,V.CODE,limit)


@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1","requires owned executable opt-in")
class OriginalInitializerAudit(unittest.TestCase):
    def test_remaining_static_start_has_a_closed_file_backed_boundary_not_a_verified_abi(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(A.main([]),0)
        report=json.loads((V.ROOT/"build/fixtures/startup-analysis/initializer-audit.json").read_text())
        self.assertTrue(report["input_unchanged"])
        self.assertEqual(len(report["unmapped_static_candidates"]),1)
        candidate=report["unmapped_static_candidates"][0]
        self.assertEqual((candidate["address"],candidate["end"],candidate["size"],candidate["instructions"]),
                         ("0x6ed435","0x6ed480",75,18))
        self.assertEqual(candidate["pointer_slots"],["0x7004e0"])
        self.assertEqual(candidate["executable_section"],".text")
        self.assertTrue(candidate["structural_boundary_closed"])
        self.assertTrue(candidate["upstream_boundary_confirmed"])
        self.assertTrue(candidate["not_a_verified_translation_manifest"])
        self.assertEqual([call["import"]["name"] for call in candidate["calls"] if call["import"]],
                         ["__getmainargs","_amsg_exit"])
        self.assertEqual(report["tables"][1]["distinct_targets"],1648)
        recovered=report["initializer_direct_candidates"]
        self.assertEqual({row["address"]:row["size"] for row in recovered},
                         {"0x6edc26":38,"0x6ede49":3,"0x6ede14":43,"0x6ed9e3":98})
        self.assertTrue(all(row["structural_boundary_closed"] and row["upstream_boundary_confirmed"] for row in recovered))
        self.assertTrue(all(not row["executed"] and row["not_a_verified_translation_manifest"] for row in recovered))


if __name__=="__main__":unittest.main()
