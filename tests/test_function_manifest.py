"""Malformed declarations, original-byte gates and native manifest integration."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from tools.pipeline import function_manifest as M
from tools.validation import validate_manifest as W
from tools.validation import validate_recomp as V

class ManifestSchemaTests(unittest.TestCase):
    def setUp(self):
        self.data=M.load()

    def reject(self,change):
        data=copy.deepcopy(self.data);change(data)
        with self.assertRaises(M.ManifestError):M.validate(data)

    def test_existing_catalog_and_verified_contracts_are_valid(self):
        self.assertEqual(set(self.data["groups"]),{"gettop","index","tags"})
        self.assertEqual(len(self.data["functions"]),4)

    def test_schema_unknown_fields_and_unverified_abi_are_rejected(self):
        for change in (lambda d:d.update(schema_version=True),
                       lambda d:d.update(extra="unknown"),
                       lambda d:d["functions"]["lua_gettop"]["abi"].update(status="inferred")):
            with self.subTest(change=change):self.reject(change)

    def test_bad_boundaries_duplicate_addresses_and_bad_digests_are_rejected(self):
        for change in (lambda d:d["functions"]["lua_gettop"].update(size=0),
                       lambda d:d["functions"]["lua_gettop"].update(address="0x100000000"),
                       lambda d:d["functions"]["luaA_index"].update(address=d["functions"]["lua_gettop"]["address"]),
                       lambda d:d["functions"]["lua_gettop"].update(sha256="wrong")):
            with self.subTest(change=change):self.reject(change)

    def test_missing_dependencies_and_conflicting_group_members_are_rejected(self):
        self.reject(lambda d:d["functions"]["luaT_tag"]["dependencies"].update(direct=["unknown"]))
        self.reject(lambda d:d["groups"]["tags"].update(functions=["luaT_tag"]))
        self.reject(lambda d:d["groups"]["tags"].update(root="luaT_tagvalue"))

    def test_conflicting_argument_and_memory_metadata_are_rejected(self):
        self.reject(lambda d:d["functions"]["lua_gettop"]["abi"].update(stack_argument_slots=2))
        self.reject(lambda d:d["functions"]["lua_gettop"]["memory_contract"].update(application_writes=True))
        self.reject(lambda d:d["functions"]["lua_gettop"]["memory_contract"].update(evidence=""))

    def test_unknown_or_malformed_validation_contract_is_rejected(self):
        self.reject(lambda d:d["groups"]["tags"].update(validation_contract="unreviewed"))
        self.reject(lambda d:d["groups"]["tags"].update(validation_contract={}))

    def test_large_catalog_exception_is_scoped_and_malformed_groups_are_rejected(self):
        for value in ([],None,{"bad":[]}):
            with self.subTest(groups=value):self.reject(lambda d:d.update(groups=value))
        data=copy.deepcopy(self.data)
        data["functions"]={f"f{i}":copy.deepcopy(next(iter(data["functions"].values()))) for i in range(129)}
        with self.assertRaisesRegex(M.ManifestError,"Invalid function catalog size"):M.validate(data)

    def test_indirect_targets_are_representable_but_not_silently_trusted(self):
        data=copy.deepcopy(self.data)
        data["functions"]["luaT_tag"]["dependencies"]["indirect"]=[
            {"site":"0x006B2280","targets":["luaT_tagvalue"],"evidence":"hypothetical declaration for rejection test"}]
        M.validate(data)
        catalog={"blocked":False,"functions":[
          {"name":name,"start":fn["address"],"end":int(fn["address"],16)+fn["size"],"sha256":fn["sha256"],
           "calls_to":[data["functions"][x]["address"] for x in fn["dependencies"]["direct"]]}
           for name,fn in data["functions"].items() if name in data["groups"]["tags"]["functions"]]}
        with self.assertRaises(M.ManifestError):W.check_catalog(data,data["groups"]["tags"],catalog)

    def test_malformed_and_duplicate_json_keys_are_rejected(self):
        root=V.ROOT/"build/test-work/manifest-tests";root.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as directory:
            path=Path(directory)/"bad.json"
            for text in ('{bad','{"schema_version":1,"schema_version":1}'):
                path.write_text(text)
                with self.assertRaises(M.ManifestError):M.load(path)

    def test_observed_dependency_mismatch_blocks_before_generation(self):
        fn=self.data["functions"]["luaT_tag"]
        catalog={"blocked":False,"functions":[
            {"name":name,"start":f["address"],"end":int(f["address"],16)+f["size"],
             "sha256":f["sha256"],"calls_to":[]} for name,f in self.data["functions"].items()
             if name in self.data["groups"]["tags"]["functions"]]}
        with self.assertRaises(M.ManifestError):W.check_catalog(self.data,self.data["groups"]["tags"],catalog)

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for owned executable integration")
class ManifestNativeIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports={name:W.run_group(name) for name in ("gettop","index","tags")}

    def test_all_declarative_groups_compile_execute_and_agree(self):
        for name,report in self.reports.items():
            with self.subTest(group=name):
                self.assertTrue(report["success"],report["stage_error"])
                self.assertTrue(report["compiled"]);self.assertTrue(report["execution_attempted"])
                self.assertEqual(report["totals"],{"passed":2144,"failed":0,"errors":0})

    def test_native_dispatch_and_all_instructions_are_checked(self):
        for report in self.reports.values():
            self.assertEqual(len(report["results"]),4)
            self.assertTrue(all(row["all_instructions_exercised"] for row in report["results"]))
            self.assertTrue(report["input_unchanged"]);self.assertTrue(report["sources_unchanged"])

    def test_wrong_but_well_formed_boundary_and_identity_never_compile(self):
        for field,value in (("size",20),("sha256","0"*64)):
            manifest=copy.deepcopy(M.load())
            manifest["functions"]["lua_gettop"][field]=value
            with mock.patch.object(W.C,"compile_group") as compile_group:
                with self.assertRaises(ValueError):W.build(manifest,"gettop")
                compile_group.assert_not_called()

if __name__=="__main__":unittest.main()
