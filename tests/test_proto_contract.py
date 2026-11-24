"""Application-write contract exercised through the common manifest pipeline."""
import os
import struct
import unittest
from tools.pipeline import function_manifest as M
from tools.validation import validate_manifest as W
from tools.contracts import proto_contract as Q

class ProtoContractTests(unittest.TestCase):
    def sample(self):
        case={"counts":[1,2,3,4,5],"pc":7,"blocks":9}
        vector=Q.make_vector(case,0);memory,blocks=Q.expected(vector)
        regs=list(vector[0]);regs[4]+=4
        n={"registers":regs,"df":(vector[1]>>10)&1,"memory":memory,"extra":[1,1,2,0]}
        o={"state":list(regs)+[vector[1]],"memory":memory}
        return n,o,vector

    def test_two_meaningful_application_fields_change(self):
        n,o,v=self.sample()
        state,proto,pc=struct.unpack_from("<3I",v[3],v[0][4]+4)
        self.assertEqual(struct.unpack_from("<I",n["memory"],proto+28)[0],7)
        self.assertEqual(struct.unpack_from("<I",n["memory"],state+104)[0],68+4*10+12*5+2*7+9)
        self.assertEqual(Q.compare(n,o,v),[])

    def test_identical_wrong_accounting_write_is_rejected(self):
        n,o,v=self.sample();state=struct.unpack_from("<I",v[3],v[0][4]+4)[0]
        memory=bytearray(n["memory"]);memory[state+104]^=1;n["memory"]=o["memory"]=bytes(memory)
        self.assertIn("stack_or_application_write_contract",Q.compare(n,o,v))

    def test_identical_wrong_proto_write_is_rejected(self):
        n,o,v=self.sample();proto=struct.unpack_from("<I",v[3],v[0][4]+8)[0]
        memory=bytearray(n["memory"]);memory[proto+28]^=1;n["memory"]=o["memory"]=bytes(memory)
        self.assertIn("stack_or_application_write_contract",Q.compare(n,o,v))

    def test_reproducible_randomized_machine_states(self):
        self.assertEqual(len(Q.cases()),24)
        for index in (0,23,24,535):
            self.assertEqual(Q.make_case(index),Q.make_case(index))
            self.assertEqual(Q.make_vector(Q.make_case(index),index),Q.make_vector(Q.make_case(index),index))

    def test_overlapping_and_out_of_arena_objects_are_rejected(self):
        for extra in ({"state":Q.V.ARENA-104},{"proto":Q.V.ESP},{"state":0x15000}):
            case={"counts":[0]*5,"pc":0,"blocks":0};case.update(extra)
            with self.assertRaises(ValueError):Q.make_vector(case,0)

@unittest.skipUnless(os.environ.get("PSYCHONAUTS_RUN_REAL_TESTS")=="1",
                     "set PSYCHONAUTS_RUN_REAL_TESTS=1 for owned executable integration")
class ProtoManifestIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=W.run_group("proto-accounting",Q.V.ROOT/"manifests/functions/proto_accounting.json")

    def test_real_write_group_compiles_executes_and_agrees(self):
        r=self.report
        self.assertTrue(r["success"],r["stage_error"])
        self.assertTrue(r["compiled"]);self.assertTrue(r["execution_attempted"])
        self.assertEqual(r["totals"],{"passed":2144,"failed":0,"errors":0})
        self.assertEqual((r["translated_functions"],r["translated_instructions"]),(2,38))
        self.assertTrue(all(row["all_instructions_exercised"] for row in r["results"]))

    def test_manual_contract_and_inference_remain_distinct(self):
        self.assertTrue(self.report["input_unchanged"]);self.assertTrue(self.report["sources_unchanged"])
        for row in self.report["catalog"]["abi"]:
            self.assertIn("upstream_estimated_params",row)
            self.assertEqual(row["verified_stack_argument_slots"],3 if int(row["address"],16)==Q.ENTRY else 1)

if __name__=="__main__":unittest.main()
