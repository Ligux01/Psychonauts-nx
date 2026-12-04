"""Original synthetic PE layout tests; all outputs stay in ignored build/."""
from pathlib import Path
import struct
import tempfile
import unittest
from tests.pe_fixtures import make_pe
from tools.pipeline import prepare_executable as P
from tools.validation import validate_recomp as V

class PreparationTests(unittest.TestCase):
    def setUp(self):
        work=V.ROOT/"build/test-work/preparation-tests"
        work.mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def fixture(self,**kwargs):
        return make_pe(tls=False,**kwargs)

    def prepare(self,data):
        src=self.root/"fixture.exe"
        dst=self.root/"fixture.xbe"
        src.write_bytes(data)
        meta=P.prepare_file(src,dst)
        self.assertEqual(src.read_bytes(),data)
        return meta,dst

    def mutate(self,data,offset,value):
        out=bytearray(data)
        struct.pack_into("<I",out,offset,value)
        return bytes(out)

    def test_low_raw_offsets_repacked_and_all_section_bytes_preserved(self):
        data=self.fixture()
        m,path=self.prepare(data)
        self.assertTrue(m["verified_by_upstream_parser"])
        self.assertEqual(m["sections"][0]["pe_offset"],0x200)
        self.assertGreaterEqual(m["sections"][0]["xbe_offset"],0x1000)
        for s in m["sections"]:
            n=s["raw_size"]
            self.assertEqual(data[s["pe_offset"]:s["pe_offset"]+n],
                             path.read_bytes()[s["xbe_offset"]:s["xbe_offset"]+n])

    def test_psychonauts_style_0x400_first_raw_offset(self):
        import pefile
        original=self.fixture()
        pe=pefile.PE(data=original,fast_load=True)
        out=bytearray(original[:0x200]+bytes(0x200)+original[0x200:])
        struct.pack_into("<I",out,pe.OPTIONAL_HEADER.get_field_absolute_offset("SizeOfHeaders"),0x400)
        for section in pe.sections:
            offset=section.get_field_absolute_offset("PointerToRawData")
            struct.pack_into("<I",out,offset,section.PointerToRawData+0x200)
        pe.close()
        m,path=self.prepare(bytes(out))
        self.assertEqual(m["sections"][0]["pe_offset"],0x400)
        self.assertEqual(m["sections"][0]["xbe_offset"],0x1000)

    def test_entry_base_and_permissions_round_trip(self):
        m,path=self.prepare(self.fixture())
        _,xbe=P.configure(path)
        self.assertEqual(xbe.header.entry_point,0x401000)
        self.assertEqual(xbe.header.base_address,0x400000)
        self.assertEqual([s.flags for s in xbe.sections],[6,3,2])
        self.assertFalse(xbe.kernel_imports)

    def test_virtual_tail_is_zero_fill_not_a_file_offset(self):
        data=self.mutate(self.fixture(),0x178+40+8,0x1000)
        m,path=self.prepare(data)
        cfg,_=P.configure(path)
        s=m["sections"][1]
        self.assertEqual(s["zero_fill"],0x800)
        self.assertIsNone(cfg.va_to_file_offset(s["va"]+s["raw_size"]))

    def test_raw_padding_is_retained_when_virtual_size_is_smaller(self):
        data=self.mutate(self.fixture(),0x178+8,0x100)
        m,_=self.prepare(data)
        self.assertEqual(m["sections"][0]["virtual_span"],0x200)
        self.assertEqual(m["sections"][0]["raw_size"],0x200)

    def test_zero_raw_section_maps_no_bytes(self):
        data=self.fixture(relocations=False)
        data=self.mutate(data,0x178+80+16,0)
        m,path=self.prepare(data)
        cfg,_=P.configure(path)
        s=m["sections"][2]
        self.assertEqual(s["raw_size"],0)
        self.assertIsNone(cfg.va_to_file_offset(s["va"]))

    def test_import_metadata_and_delay_imports_are_retained(self):
        m,_=self.prepare(self.fixture())
        self.assertEqual(m["imports"][0]["dll"],"fixture.dll")
        self.assertEqual(m["imports"][0]["functions"][1]["ordinal"],7)
        self.assertEqual(m["delay_imports"][0]["dll"],"delayed.dll")
        self.assertTrue(m["relocations"]["present"])

    def test_tls_is_explicitly_rejected(self):
        with self.assertRaises(P.PreparationError):P.prepare_bytes(make_pe())

    def test_pe64_is_explicitly_rejected(self):
        with self.assertRaises(P.PreparationError):P.prepare_bytes(make_pe(bits=64,tls=False))

    def test_truncated_input_is_rejected(self):
        with self.assertRaises(P.PreparationError):P.prepare_bytes(self.fixture()[:-1])

    def test_header_virtual_overlap_is_rejected(self):
        data=self.mutate(self.fixture(),0x178+12,0x200)
        with self.assertRaises(P.PreparationError):P.prepare_bytes(data)

    def test_non_readable_section_is_rejected(self):
        data=self.mutate(self.fixture(),0x178+36,0x20000020)
        with self.assertRaises(P.PreparationError):P.prepare_bytes(data)

    def test_corrupted_wrapped_section_is_detected(self):
        data=self.fixture()
        m,path=self.prepare(data)
        out=bytearray(path.read_bytes())
        out[m["sections"][0]["xbe_offset"]]^=1
        path.write_bytes(out)
        with self.assertRaises(P.PreparationError):P.verify_mapping(data,path,m)

    def test_output_outside_ignored_roots_is_rejected_before_writing(self):
        src=self.root/"fixture.exe";src.write_bytes(self.fixture())
        with self.assertRaises(P.PreparationError):P.prepare_file(src,V.ROOT/"game/forbidden.xbe")
        self.assertFalse((V.ROOT/"game/forbidden.xbe").exists())

    def test_input_or_sidecar_overwrite_is_rejected(self):
        src=self.root/"fixture.json";data=self.fixture();src.write_bytes(data)
        for output in (src,src.with_suffix(".xbe")):
            with self.subTest(output=output),self.assertRaises(P.PreparationError):
                P.prepare_file(src,output)
        self.assertEqual(src.read_bytes(),data)

if __name__=="__main__":unittest.main()
