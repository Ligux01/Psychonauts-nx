"""ps_1_1 upgrade: reviewed opcodes translate; everything else is refused before GL."""
import struct
import unittest

from tools.graphics.d3d9_guest_shader import scan
from tools.graphics.d3d9_shader import ShaderError, translate

GOOD = [0xffff0101, 0x42, 0xb00f0001, 0x01, 0x800f0001, 0xb0e40001, 0x05, 0x800f0000, 0x80e40001, 0x90e40001, 0xffff]


def pack(words):
    return struct.pack("<%dI" % len(words), *words)


class Ps11Upgrade(unittest.TestCase):
    def test_translates_with_the_sampler_it_reads(self):
        result = translate(pack(GOOD))
        self.assertTrue(result.pixel)
        self.assertEqual(result.samplers, 1 << 1)
        self.assertIn(b"texture", result.source)

    def test_def_constants_translate(self):
        words = [0xffff0101, 0x51, 0xa00f0002, 0, 0, 0, 0x3f800000, 0x01, 0x800f0000, 0xa0e40002, 0xffff]
        self.assertTrue(translate(pack(words)).pixel)

    def test_comments_are_dropped(self):
        words = GOOD[:1] + [0x0001fffe, 0x12345678] + GOOD[1:]
        self.assertEqual(translate(pack(words)).samplers, 1 << 1)

    def test_modulate2x_coissue_pair(self):
        words = [0xffff0101, 0x42, 0xb00f0000, 0x05, 0x81070000, 0x90e40000, 0xb0e40000,
                 0x40000005, 0x80080000, 0x90e40000, 0xb0e40000, 0xffff]
        result = translate(pack(words))
        self.assertEqual(result.samplers, 1)

    def test_x4_shift_doubles_twice(self):
        words = [0xffff0101, 0x42, 0xb00f0000, 0x05, 0x82070000, 0x90e40000, 0xb0e40000, 0xffff]
        source = translate(pack(words)).source
        self.assertGreaterEqual(source.count(b"r[0]") + source.count(b"r0"), 3)

    def test_coissue_may_read_an_untouched_channel(self):
        words = [0xffff0101, 0x01, 0x800f0000, 0x90e40001, 0x01, 0x80070000, 0x90e40000,
                 0x40000001, 0x80080000, 0x80e40000, 0xffff]
        self.assertTrue(translate(pack(words)).pixel)

    def test_coissue_may_read_the_other_register(self):
        words = [0xffff0101, 0x01, 0x80070000, 0x90e40000, 0x40000001, 0x80080001, 0x90e40001,
                 0x01, 0x800f0000, 0x80e40000, 0xffff]
        self.assertTrue(translate(pack(words)).pixel)

    BUMP = [0xffff0101, 0x42, 0xb00f0000, 0x49, 0xb00f0001, 0xb4e40000, 0x49, 0xb00f0002, 0xb4e40000,
            0x4d, 0xb00f0003, 0xb4e40000, 0x05, 0x80070000, 0xb0e40003, 0x90e40000,
            0x40000001, 0x80080000, 0x90e40000, 0xffff]

    def test_cube_reflection_sequence(self):
        result = translate(pack(self.BUMP))
        self.assertEqual(result.samplers, 1 | (1 << 3))
        self.assertIn(b"samplerCube", result.source)
        self.assertIn(b"sampler2D", result.source)

    def test_cube_reflection_on_later_stages_uses_the_right_sampler(self):
        words = [0xffff0101, 0x42, 0xb00f0000, 0x49, 0xb00f0001, 0xb4e40000, 0x49, 0xb00f0002, 0xb4e40000,
                 0x4d, 0xb00f0003, 0xb4e40000, 0x01, 0x800f0000, 0xb0e40003, 0xffff]
        self.assertEqual(translate(pack(words)).samplers, 9)

    M3X2 = [0xffff0101, 0x42, 0xb00f0000, 0x47, 0xb00f0001, 0xb4e40000, 0x48, 0xb00f0002, 0xb4e40000,
            0x01, 0x80070000, 0xb0e40002, 0x40000001, 0x80080000, 0xb0e40000, 0xffff]

    def test_dependent_2d_lookup(self):
        result = translate(pack(self.M3X2))
        self.assertEqual(result.samplers, 1 | (1 << 2))
        self.assertNotIn(b"samplerCube", result.source)

    def test_texbem_reads_its_matrix_from_the_reserved_constants(self):
        words = [0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb00f0002, 0xb0e40000, 0x01, 0x800f0000, 0xb0e40002, 0xffff]
        result = translate(pack(words))
        self.assertEqual(result.samplers, 1 | (1 << 2))
        self.assertGreaterEqual(result.constants, 24 + 2 + 1)

    def test_several_constants_in_one_instruction(self):
        words = [0xffff0101, 0x04, 0x800f0000, 0xa0e40000, 0xa0e40001, 0xa0e40002, 0xffff]
        self.assertTrue(translate(pack(words)).pixel)

    def test_negated_extra_constant_keeps_its_sign(self):
        words = [0xffff0101, 0x02, 0x800f0000, 0xa0e40000, 0xa1e40001, 0xffff]
        self.assertIn(b"-", translate(pack(words)).source)

    def test_cnd_selects_with_cmp_and_supports_shifted_results(self):
        words = [0xffff0101, 0x01, 0x800f0000, 0x90e40000, 0x50, 0x810f0000, 0x80ff0000, 0x90e40000, 0x91e40001, 0xffff]
        result = translate(pack(words))
        self.assertTrue(result.pixel)
        self.assertIn(b">=", result.source)

    def test_d2_shift(self):
        words = [0xffff0101, 0x05, 0x8f0f0000, 0x90e40000, 0x90e40001, 0xffff]
        self.assertTrue(translate(pack(words)).pixel)

    def test_broken_texbem_is_refused(self):
        cases = {
            "unsampled source": [0xffff0101, 0x43, 0xb00f0001, 0xb0e40000, 0xffff],
            "source after destination": [0xffff0101, 0x42, 0xb00f0002, 0x43, 0xb00f0001, 0xb0e40002, 0xffff],
            "source modifier": [0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb00f0001, 0xb4e40000, 0xffff],
            "source swizzle": [0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb00f0001, 0xb0000000, 0xffff],
            "partial destination": [0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb0030001, 0xb0e40000, 0xffff],
            "co-issued": [0xffff0101, 0x42, 0xb00f0000, 0x40000043, 0xb00f0001, 0xb0e40000, 0xffff],
            "stage out of range": [0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb00f0004, 0xb0e40000, 0xffff],
        }
        for name, words in cases.items():
            with self.subTest(name), self.assertRaises(ShaderError):
                translate(pack(words))

    def test_broken_dependent_lookups_are_refused(self):
        m = self.M3X2
        cases = {
            "tex without pad": [0xffff0101, 0x42, 0xb00f0000, 0x48, 0xb00f0001, 0xb4e40000, 0xffff],
            "wrong stage": m[:6] + [0x48, 0xb00f0003, 0xb4e40000, 0xffff],
            "different normal": [0xffff0101, 0x42, 0xb00f0000, 0x42, 0xb00f0001, 0x47, 0xb00f0002, 0xb4e40000,
                                 0x48, 0xb00f0003, 0xb4e40001, 0xffff],
            "mixed with 3x3 pad": m[:6] + [0x49, 0xb00f0002, 0xb4e40000, 0xffff],
            "mixed with 3x3 finish": m[:6] + [0x4d, 0xb00f0002, 0xb4e40000, 0xffff],
            "never finished": m[:6] + [0xffff],
            "no bx2": [0xffff0101, 0x42, 0xb00f0000, 0x47, 0xb00f0001, 0xb0e40000, 0xffff],
        }
        for name, words in cases.items():
            with self.subTest(name), self.assertRaises(ShaderError):
                translate(pack(words))

    def test_broken_cube_reflection_sequences_are_refused(self):
        b = self.BUMP
        cases = {
            "vspec without pads": [0xffff0101, 0x42, 0xb00f0000, 0x4d, 0xb00f0001, 0xb4e40000, 0xffff],
            "one pad only": b[:6] + b[9:12] + [0xffff],
            "pads out of order": [0xffff0101, 0x42, 0xb00f0000, 0x49, 0xb00f0002, 0xb4e40000, 0x49, 0xb00f0001, 0xb4e40000,
                                  0x4d, 0xb00f0003, 0xb4e40000, 0xffff],
            "different normal": [0xffff0101, 0x42, 0xb00f0000, 0x42, 0xb00f0001, 0x49, 0xb00f0002, 0xb4e40000,
                                 0x49, 0xb00f0003, 0xb4e40001, 0xffff],
            "no bx2": [0xffff0101, 0x42, 0xb00f0000, 0x49, 0xb00f0001, 0xb0e40000, 0xffff],
            "normal never sampled": [0xffff0101, 0x49, 0xb00f0001, 0xb4e40000, 0xffff],
            "sequence never finished": b[:9] + [0xffff],
            "instruction inside sequence": b[:6] + [0x01, 0x800f0000, 0x90e40000] + b[6:],
            "co-issued pad": b[:3] + [0x40000049] + b[4:],
        }
        for name, words in cases.items():
            with self.subTest(name), self.assertRaises(ShaderError):
                translate(pack(words))

    def test_source_modifiers_and_saturate(self):
        words = [0xffff0101, 0x42, 0xb00f0000, 0x42, 0xb00f0001, 0x08, 0x80070001, 0xb4e40000, 0xb4e40000,
                 0x04, 0x80070001, 0xb2e40000, 0x86e40001, 0xb4e40000, 0x08, 0x801f0000, 0x80e40001, 0xb4e40001,
                 0x05, 0x800f0000, 0x80e40000, 0x90ff0000, 0xffff]
        self.assertEqual(translate(pack(words)).samplers, 3)

    def test_each_modifier_alone(self):
        for modifier in (1, 2, 4, 6):
            words = [0xffff0101, 0x01, 0x800f0000, 0x90e40000 | (modifier << 24), 0xffff]
            with self.subTest(modifier=modifier):
                self.assertTrue(translate(pack(words)).pixel)

    def test_refusals(self):
        cases = {
            "bias negate": [0xffff0101, 0x01, 0x800f0000, 0x93e40000, 0xffff],
            "bx2 negate": [0xffff0101, 0x01, 0x800f0000, 0x95e40000, 0xffff],
            "x2 source": [0xffff0101, 0x01, 0x800f0000, 0x97e40000, 0xffff],
            "saturate with shift": [0xffff0101, 0x05, 0x811f0000, 0x90e40000, 0x90e40001, 0xffff],
            "partial precision": [0xffff0101, 0x01, 0x802f0000, 0x90e40000, 0xffff],
            "x8 shift": [0xffff0101, 0x05, 0x830f0000, 0x90e40000, 0x90e40001, 0xffff],
            "d8 shift": [0xffff0101, 0x05, 0x8d0f0000, 0x90e40000, 0x90e40001, 0xffff],
            "co-issue overlapping writes": [0xffff0101, 0x01, 0x800f0000, 0x90e40000, 0x40000001, 0x80080000, 0x90e40001, 0xffff],
            "co-issue reads first result": [0xffff0101, 0x01, 0x80070000, 0x90e40000, 0x40000001, 0x80080001, 0x80000000, 0xffff],
            "co-issue dp3 reads first result": [0xffff0101, 0x01, 0x80070000, 0x90e40000, 0x40000008, 0x80080001, 0x80e40000, 0x90e40001, 0xffff],
            "co-issue after co-issue": [0xffff0101, 0x01, 0x80010000, 0x90e40000, 0x40000001, 0x80020000, 0x90e40001,
                                        0x40000001, 0x80040000, 0x90e40000, 0xffff],
            "co-issue on tex": [0xffff0101, 0x01, 0x80070000, 0x90e40000, 0x40000042, 0xb00f0000, 0xffff],
            "opcode": [0xffff0101, 0x60, 0x800f0000, 0x80e40000, 0x80e40001, 0x80e40000, 0xffff],
            "cnd condition not r0.a": [0xffff0101, 0x01, 0x800f0000, 0x90e40000, 0x50, 0x800f0001, 0x80e40000, 0x90e40000, 0x90e40001, 0xffff],
            "cnd condition on r1": [0xffff0101, 0x01, 0x800f0001, 0x90e40000, 0x50, 0x800f0000, 0x80ff0001, 0x90e40000, 0x90e40001, 0xffff],
            "d4 shift": [0xffff0101, 0x05, 0x8e0f0000, 0x90e40000, 0x90e40001, 0xffff],
            "co-issue": [0xffff0101, 0x40000001, 0x800f0000, 0x90e40000, 0xffff],
            "destination modifier": [0xffff0101, 0x01, 0x804f0000, 0x90e40000, 0xffff],
            "temp register": [0xffff0101, 0x01, 0x800f0002, 0x90e40000, 0xffff],
            "color register": [0xffff0101, 0x01, 0x800f0000, 0x90e40002, 0xffff],
            "texture register": [0xffff0101, 0x42, 0xb00f0004, 0xffff],
            "partial tex mask": [0xffff0101, 0x42, 0xb0030000, 0xffff],
            "truncated": [0xffff0101, 0x01, 0x800f0000],
            "no END": [0xffff0101, 0x01, 0x800f0000, 0x90e40000],
            "trailing": [0xffff0101, 0x01, 0x800f0000, 0x90e40000, 0xffff, 0],
        }
        for name, words in cases.items():
            with self.subTest(name), self.assertRaises(ShaderError):
                translate(pack(words))

    def test_other_legacy_versions_stay_refused(self):
        for version in (0xffff0100, 0xffff0102, 0xffff0103, 0xffff0104):
            with self.subTest(hex(version)), self.assertRaises(ShaderError):
                translate(pack([version, 0x01, 0x800f0000, 0x90e40000, 0xffff]))

    def test_guest_walker_uses_the_opcode_list(self):
        memory = bytearray(4096)
        memory[64:64 + 44] = pack(GOOD)
        read = lambda a, n: bytes(memory[a:a + n])
        access = lambda a, n, f: a + n <= len(memory)
        self.assertEqual(scan(64, True, read, access), pack(GOOD))
        memory[64 + 4:64 + 8] = struct.pack("<I", 0x60)
        with self.assertRaises(ValueError):
            scan(64, True, read, access)
        self.assertRaises(ValueError, scan, 64, False, read, access)


if __name__ == "__main__":
    unittest.main()
