"""The Windows graphics reference tools on hand-made data: no Windows or game run needed.

tools/windows/d3d9_logger.c writes calls.bin; tools/graphics/d3d9_stream.py reads it and
tools/graphics/compare_d3d9_reference.py lines it up with the port's calls and frames.
"""
import struct
import tempfile
import unittest
from pathlib import Path

from tools.graphics import compare_d3d9_reference as compare
from tools.graphics.d3d9_stream import read_windows_log

GAME = 0x500000  # a return address inside Psychonauts.exe
D3D9_INTERNAL = 0x6C6D5E0C


def device(slot, ret, args, blob=None):
    data = struct.pack("<3I", slot | (len(args) << 16), ret, 0x1234) + struct.pack("<%dI" % len(args), *args)
    if blob is not None:
        data += struct.pack("<I", len(blob)) + blob
    return data


def present_done(index):
    return struct.pack("<2IQ", 0x3002, index, 1000 + index)


def bink_copy(frame_num):
    values = (0xB1, 0xD0, 2560, 480, 0, 0, 0x80000003, 0, frame_num)
    return struct.pack("<IQ9I", 0x1006 | (9 << 16), 5, *values) + struct.pack("<I", 0xABCD)


def capture(present, frame_num):
    return struct.pack("<6I", 0x2000, present, frame_num, 2, 1, 21)


def windows_log():
    data = struct.pack("<3I", 0x39443350, 2, 1)
    data += struct.pack("<I", 0x4000 | 6 | (2 << 16)) + struct.pack("<4I", 0x67C918, 0x99, 0, 22)
    data += device(65, GAME, [0, 0x7000])            # SetTexture(0, texture A)
    data += device(57, D3D9_INTERNAL, [7, 1])        # made by Direct3D itself: not the game's
    data += device(44, GAME, [2, 0x10], bytes(64))  # SetTransform with its matrix
    data += device(17, GAME, [0, 0, 0, 0]) + present_done(0)
    data += bink_copy(1)
    data += device(65, GAME, [0, 0x7000])
    data += device(17, GAME, [0, 0, 0, 0]) + capture(1, 1) + present_done(1)
    data += struct.pack("<3I", 0x3FFF, 2, 1)
    return data


class WindowsLog(unittest.TestCase):
    def test_reader(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "calls.bin"
            path.write_bytes(windows_log())
            stream = read_windows_log(path)
        self.assertTrue(stream["port_adapter_profile"])
        self.assertEqual([c["name"] for c in stream["d3d_calls"]], ["GetAdapterModeCount"])
        self.assertEqual([c["slot"] for c in stream["calls"]], [65, 57, 44, 17, 65, 17])
        self.assertEqual(stream["calls"][2]["blob"], bytes(64))
        self.assertEqual([c["present"] for c in stream["calls"]], [0, 0, 0, 0, 1, 1])
        self.assertEqual(stream["calls"][4]["copy"], 1)
        self.assertEqual(stream["captures"], [dict(present=1, bink_frame_num=1, width=2, height=1, format=21, copies=1)])
        self.assertEqual((stream["presents"], stream["copies"], stream["ended"]), (2, 1, dict(presents=2, copies=1)))
        self.assertEqual(stream["bink"][0]["hash"], 0xABCD)

    def test_unknown_record_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "calls.bin"
            path.write_bytes(windows_log() + struct.pack("<I", 0x5555))
            with self.assertRaises(ValueError):
                read_windows_log(path)


class CallStreams(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "calls.bin"
            path.write_bytes(windows_log())
            self.windows = read_windows_log(path)
        # Same calls in the port, with guest addresses for the objects.
        self.port = dict(calls=[[65, GAME, 0x10, [0, 0x2000000], 0, 0], [44, GAME, 0x10, [2, 0x100], 0, 0],
                                [17, GAME, 0x10, [0, 0, 0, 0], 0, 0], [65, GAME, 0x10, [0, 0x2000000], 1, 1],
                                [17, GAME, 0x10, [0, 0, 0, 0], 1, 1]], presents=2, copies=1)

    def test_equal_streams_agree_and_internal_calls_are_left_out(self):
        result = compare.compare_streams(self.port, self.windows, 2)
        self.assertIsNone(result["first_difference"], result)
        self.assertEqual((result["port_calls"], result["windows_calls"], result["equal_calls"]), (5, 5, 5))

    def test_a_different_object_is_found(self):
        self.port["calls"][3][3] = [0, 0x3000000]  # the second SetTexture binds another texture
        result = compare.compare_streams(self.port, self.windows, 2)
        self.assertEqual(result["first_difference"]["index"], 3)
        self.assertEqual(result["first_difference"]["port"]["method"], "SetTexture")

    def test_a_different_value_is_found(self):
        self.port["calls"][1][3] = [3, 0x100]  # SetTransform of another state
        self.assertEqual(compare.compare_streams(self.port, self.windows, 2)["first_difference"]["index"], 1)

    def test_a_missing_call_is_found(self):
        del self.port["calls"][3]
        self.assertEqual(compare.compare_streams(self.port, self.windows, 2)["first_difference"]["index"], 3)


class Creations(unittest.TestCase):
    TEXTURE = compare.NAMES.index("CreateTexture")
    BUFFER = compare.NAMES.index("CreateVertexBuffer")

    def setUp(self):
        texture = [64, 64, 1, 0, 21, 1, 0x1000, 0]
        buffer = [96, 8, 0, 0, 0x2000, 0]
        # Windows spreads the creations over two presents, the port makes them in one.
        self.windows = dict(calls=[dict(slot=self.TEXTURE, ret=GAME, args=texture, present=3),
                                   dict(slot=self.BUFFER, ret=GAME, args=buffer, present=4),
                                   dict(slot=self.TEXTURE, ret=0x4FE00000, args=texture, present=4)])
        self.port = dict(calls=[[self.TEXTURE, GAME, 0x10, list(texture), 3, 0],
                                [self.BUFFER, GAME, 0x10, list(buffer), 3, 0]])

    def test_same_creations_in_other_presents_agree(self):
        result = compare.compare_creations(self.port, self.windows)
        self.assertIsNone(result["first_difference"], result)
        self.assertEqual(result["equal_creations"], 2)
        self.assertEqual((result["port_by_present"], result["windows_by_present"]), ({3: 2}, {3: 1, 4: 1}))

    def test_a_different_creation_is_found(self):
        self.port["calls"][1][3][0] = 192  # a larger vertex buffer
        result = compare.compare_creations(self.port, self.windows)
        self.assertEqual(result["first_difference"]["index"], 1)
        self.assertEqual(result["first_difference"]["port"]["method"], "CreateVertexBuffer")

    def test_a_missing_creation_is_found(self):
        del self.port["calls"][1]
        self.assertEqual(compare.compare_creations(self.port, self.windows)["first_difference"]["index"], 1)


class Frames(unittest.TestCase):
    def test_frames_are_paired_by_movie_frame(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "log").mkdir()
            compare_png = __import__("tools.windows.capture_d3d9_reference", fromlist=["png"]).png
            compare_png(folder / "log/present-000001.png", 2, 1, [bytes([10, 20, 30, 40, 50, 60])])
            (folder / "frame-000004.ppm").write_bytes(b"P6\n2 1\n255\n" + bytes([10, 20, 33, 40, 50, 60]))
            port = dict(calls=[[17, GAME, 0, [], 3, 0], [17, GAME, 0, [], 4, 1], [17, GAME, 0, [], 5, 1]])
            windows = dict(captures=[dict(present=1, copies=1, bink_frame_num=1)])
            [entry] = compare.compare_frames(port, windows, folder, folder)
        self.assertEqual(entry["port_present"], 4)
        self.assertTrue(entry["compared"])
        self.assertEqual((entry["channel_max_abs_diff"], entry["pixels_differing"], entry["pixels"]), (3, 1, 2))
        self.assertEqual(entry["pixels_over_2"], 1)


if __name__ == "__main__":
    unittest.main()
