"""Explicit-layout managed textures: admitted mip counts and sizes fail closed."""
import unittest

from tools.graphics.d3d9_texture import block_layout


class TextureLayout(unittest.TestCase):
    def test_admitted_layouts(self):
        for row in ((64, 64, 1), (64, 64, 7), (512, 256, 1), (8, 4, 4), (1, 1, 1), (256, 256, 9), (512, 32, 10), (1024, 1024, 11)):
            self.assertTrue(block_layout(*row), row)

    def test_refused_layouts(self):
        for row in ((63, 64, 1), (64, 64, 0), (64, 64, 8), (2048, 2048, 1), (0, 64, 1), (1024, 1024, 12), (512, 32, 11), (8, 4, 5)):
            self.assertFalse(block_layout(*row), row)


if __name__ == "__main__":
    unittest.main()
