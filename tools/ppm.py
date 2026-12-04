"""Correct binary PPM (P6) reader: the header is exactly four tokens, then ONE whitespace byte."""
import re
def read(path):
    d = open(path, 'rb').read()
    m = re.match(rb'P6\s+(\d+)\s+(\d+)\s+(\d+)\s', d)
    w, h = int(m.group(1)), int(m.group(2))
    return w, h, d[m.end():m.end() + w * h * 3]
