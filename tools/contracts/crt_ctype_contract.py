"""VC90 ctype results measured from msvcr90 for inputs -1..255 in the default C locale."""
import json
from pathlib import Path

NAMES = ("isalpha", "isdigit", "isspace", "isalnum", "iscntrl", "islower", "ispunct", "isupper", "isxdigit", "toupper")
_MANIFEST = Path(__file__).resolve().parents[2] / "manifests/windows/crt_ctype_windows_reference.json"
_tables = None


def result(name, value):
    """Measured return word, or None for an input outside the captured contract."""
    global _tables
    if _tables is None:
        _tables = json.loads(_MANIFEST.read_text())["functions"]
    if value != 0xffffffff and not 0 <= value <= 255:
        return None
    index = 0 if value == 0xffffffff else value + 1
    return int(_tables[name][index * 8:(index + 1) * 8], 16)
