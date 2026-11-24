"""Windows reference for the one reached perspective projection."""
import json
from pathlib import Path
REFERENCE=json.loads((Path(__file__).resolve().parents[2]/"manifests/windows/d3dx_projection_windows_reference.json").read_text())
INPUT=tuple(int(word,16) for word in REFERENCE["arguments_u32"])
OUTPUT=tuple(int(word,16) for word in REFERENCE["matrix_u32"])
def reference(words,control):
    if tuple(words)!=INPUT or control!=0x27f:
        raise ValueError("Unadmitted perspective arguments or FP control")
    return OUTPUT
