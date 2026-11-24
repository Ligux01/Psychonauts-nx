"""Embed unmodified GLSL from the production translator for the M3 hardware probe."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from tools.graphics.d3d9_shader import translate
from tools.graphics.shader_contract import bytecode
from tools.graphics.window_host import prepare


def main(out):
    reference = Path("manifests/windows/sm2_windows_reference.json")
    cases = {row["name"]: row for row in json.loads(reference.read_text())["cases"]}
    # ps_1_1 texbem fixture also used in tests/test_shader_ps11_upgrade.py.
    bump = struct.pack(
        "<10I", 0xffff0101, 0x42, 0xb00f0000, 0x43, 0xb00f0002,
        0xb0e40000, 0x01, 0x800f0000, 0xb0e40002, 0xffff
    )
    samples = [
        (name, bytecode(cases[name]["vs"]), bytecode(cases[name]["ps"]))
        for name in ("DEF_over_API", "loop_integer_precision", "texture_coordinates")
    ]
    samples.append(("ps_1_1_texbem", bytecode(cases["texture_coordinates"]["vs"]), bump))
    meta = {"window": prepare(out), "shaders": {}}
    entries = []
    for name, vs, ps in samples:
        fields = [json.dumps(name)]
        hashes = []
        for code in (vs, ps):
            shader = translate(code)
            hashes.append({
                "bytecode_sha256": shader.bytecode_sha256,
                "glsl_sha256": hashlib.sha256(shader.source).hexdigest(),
            })
            fields.append("\n".join(json.dumps(line) for line in shader.source.decode().splitlines(True)))
        entries.append("{ " + ",\n".join(fields) + " },\n")
        meta["shaders"][name] = hashes

    color = dict(translate(samples[0][2]).overrides)[0]
    constants = ", ".join(f"{v.hex()}f" for v in struct.unpack("<4f", color))
    expected = int(cases[samples[0][0]]["argb"][0], 16)
    rgb = ", ".join(str((expected >> shift) & 255) for shift in (16, 8, 0))
    (out / "samples.h").write_text(
        "static const struct { const char *name, *vs, *ps; } samples[] = {\n"
        + "".join(entries) + "};\n"
        + f"static const float draw_constants[4] = {{ {constants} }};\n"
        + f"static const unsigned char expected_rgb[3] = {{ {rgb} }};\n"
    )
    (out / "sources.json").write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
