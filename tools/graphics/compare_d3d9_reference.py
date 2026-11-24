#!/usr/bin/env python3
"""Compare the port with the Windows graphics reference (roadmap M3 step 4 and exit gate).

Usage (repository root):
    PYTHONPATH=.:build/recomp-deps python3 tools/graphics/compare_d3d9_reference.py OUT \\
        --reference build/REFERENCE --recording build/CHECK/recording --frames build/FRAMES

    --reference   folder written by tools/windows/capture_d3d9_reference.py
    --recording   a recording of the port (check.py --keep-recording, or a failed check's)
    --frames      the port's presented frames (PSYNX_FRAME_DIR, frame-NNNNNN.ppm) from that run

Writes OUT/port-stream.json (the port's device calls and Bink events, extracted once) and
OUT/comparison.json:

  call stream   Device method calls issued by the game (return address inside
                Psychonauts.exe), present by present. Each call is compared by slot,
                return address and scalar arguments; pointer arguments are compared by
                identity (the order in which each distinct object first appears), because
                guest and Windows heap addresses differ. Calls Direct3D makes to itself
                are left out of the Windows side.
  frames        Each port present is tagged with the Bink frame the game last copied into
                its movie texture (counted from BinkCopyToBuffer calls on both sides).
                For every captured Windows frame, the port frame showing the same movie
                frame (first present after the copy) is compared per channel.
  creations     Every Create* device call issued by the game, in order, compared as in the
                call stream but ignoring which present it falls in. The game creates
                resources as its file reads complete; the port completes each read before
                ReadFile returns (roadmap M3 item 6) while Windows spreads them over many
                presents, so after loading starts the per-present streams differ while the
                set and order of resources must not.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.graphics.d3d9_stream import (ARGUMENT_COUNT, DEVICE_TOKEN, NAMES, SLOTS,  # noqa: E402
                                        read_windows_log)

IMAGE = (0x400000, 0x80C000)
BINK_SLOTS = {0x700420: "BinkSetSoundSystem", 0x700424: "BinkOpenDirectSound", 0x700428: "BinkOpen",
              0x70042C: "BinkGetTrackID", 0x700430: "BinkSetVolume", 0x700434: "BinkWait",
              0x700438: "BinkDoFrame", 0x70043C: "BinkCopyToBuffer", 0x700440: "BinkSetSoundTrack",
              0x700444: "BinkClose", 0x700448: "BinkNextFrame"}
# Arguments that are object pointers or pointers to caller memory, by slot (0-based argument index).
POINTER_ARGUMENTS = {
    6: {0}, 7: {0}, 8: {1}, 9: {0}, 10: {2}, 13: {0, 1}, 14: {1}, 16: {0}, 17: {0, 1, 2, 3}, 18: {3}, 19: {1},
    21: {2}, 22: {1}, 23: {6, 7}, 24: {7, 8}, 25: {5, 6}, 26: {4, 5}, 27: {4, 5}, 28: {6, 7}, 29: {6, 7},
    30: {0, 1, 2, 3}, 31: {0, 1}, 32: {0, 1}, 33: {1}, 34: {0, 1, 2, 3}, 35: {0, 1}, 36: {4, 5}, 37: {1},
    38: {1}, 39: {0}, 40: {0}, 43: {1}, 44: {1}, 45: {1}, 46: {1}, 47: {0}, 48: {0}, 49: {0}, 50: {0},
    51: {1}, 52: {1}, 54: {1}, 55: {1}, 56: {1}, 58: {1}, 59: {1}, 61: {0}, 62: {0}, 63: {0}, 64: {1},
    65: {1}, 66: {2}, 68: {2}, 70: {0}, 71: {1}, 72: {1}, 74: {0}, 75: {0}, 76: {0}, 83: {2}, 84: {4, 6},
    85: {3, 4}, 86: {0, 1}, 87: {0}, 88: {0}, 90: {0}, 91: {0, 1}, 92: {0}, 93: {0}, 94: {1}, 95: {1},
    96: {1}, 97: {1}, 98: {1}, 99: {1}, 100: {1}, 101: {1, 2, 3}, 103: {1}, 104: {0}, 105: {0}, 106: {0, 1},
    107: {0}, 108: {0}, 109: {1}, 110: {1}, 111: {1}, 112: {1}, 113: {1}, 114: {1}, 115: {1, 2}, 116: {1, 2},
    118: {1},
}
OBJECT_ARGUMENTS = {37: {1}, 39: {0}, 65: {1}, 87: {0}, 92: {0}, 100: {1}, 104: {0}, 107: {0}, 30: {0, 2},
                    31: {0, 1}, 34: {0, 2}, 35: {0}, 32: {0, 1}}


def bink_return_sites():
    """Return address after each `call dword ptr [IAT]` to a Bink import in Psychonauts.exe."""
    data = (ROOT / "game/Psychonauts.exe").read_bytes()
    sites = {}
    for slot, name in BINK_SLOTS.items():
        pattern = b"\xff\x15" + struct.pack("<I", slot)
        at = data.find(pattern)
        while at >= 0:
            sites[0x400000 + file_to_rva(data, at) + 6] = name
            at = data.find(pattern, at + 1)
    return sites


def file_to_rva(data, offset):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    optional = struct.unpack_from("<H", data, pe + 20)[0]
    for i in range(count):
        o = pe + 24 + optional + 40 * i
        size, rva, raw_size, raw = struct.unpack_from("<4I", data, o + 8)
        if raw <= offset < raw + raw_size:
            return offset - raw + rva
    raise ValueError("offset outside sections")


def extract_port(recording_directory):
    """Device calls (slot, return address, device, up to six argument words) and Bink events
    (name, return address, result in EAX) from a recording, in order."""
    from tools.replay.engine import REC_IN, REC_OUT, Recording
    sites = bink_return_sites()
    recording = Recording(recording_directory)
    calls, bink = [], []
    presents = copies = 0
    pending = None
    try:
        recording.stream.seek(recording.offsets[0])
        while True:
            record = recording.next()
            if record is None:
                break
            kind = record["kind"]
            if kind == REC_IN:
                address, stack = record["address"], record["stack"]
                pending = None
                if DEVICE_TOKEN <= address < DEVICE_TOKEN + 4 * SLOTS and address % 4 == 0:
                    slot = (address - DEVICE_TOKEN) // 4
                    calls.append([slot, stack[0], stack[1], list(stack[2:2 + min(ARGUMENT_COUNT[slot], 6)]), presents,
                                  copies])
                    if slot == 17:
                        presents += 1
                elif address >= 0xFE000000 and stack[0] in sites:
                    pending = [sites[stack[0]], stack[0], list(stack[1:4]), None, len(calls), presents]
                    bink.append(pending)
                    if pending[0] == "BinkCopyToBuffer":
                        copies += 1
            elif kind == REC_OUT and pending is not None:
                pending[3] = record["registers"][0]
                pending = None
    finally:
        recording.close()
    return dict(calls=calls, bink=bink, presents=presents, copies=copies)


def normaliser():
    seen = {}

    def identity(value):
        if value == 0:
            return 0
        if value not in seen:
            seen[value] = len(seen) + 1
        return "obj%d" % seen[value]
    return identity


def comparable(slot, ret, args, identity):
    pointers = POINTER_ARGUMENTS.get(slot, set())
    objects = OBJECT_ARGUMENTS.get(slot, set())
    shown = []
    for i, value in enumerate(args[:6]):
        if i in objects:
            shown.append(identity(value))
        elif i in pointers:
            shown.append("null" if value == 0 else "ptr")
        else:
            shown.append(value)
    return (slot, ret, tuple(shown))


def compare_streams(port, windows, presents):
    """Compare the game's device calls present by present for the first `presents` presents."""
    port_identity, windows_identity = normaliser(), normaliser()
    port_calls = [comparable(c[0], c[1], c[3], port_identity) + (c[4],) for c in port["calls"] if c[4] < presents]
    windows_calls = [comparable(c["slot"], c["ret"], c["args"], windows_identity) + (c["present"],)
                     for c in windows["calls"] if IMAGE[0] <= c["ret"] < IMAGE[1] and c["present"] < presents]
    first = None
    for i, (a, b) in enumerate(zip(port_calls, windows_calls)):
        if a != b:
            first = i
            break
    if first is None and len(port_calls) != len(windows_calls):
        first = min(len(port_calls), len(windows_calls))

    def show(call):
        return None if call is None else dict(method=NAMES[call[0]], ret=hex(call[1]),
                                              args=[a if isinstance(a, str) else hex(a) for a in call[2]],
                                              present=call[3])
    result = dict(presents_compared=presents, port_calls=len(port_calls), windows_calls=len(windows_calls),
                  equal_calls=first if first is not None else len(port_calls), first_difference=None)
    if first is not None:
        result["first_difference"] = dict(
            index=first,
            port=show(port_calls[first] if first < len(port_calls) else None),
            windows=show(windows_calls[first] if first < len(windows_calls) else None),
            before=[show(c) for c in port_calls[max(0, first - 4):first]])
    return result


CREATE_SLOTS = {slot for slot, name in enumerate(NAMES) if name.startswith("Create")}


def compare_creations(port, windows):
    """Compare the game's resource creations in order, wherever each falls between presents."""
    port_identity, windows_identity = normaliser(), normaliser()
    port_calls = [(comparable(c[0], c[1], c[3], port_identity), c[4]) for c in port["calls"] if c[0] in CREATE_SLOTS]
    windows_calls = [(comparable(c["slot"], c["ret"], c["args"], windows_identity), c["present"])
                     for c in windows["calls"] if c["slot"] in CREATE_SLOTS and IMAGE[0] <= c["ret"] < IMAGE[1]]
    first = next((i for i, (a, b) in enumerate(zip(port_calls, windows_calls)) if a[0] != b[0]), None)
    if first is None and len(port_calls) != len(windows_calls):
        first = min(len(port_calls), len(windows_calls))

    def spread(calls):
        counts = {}
        for _, present in calls:
            counts[present] = counts.get(present, 0) + 1
        return counts

    def show(entry):
        call, present = entry
        return dict(method=NAMES[call[0]], ret=hex(call[1]),
                    args=[a if isinstance(a, str) else hex(a) for a in call[2]], present=present)
    result = dict(port_creations=len(port_calls), windows_creations=len(windows_calls),
                  equal_creations=first if first is not None else len(port_calls), first_difference=None,
                  port_by_present=spread(port_calls), windows_by_present=spread(windows_calls))
    if first is not None:
        result["first_difference"] = dict(
            index=first, port=show(port_calls[first]) if first < len(port_calls) else None,
            windows=show(windows_calls[first]) if first < len(windows_calls) else None)
    return result


def read_ppm(path):
    data = path.read_bytes()
    parts = data.split(maxsplit=4)
    if parts[0] != b"P6":
        raise ValueError("not a binary PPM")
    width, height = int(parts[1]), int(parts[2])
    return width, height, data[len(data) - 3 * width * height:]


def read_png_rgb(path):
    import zlib
    data = path.read_bytes()
    at, idat, width, height = 8, b"", 0, 0
    while at < len(data):
        length, kind = struct.unpack_from(">I4s", data, at)
        body = data[at + 8:at + 8 + length]
        if kind == b"IHDR":
            width, height = struct.unpack_from(">II", body)
        elif kind == b"IDAT":
            idat += body
        at += 12 + length
    raw = zlib.decompress(idat)
    stride = 3 * width
    out = bytearray()
    for y in range(height):
        if raw[y * (stride + 1)] != 0:
            raise ValueError("PNG filter not written by capture_d3d9_reference.py")
        out += raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
    return width, height, bytes(out)


def compare_pixels(a, b):
    if len(a) != len(b):
        raise ValueError("pixel buffers differ in size")
    worst = total = differing = over_2 = 0
    if a != b:
        for p in range(0, len(a), 3):
            if a[p:p + 3] == b[p:p + 3]:
                continue
            d = max(abs(a[p] - b[p]), abs(a[p + 1] - b[p + 1]), abs(a[p + 2] - b[p + 2]))
            total += abs(a[p] - b[p]) + abs(a[p + 1] - b[p + 1]) + abs(a[p + 2] - b[p + 2])
            differing += 1
            over_2 += d > 2
            worst = max(worst, d)
    return dict(channel_max_abs_diff=worst, channel_mean_abs_diff=total / len(a), pixels_differing=differing,
                pixels=len(a) // 3, pixels_over_2=over_2)


def compare_frames(port, windows, reference, frames):
    """Pair each captured Windows present with the port present that shows the same movie frame."""
    # First present after the k-th copy, on each side (k counted from 1).
    port_first = {}
    for call in port["calls"]:
        if call[0] == 17:
            port_first.setdefault(call[5], call[4])
    results = []
    for capture in windows["captures"]:
        copies = capture["copies"]
        entry = dict(windows_present=capture["present"], movie_copies=copies, bink_frame_num=capture["bink_frame_num"])
        port_present = port_first.get(copies)
        entry["port_present"] = port_present
        png = reference / "log" / ("present-%06d.png" % capture["present"])
        ppm = frames / ("frame-%06d.ppm" % port_present) if port_present is not None else None
        if ppm is None or not ppm.exists() or not png.exists():
            entry["compared"] = False
            results.append(entry)
            continue
        w1, h1, port_rgb = read_ppm(ppm)
        w2, h2, windows_rgb = read_png_rgb(png)
        if (w1, h1) != (w2, h2):
            entry.update(compared=False, problem="sizes differ", port_size=[w1, h1], windows_size=[w2, h2])
        else:
            entry.update(compared=True, **compare_pixels(port_rgb, windows_rgb),
                         port_sha256=hashlib.sha256(port_rgb).hexdigest())
        results.append(entry)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--recording", type=Path, default=None, help="omit to reuse OUT/port-stream.json")
    parser.add_argument("--frames", type=Path, required=True)
    arguments = parser.parse_args()
    out = arguments.out
    out.mkdir(parents=True, exist_ok=True)
    cache = out / "port-stream.json"
    if arguments.recording is not None:
        port = extract_port(arguments.recording)
        port["recording"] = str(arguments.recording)
        cache.write_text(json.dumps(port))
    port = json.loads(cache.read_text())
    windows = read_windows_log(arguments.reference / "log/calls.bin")
    presents = min(port["presents"], windows["presents"])
    streams = compare_streams(port, windows, presents)
    creations = compare_creations(port, windows)
    frames = compare_frames(port, windows, arguments.reference, arguments.frames)
    compared = [f for f in frames if f.get("compared")]
    result = dict(reference=str(arguments.reference), port_recording=port.get("recording"),
                  port_presents=port["presents"], port_bink_copies=port["copies"], windows_presents=windows["presents"],
                  windows_bink_copies=windows["copies"], call_stream=streams,
                  creations=creations,
                  frames_compared=len(compared),
                  worst_channel_difference=max((f["channel_max_abs_diff"] for f in compared), default=None),
                  frames=frames)
    (out / "comparison.json").write_text(json.dumps(result, indent=1) + "\n")
    shown = {k: v for k, v in result.items() if k != "frames"}
    shown["creations"] = {k: v for k, v in creations.items() if not k.endswith("_by_present")}
    print(json.dumps(shown, indent=1))


if __name__ == "__main__":
    main()
