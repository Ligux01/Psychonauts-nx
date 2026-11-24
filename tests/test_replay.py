"""The replay engine on a hand-made program and recording: no game files needed.

The program is four instructions. It calls one "imported function" through a token,
adds one to the result and reaches a guard stop. The recording is written here in
the same binary format runtime/guest/record_fixture.h produces.
"""
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from zlib import crc32

from tools.replay.engine import Recording, compatible, double_to_x87, replay_interval

PAGE = 4096
CODE, DATA, STACK, TIB = 0x401000, 0x402000, 0x1000000, 0x2001000
TOKEN, RETURN_ADDRESS, STOP_ADDRESS = 0xFE000010, 0x40100B, 0x40100E
PROGRAM = bytes.fromhex("b807000000" "ff1500204000" "83c001" "90")  # mov eax,7 / call [0x402000] / add eax,1 / nop
STACK_TOP = STACK + 0x800


def state(registers, top=0):
    return struct.pack("<8I", *registers) + struct.pack("<3I", 0, 0x27F, top)


def snapshot_record(number, resume, registers):
    return struct.pack("<3I", 3, number, resume) + state(registers) + struct.pack("<I", TIB) + struct.pack("<8d", *[0.0] * 8) + bytes(128)


def in_record(why, address, registers, stack, pages=()):
    body = struct.pack("<3I", 1, why, address) + state(registers) + struct.pack("<8I", *stack)
    return body + struct.pack("<I", len(pages)) + b"".join(struct.pack("<2I", page, crc) for page, crc in pages)


def out_record(how, target, registers, runs=()):
    body = struct.pack("<3I", 2, how, target) + state(registers) + struct.pack("<3I", 0, 0, 0)
    body += struct.pack("<I", len(runs))
    return body + b"".join(struct.pack("<2I", address, len(data)) + data for address, data in runs)


def snapshot_file(memory):
    """memory: {address: (permissions, bytes)}; every range is one page here."""
    table = b"".join(struct.pack("<3I", address, PAGE, permissions) for address, (permissions, _) in memory.items())
    pages = b"".join(struct.pack("<2I", address, PAGE) + data for address, (_, data) in memory.items() if any(data))
    return struct.pack("<2I", len(memory), len(memory)) + table + pages + struct.pack("<2I", 0xFFFFFFFF, 0)


def page(content=b"", at=0):
    data = bytearray(PAGE)
    data[at:at + len(content)] = content
    return data


class Recorded:
    """Builds the recording; tests change one expectation to see the replay object to it."""

    def __init__(self):
        self.start = {CODE: (5, page(PROGRAM)), DATA: (1, page(struct.pack("<I", TOKEN))),
                      STACK: (3, page()), TIB: (3, page())}
        self.stack_after_call = page(struct.pack("<I", RETURN_ADDRESS), 0x7FC)
        self.final_stack = bytearray(self.stack_after_call)
        self.final_stack[0x900:0x902] = b"\xaa\xbb"  # written by the imported function
        self.entry = [7, 0, 0, 0, STACK_TOP - 4, 0, 0, 0]
        self.returned = [9, 0x11, 0x22, 0, STACK_TOP, 0, 0, 0]
        self.stopped = [10, 0x11, 0x22, 0, STACK_TOP, 0, 0, 0]
        self.page_crc = crc32(bytes(self.stack_after_call))

    def write(self, directory):
        directory = Path(directory)
        initial = [0, 0, 0, 0, STACK_TOP, 0, 0, 0]
        events = snapshot_record(0, CODE, initial)
        offsets = [len(events)]
        events += in_record(0, TOKEN, self.entry, [RETURN_ADDRESS] + [0] * 7, [(STACK, self.page_crc)])
        events += out_record(0, RETURN_ADDRESS, self.returned, [(STACK + 0x900, b"\xaa\xbb")])
        events += in_record(4, STOP_ADDRESS, self.stopped, [0] * 8)
        events += out_record(2, 9, self.stopped)
        events += snapshot_record(1, 0, self.stopped)
        offsets.append(len(events))
        (directory / "events.bin").write_bytes(events)
        (directory / "snapshots.idx").write_bytes(struct.pack("<%dQ" % len(offsets), *offsets))
        (directory / "snapshot-000000.bin").write_bytes(snapshot_file(self.start))
        final = dict(self.start)
        final[STACK] = (3, self.final_stack)
        (directory / "snapshot-000001.bin").write_bytes(snapshot_file(final))
        (directory / "meta.json").write_text(json.dumps(dict(
            tib=TIB, image_base=0x400000, image_size=0x3000, cpuid_sites=[], pushfd_sites=[], initial_flags=0x202)))


class ReplayEngine(unittest.TestCase):
    def replay(self, recorded):
        with tempfile.TemporaryDirectory() as directory:
            recorded.write(directory)
            return replay_interval(directory, 0)

    def test_agreeing_recording_passes(self):
        result = self.replay(Recorded())
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["stop"], dict(address=hex(STOP_ADDRESS), reason=9))
        self.assertEqual((result["crossings"], result["pages_checked"]), (2, 1))

    def test_wrong_register_at_a_crossing_is_reported(self):
        recorded = Recorded()
        recorded.stopped[0] = 11  # the original code computes 9 + 1
        result = self.replay(recorded)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["message"], "registers differ entering host code")
        self.assertEqual(result["mismatch"]["registers"], ["eax"])
        self.assertEqual(result["mismatch"]["segment"], 1)

    def test_wrong_page_written_by_game_code_is_reported(self):
        recorded = Recorded()
        recorded.page_crc ^= 1
        result = self.replay(recorded)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["message"], "guest memory written by game code differs at a crossing")
        self.assertEqual(result["mismatch"]["page"], hex(STACK))

    def test_wrong_memory_at_the_snapshot_is_reported(self):
        recorded = Recorded()
        recorded.final_stack[0x10] = 1  # nothing in the run writes this byte
        result = self.replay(recorded)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["message"], "guest memory differs at snapshot 1")

    def test_leaving_at_a_different_address_is_reported(self):
        recorded = Recorded()
        recorded.start[DATA] = (1, page(struct.pack("<I", TOKEN + 4)))
        result = self.replay(recorded)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["message"], "control left guest code at a different address")

    def test_truncated_recording_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            Recorded().write(directory)
            events = Path(directory) / "events.bin"
            events.write_bytes(events.read_bytes()[:-300])
            self.assertEqual(replay_interval(directory, 0)["status"], "mismatch")

    def test_reader_counts_intervals_and_completeness(self):
        with tempfile.TemporaryDirectory() as directory:
            Recorded().write(directory)
            recording = Recording(directory)
            self.assertTrue(recording.complete)
            self.assertEqual(recording.intervals, 1)
            recording.close()


class Straight:
    """A recording of a program that runs from CODE to a guard stop without calling anything."""

    def __init__(self, program, eax, writes=b""):
        self.program, self.eax, self.writes = bytes.fromhex(program), eax, writes

    def write(self, directory):
        directory = Path(directory)
        stop = CODE + len(self.program)
        start = {CODE: (5, page(self.program + b"\x90")), DATA: (3, page()), STACK: (3, page()), TIB: (3, page())}
        stopped = [self.eax, 0, 0, 0, STACK_TOP, 0, 0, 0]
        events = snapshot_record(0, CODE, [0, 0, 0, 0, STACK_TOP, 0, 0, 0])
        offsets = [len(events)]
        events += in_record(4, stop, stopped, [0] * 8) + out_record(2, 9, stopped) + snapshot_record(1, 0, stopped)
        offsets.append(len(events))
        (directory / "events.bin").write_bytes(events)
        (directory / "snapshots.idx").write_bytes(struct.pack("<%dQ" % len(offsets), *offsets))
        (directory / "snapshot-000000.bin").write_bytes(snapshot_file(start))
        (directory / "snapshot-000001.bin").write_bytes(snapshot_file({**start, DATA: (3, page(self.writes))}))
        (directory / "meta.json").write_text(json.dumps(dict(
            tib=TIB, image_base=0x400000, image_size=0x3000, cpuid_sites=[], pushfd_sites=[], initial_flags=0x202)))


DIVIDE_BY_ZERO = "d9e8" "d9ee" "def9" "ddd8"  # fld1 / fldz / fdivp st(1), st / fstp st(0): leaves the zero-divide flag set
FNSTSW_AX, TEST_AH, FNSTSW_DATA = "dfe0", "f6c444", "dd3d00204000"  # fnstsw [0x402000]
NOT_MODELLED = "original code reads x87 exception flags the translation does not model"


class StatusWordExceptionByte(unittest.TestCase):
    """The translator's `fnstsw ax` has no exception flags in AL (owner decision of 2026-11-14)."""

    def replay(self, recorded):
        with tempfile.TemporaryDirectory() as directory:
            recorded.write(directory)
            return replay_interval(directory, 0)

    def test_exception_byte_is_cleared_when_the_game_tests_ah(self):
        result = self.replay(Straight(DIVIDE_BY_ZERO + FNSTSW_AX + TEST_AH, eax=0))
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["status_cleared"], 1)

    def test_x87_register_moves_may_come_between(self):
        # fldz; fnstsw ax; fstp st(0); test ah: the compiler's shape after fucom (isactwin 0x30025448).
        result = self.replay(Straight(DIVIDE_BY_ZERO + "d9ee" + FNSTSW_AX + "ddd8" + TEST_AH, eax=0x3800))  # TOP 7
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["status_cleared"], 1)

    def test_unrelated_straight_line_instructions_may_come_between(self):
        # fnstsw ax; mov ecx, edx; mov ebx, ecx; test ah: scheduled moves (isactwin 0x30021627).
        result = self.replay(Straight(DIVIDE_BY_ZERO + FNSTSW_AX + "89d1" + "89cb" + TEST_AH, eax=0))
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["status_cleared"], 1)

    def test_eax_touched_or_a_jump_before_the_test_is_reported(self):
        for between in ("89c1", "8b08", "eb00"):  # mov ecx, eax / mov ecx, [eax] / jmp +0
            result = self.replay(Straight(DIVIDE_BY_ZERO + FNSTSW_AX + between + TEST_AH, eax=0))
            self.assertEqual(result["status"], "mismatch", between)
            self.assertEqual(result["mismatch"]["message"], NOT_MODELLED, between)

    def test_without_a_set_flag_nothing_is_cleared(self):
        result = self.replay(Straight(FNSTSW_AX + TEST_AH, eax=0))
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["status_cleared"], 0)

    def test_condition_bits_in_ah_are_still_compared(self):
        # fldz / fldz / fcompp sets C3 (AH = 0x40); a native run that reported 0 is wrong.
        compare = "d9ee" "d9ee" "ded9"
        self.assertEqual(self.replay(Straight(compare + FNSTSW_AX + TEST_AH, eax=0x4000))["status"], "passed")
        result = self.replay(Straight(DIVIDE_BY_ZERO + compare + FNSTSW_AX + TEST_AH, eax=0))
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["registers"], ["eax"])
        self.assertEqual(result["mismatch"]["original"]["eax"], "0x4000")

    def test_fnstsw_ax_read_another_way_with_a_flag_set_is_reported(self):
        result = self.replay(Straight(DIVIDE_BY_ZERO + FNSTSW_AX + "a804", eax=0))  # test al, 4
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["mismatch"]["message"], NOT_MODELLED)
        self.assertEqual(result["mismatch"]["instruction"], hex(CODE + 8))
        self.assertEqual(result["mismatch"]["disassembly"], "fnstsw ax")

    def test_status_word_stored_to_memory_with_a_flag_set_is_reported(self):
        for store, name in ((FNSTSW_DATA, "fnstsw"), ("d93500204000", "fnstenv"), ("dd3500204000", "fnsave")):
            result = self.replay(Straight(DIVIDE_BY_ZERO + store, eax=0))
            self.assertEqual(result["status"], "mismatch", name)
            self.assertEqual(result["mismatch"]["message"], NOT_MODELLED, name)
            self.assertTrue(result["mismatch"]["disassembly"].startswith(name), result["mismatch"])

    def test_status_word_stored_to_memory_without_flags_passes(self):
        result = self.replay(Straight(FNSTSW_DATA, eax=0))
        self.assertEqual(result["status"], "passed", result)


class WholeGameGuards(unittest.TestCase):
    def test_exit_and_signal_leave_guest_through_stop(self):
        source = r"""
#define _POSIX_C_SOURCE 200809L
#include "whole_game_guards.h"

static jmp_buf finished;
static uint32_t reason, target;

static _Noreturn void lock_stop_at(uint32_t code, uint32_t site)
{
    reason = code;
    target = site;
    longjmp(finished, 1);
}

static void fault(int signal_number)
{
    (void)signal_number;
    guest_fault_stop(92, 0x1234u);
}

int main(void)
{
    if (!setjmp(finished))
        GUEST_RUN(GUEST_GUARD_AT(98, 0x401000u));
    if (reason != 0x162u || target != 0x401000u || guest_fault_env)
        return 1;
    if (signal(SIGBUS, fault) == SIG_ERR)
        return 2;
    if (!setjmp(finished))
        GUEST_RUN(raise(SIGBUS));
    if (reason != 0x15cu || target || guest_fault_env)
        return 3;
    return 0;
}
"""
        include = Path(__file__).resolve().parents[1] / "runtime/guest"
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "guard"
            subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(include),
                 "-x", "c", "-", "-o", str(binary)], input=source, text=True, check=True,
            )
            subprocess.run([str(binary)], capture_output=True, check=True)


class FrontierReport(unittest.TestCase):
    def test_native_error_takes_precedence_over_crossing(self):
        from tools.replay.stops import classify

        with tempfile.TemporaryDirectory() as directory:
            # The native error is also reportable when it left no readable recording.
            error = dict(exit_code=80, stderr="timing guard")
            (Path(directory) / "result.json").write_text(
                json.dumps(dict(status="mismatch", native_error=error))
            )
            self.assertEqual(classify(directory), dict(
                type="native run ended without recording a stop", check="mismatch", native_error=error
            ))

    def test_passed_check_keeps_its_stop_without_the_recording(self):
        from tools.replay.stops import classify, discard_recording

        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            recording = folder / "recording"
            recording.mkdir()
            for name, size in (("events.bin", 5000), ("snapshots.idx", 16), ("snapshot-000001.bin", 3000),
                               ("meta.json", 2), ("native-stderr.txt", 7)):
                (recording / name).write_bytes(b"x" * size)
            stop = dict(type="missing Windows function", function="KERNEL32.dll!CreateEventA", check="passed")
            (folder / "result.json").write_text(json.dumps(dict(status="passed")))
            (folder / "stop.json").write_text(json.dumps(stop))
            # Only the crossing records and snapshots go; the small files stay.
            self.assertEqual(discard_recording(recording), 8016)
            self.assertEqual(sorted(p.name for p in recording.iterdir()), ["meta.json", "native-stderr.txt"])
            self.assertEqual(discard_recording(recording), 0)
            self.assertEqual(classify(folder), stop)


class FloatingPointConversion(unittest.TestCase):
    def test_matches_what_the_processor_loads(self):
        """FLD of a double must leave exactly the register value double_to_x87 computes."""
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
        from unicorn import x86_const as X
        u = Uc(UC_ARCH_X86, UC_MODE_32)
        u.mem_map(0x1000, PAGE)
        u.mem_write(0x1000, bytes.fromhex("dd0500110000"))  # fld qword ptr [0x1100]
        for value in (0.0, -0.0, 1.0, -2.5, 3.141592653589793, 1e300, -1e-300, 5e-324, 2.2250738585072014e-308,
                      float("inf"), float("-inf")):
            u.reg_write(X.UC_X86_REG_FPSW, 0)
            u.reg_write(X.UC_X86_REG_FPTAG, 0xFFFF)
            u.mem_write(0x1100, struct.pack("<d", value))
            u.emu_start(0x1000, 0x1006)
            top = (u.reg_read(X.UC_X86_REG_FPSW) >> 11) & 7
            self.assertEqual(tuple(u.reg_read(getattr(X, "UC_X86_REG_FP%d" % top))), double_to_x87(value), value)


class IntervalCompatibility(unittest.TestCase):
    def setUp(self):
        self.state = dict(ebp=0x100, pc=0x401000, fp_top=0, fp_tags=0xFFFF, fp=[], fp_control=0x27F,
                          xmm=[0] * 8, df=0, mxcsr=0x1F80, eflags=0x202, pending_flag_slots=[])

    def test_identical_states_are_compatible(self):
        self.assertTrue(compatible(self.state, dict(self.state)))

    def test_arithmetic_flags_and_sticky_bits_are_not_compared(self):
        self.assertTrue(compatible(dict(self.state, eflags=0x246, mxcsr=0x1FA0), self.state))

    def test_what_execution_depends_on_is_compared(self):
        for change in (dict(ebp=0x104), dict(pc=0x401004), dict(fp_top=7), dict(fp=[(1 << 63, 0x3FFF)]),
                       dict(fp_control=0x37F), dict(xmm=[1] + [0] * 7), dict(df=1), dict(mxcsr=0x3F80),
                       dict(pending_flag_slots=[0x1000])):
            self.assertFalse(compatible(dict(self.state, **change), self.state), change)


if __name__ == "__main__":
    unittest.main()
