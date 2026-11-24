"""Replay a native recording against the original x86 code (roadmap decision D1).

The native run writes a record each time control crosses between original game
code and project code (see runtime/guest/record_fixture.h), and a snapshot of all
guest memory at intervals. This module runs the original machine code in Unicorn
between those records, checks the register state at every crossing, applies what
the project code did, and compares all of guest memory at each snapshot. It
contains no model of any Windows function.

One interval runs from snapshot K to snapshot K+1. An interval can start in two
ways:

  seeded   from the native snapshot alone. The native build does not expose the
           architectural EBP, the arithmetic flags or sticky floating-point
           status bits, so those start as a guess (EBP) or a default.
  chained  from the exact reference state the previous interval ended in.

Seeded intervals are independent and can run in parallel. check.py accepts a
seeded result only when the previous interval ended in a state compatible with
the seed (see `compatible`), and reruns the interval chained otherwise.

x87 exception flags (owner decision of 2026-11-14). The translator does not model
the sticky exception byte of the x87 status word: `fnstsw ax` yields zero in AL.
The reference is brought to the same model at the read: after the original runs
`fnstsw ax` followed by `test ah, imm8` or `sahf`, AL is cleared. Straight-line instructions that
neither read nor write any part of EAX may come between (the compiler schedules unrelated moves
there: isactwin 0x30021627). Any other read
of the status word by original code (`fnstsw ax` followed by something else,
`fnstsw m16`, `fnstenv`, `fnsave`) while an exception bit is set is a mismatch,
because there the game could see what the translation does not compute.
"""
import json
import resource
import struct
from pathlib import Path
from zlib import crc32

REC_IN, REC_OUT, REC_SNAPSHOT, REC_STEP = 1, 2, 3, 4
TOKEN_SPACE = 0xFC000000  # import and host-object tokens, and sound DLL import tokens, start here
WHY_TOKEN, WHY_CALLBACK_RETURN, WHY_RDTSC, WHY_CPUID, WHY_STOP = range(5)
HOW_RETURN, HOW_CALL, HOW_STOP, HOW_RESUME, HOW_JUMP, HOW_SWITCH = range(6)
WHY_NAMES = ("token", "callback_return", "rdtsc", "cpuid", "stop")
REGISTER_NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
COMPARED = (0, 1, 2, 3, 4, 6, 7)  # native EBP is a bridge value, not the architectural register
PAGE = 4096
GDT = 0x03000000
SNAPSHOT_RECORD_BYTES = 4 + 14 * 4 + 64 + 128


class Mismatch(Exception):
    """The original code and the native run disagree."""

    def __init__(self, message, **details):
        super().__init__(message)
        self.details = dict(message=message, **details)


def double_to_x87(value):
    """IEEE double -> (mantissa, sign and exponent) as Unicorn stores an x87 register."""
    bits = struct.unpack("<Q", struct.pack("<d", value))[0]
    sign, exponent, fraction = bits >> 63, (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1)
    if exponent == 0 and fraction == 0:
        return 0, sign << 15
    if exponent == 0x7FF:
        return (1 << 63) | (fraction << 11), 0x7FFF | (sign << 15)
    if exponent == 0:  # subnormal: normalise into the explicit integer bit
        shift = 53 - fraction.bit_length()
        return ((fraction << (shift + 11)) & ((1 << 64) - 1)), (16383 - 1022 - shift) | (sign << 15)
    return (1 << 63) | (fraction << 11), (exponent - 1023 + 16383) | (sign << 15)


class Recording:
    """Reader for one recording directory."""

    IN_BODY = struct.Struct("<22I")        # why, address, 8 registers, df, control, top, 8 stack words, page count
    OUT_BODY = struct.Struct("<14I")       # how, target, 8 registers, df, control, top, fp_changed
    SNAPSHOT_BODY = struct.Struct("<14I")  # number, resume, 8 registers, df, control, top, thread block
    STEP_BODY = struct.Struct("<11I")      # address, 8 registers, df, top

    def __init__(self, directory):
        self.directory = Path(directory)
        self.meta = json.loads((self.directory / "meta.json").read_text())
        index = (self.directory / "snapshots.idx").read_bytes()
        self.offsets = list(struct.unpack("<%dQ" % (len(index) // 8), index))
        self.stream = open(self.directory / "events.bin", "rb")
        self.index = 0

    def close(self):
        self.stream.close()

    @property
    def complete(self):
        """True when the native run ended at a guard stop and wrote its final snapshot."""
        if len(self.offsets) < 2:
            return False
        position = self.stream.tell()
        try:
            return self.start_of(len(self.offsets) - 1)["resume"] == 0
        finally:
            self.stream.seek(position)

    @property
    def intervals(self):
        """Intervals to replay. A run that died before its final snapshot has one more:
        the unfinished tail after the last snapshot."""
        return len(self.offsets) - 1 + (0 if self.complete else 1)

    def _read(self, size):
        data = self.stream.read(size)
        if len(data) != size:
            raise EOFError("recording ends inside a record")
        return data

    def _u32(self):
        return struct.unpack("<I", self._read(4))[0]

    def _snapshot_body(self):
        body = self.SNAPSHOT_BODY.unpack(self._read(56))
        return dict(kind=REC_SNAPSHOT, snapshot=body[0], resume=body[1], registers=body[2:10], df=body[10],
                    control=body[11], top=body[12], fs=body[13], fp=struct.unpack("<8d", self._read(64)),
                    xmm=self._read(128), index=self.index)

    def start_of(self, number):
        """Position the reader at the first record of interval `number`; return that snapshot's state."""
        self.stream.seek(self.offsets[number] - SNAPSHOT_RECORD_BYTES)
        if self._u32() != REC_SNAPSHOT:
            raise ValueError("snapshot index does not point at a snapshot record")
        state = self._snapshot_body()
        if state["snapshot"] != number:
            raise ValueError("snapshot index is out of step with events.bin")
        return state

    def next(self):
        head = self.stream.read(4)
        if not head:
            return None
        if len(head) != 4:
            raise EOFError("recording ends inside a record")
        kind = head[0] | head[1] << 8 | head[2] << 16 | head[3] << 24
        self.index += 1
        if kind == REC_IN:
            body = self.IN_BODY.unpack(self._read(88))
            pages = struct.unpack("<%dI" % (2 * body[21]), self._read(8 * body[21])) if body[21] else ()
            return dict(kind=kind, why=body[0], address=body[1], index=self.index, registers=body[2:10],
                        df=body[10], control=body[11], top=body[12], stack=body[13:21], pages=pages)
        if kind == REC_OUT:
            body = self.OUT_BODY.unpack(self._read(56))
            record = dict(kind=kind, how=body[0], target=body[1], index=self.index, registers=body[2:10],
                          df=body[10], control=body[11], top=body[12])
            record["fp"] = struct.unpack("<8d", self._read(64)) if body[13] else None
            record["xmm"] = self._read(128) if self._u32() else None
            commits = self._u32()
            record["commits"] = struct.unpack("<%dI" % (2 * commits), self._read(8 * commits)) if commits else ()
            runs = []
            for _ in range(self._u32()):
                address, length = struct.unpack("<2I", self._read(8))
                runs.append((address, self._read(length)))
            record["runs"] = runs
            if record["how"] == HOW_SWITCH:
                record["fs"], record["thread"] = struct.unpack("<2I", self._read(8))
            return record
        if kind == REC_SNAPSHOT:
            return self._snapshot_body()
        if kind == REC_STEP:
            body = self.STEP_BODY.unpack(self._read(44))
            return dict(kind=kind, address=body[0], registers=body[1:9], df=body[9], top=body[10], index=self.index)
        raise ValueError("unknown record kind %d at record %d" % (kind, self.index))

    def snapshot(self, number):
        """Return (fixed, [(address, size, permissions, bytes)]). The first `fixed` ranges are the
        executable image, stack and heap; the rest are pages the game committed itself."""
        data = (self.directory / ("snapshot-%06d.bin" % number)).read_bytes()
        count, fixed = struct.unpack_from("<2I", data, 0)
        table = [struct.unpack_from("<3I", data, 8 + 12 * i) for i in range(count)]
        buffers = [bytearray(size) for _, size, _ in table]
        cursor = 8 + 12 * count
        owner = 0
        while True:
            address, length = struct.unpack_from("<2I", data, cursor)
            cursor += 8
            if address == 0xFFFFFFFF:
                break
            # Pages are written range by range, in table order.
            while not (table[owner][0] <= address < table[owner][0] + table[owner][1]):
                owner += 1
            offset = address - table[owner][0]
            buffers[owner][offset:offset + length] = data[cursor:cursor + length]
            cursor += length
        return fixed, [(address, size, permissions, bytes(buffers[i])) for i, (address, size, permissions) in enumerate(table)]


def write_fs(u, base):
    """Point FS at the thread block `base`: rewrite its descriptor and reload the selector."""
    from unicorn import UC_PROT_READ, UC_PROT_WRITE
    from unicorn import x86_const as X
    descriptor = struct.pack("<HHBBBB", (PAGE - 1) & 0xFFFF, base & 0xFFFF, (base >> 16) & 255, 0x93,
                             ((PAGE - 1) >> 16) & 15 | (4 << 4), (base >> 24) & 255)
    u.mem_protect(GDT, PAGE, UC_PROT_READ | UC_PROT_WRITE)
    u.mem_write(GDT + 0x18, descriptor)
    u.mem_protect(GDT, PAGE, UC_PROT_READ)
    u.reg_write(X.UC_X86_REG_FS, 0x18)


def build_emulator(meta, fixed, ranges):
    """An x86 machine holding the snapshot's memory, set up the way the existing reference is."""
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_PROT_READ, UC_PROT_WRITE
    from unicorn import x86_const as X
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(X.UC_CPU_X86_QEMU32)
    # Windows enables SSE for the process; Unicorn does not by default.
    u.reg_write(X.UC_X86_REG_CR4, u.reg_read(X.UC_X86_REG_CR4) | 0x600)
    u.reg_write(X.UC_X86_REG_CR0, (u.reg_read(X.UC_X86_REG_CR0) & ~0xC) | 2)
    commit_pages = set()
    for number, (address, size, permissions, data) in enumerate(ranges):
        if number < fixed:
            u.mem_map(address, size, permissions)
            u.mem_write(address, data)
        else:
            base, end = address & ~(PAGE - 1), (address + size + PAGE - 1) & ~(PAGE - 1)
            for page in range(base, end, PAGE):
                if page not in commit_pages:
                    u.mem_map(page, PAGE, UC_PROT_READ | UC_PROT_WRITE)
                    commit_pages.add(page)
            u.mem_write(address, data)

    # FS addresses the thread block through a real segment descriptor; this table is not guest state.
    def descriptor(base, limit, access, flags):
        return struct.pack("<HHBBBB", limit & 0xFFFF, base & 0xFFFF, (base >> 16) & 255, access,
                           ((limit >> 16) & 15) | (flags << 4), (base >> 24) & 255)

    u.mem_map(GDT, PAGE)
    u.mem_write(GDT, bytes(8) + descriptor(0, 0xFFFFF, 0x9B, 0xC) + descriptor(0, 0xFFFFF, 0x93, 0xC) +
                descriptor(meta["tib"], PAGE - 1, 0x93, 4))
    u.reg_write(X.UC_X86_REG_GDTR, (0, GDT, 31, 0))
    for segment in (X.UC_X86_REG_DS, X.UC_X86_REG_ES, X.UC_X86_REG_SS):
        u.reg_write(segment, 0x10)
    u.reg_write(X.UC_X86_REG_FS, 0x18)
    u.mem_protect(GDT, PAGE, UC_PROT_READ)
    return u, commit_pages


_AH_DECODER = None


def _ah_only(code, after, base):
    """Whether the first instruction from `after` that reads or writes any part of EAX is
    `sahf` or `test ah, imm8`, reached through straight-line code (no jump, call, return or
    interrupt before it, at most 16 instructions): then AL, where `fnstsw ax` puts the
    exception flags, is never seen. A memory operand addressed through EAX counts as a read."""
    global _AH_DECODER
    import capstone
    from capstone import x86_const as X
    if _AH_DECODER is None:
        _AH_DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        _AH_DECODER.detail = True
    eax = {X.X86_REG_EAX, X.X86_REG_AX, X.X86_REG_AL, X.X86_REG_AH}
    ends = (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET, capstone.CS_GRP_INT,
            capstone.CS_GRP_IRET)
    for count, instruction in enumerate(_AH_DECODER.disasm(bytes(code[after:after + 96]), base + after)):
        raw = bytes(instruction.bytes)
        if raw[:1] == b"\x9e" or raw[:2] == b"\xf6\xc4":  # sahf / test ah, imm8
            return True
        if count >= 15 or any(instruction.group(g) for g in ends):
            return False
        read, written = instruction.regs_access()
        if eax & (set(read) | set(written)):
            return False
    return False


def status_word_sites(code, base):
    """Find x87 status-word reads in the bytes of an executable range.

    Returns (normalised, guarded): addresses just after an `fnstsw ax` whose first following
    instruction that touches EAX is `test ah, imm8` or `sahf`, with only straight-line
    instructions before it (_ah_only), and addresses of every other status-word read. This is a
    byte search, so some addresses are not instructions; hooks at those never fire,
    because Unicorn calls a code hook only where an instruction starts.
    """
    normalised, guarded = [], []
    position = code.find(b"\xdf\xe0")
    while position >= 0:
        if _ah_only(code, position + 2, base):
            normalised.append(base + position + 2)
        else:
            guarded.append(base + position)
        position = code.find(b"\xdf\xe0", position + 2)
    for first, fields in ((0xD9, (6,)), (0xDD, (6, 7))):  # fnstenv m / fnsave m, fnstsw m16
        position = code.find(bytes([first]))
        while position >= 0 and position + 1 < len(code):
            modrm = code[position + 1]
            if modrm < 0xC0 and (modrm >> 3) & 7 in fields:
                guarded.append(base + position)
            position = code.find(bytes([first]), position + 1)
    return normalised, guarded


def compatible(ended, seeded):
    """True when an interval that started from `seeded` computed exactly what it would have
    computed starting from `ended`, the state the previous interval really finished in.

    Compared exactly: EBP, the resume address, the x87 stack (depth, tags, values, control
    word), the XMM registers, the direction flag and the MXCSR control bits.
    Not compared: the six arithmetic flags, the x87 condition codes and the sticky
    floating-point exception bits. Intervals start where an imported function returns; the
    Windows calling convention leaves the first two undefined there, and a chained run
    carries all of them when exactness is wanted.
    """
    if ended["pending_flag_slots"]:
        return False
    return (ended["ebp"] == seeded["ebp"] and ended["pc"] == seeded["pc"] and
            ended["fp_top"] == seeded["fp_top"] and ended["fp_tags"] == seeded["fp_tags"] and
            ended["fp"] == seeded["fp"] and ended["fp_control"] == seeded["fp_control"] and
            ended["xmm"] == seeded["xmm"] and ended["df"] == seeded["df"] and
            (ended["mxcsr"] & 0xFFC0) == (seeded["mxcsr"] & 0xFFC0))


class Replay:
    def __init__(self, recording):
        from unicorn import x86_const as X
        self.recording = recording
        self.meta = recording.meta
        self.X = X
        self.ids = [getattr(X, "UC_X86_REG_" + name.upper()) for name in REGISTER_NAMES]
        self.in_ids = [*self.ids, X.UC_X86_REG_EFLAGS, X.UC_X86_REG_FPSW]
        self.fp_ids = [getattr(X, "UC_X86_REG_FP%d" % i) for i in range(8)]
        self.xmm_ids = [getattr(X, "UC_X86_REG_XMM%d" % i) for i in range(8)]
        self.image = (self.meta["image_base"], self.meta["image_base"] + self.meta["image_size"])
        self.cpuid_sites = set(self.meta["cpuid_sites"])
        self.flag_slots = set()
        self.last_commits = None
        self.stop_addresses = set()
        self.fetch = self.hit = self.status_read = None
        self.status_cleared = 0  # times a nonzero exception byte was cleared after `fnstsw ax`
        self.blocks = self.crossings = self.ebp_equal = self.records = self.steps = 0
        self.pages_checked = self.pages_unverifiable = 0
        self.segment = 0  # guest segments completed in this interval; the native side counts the same way

    # --- set-up ----------------------------------------------------------
    def load(self, number):
        """Build the machine from snapshot `number` and seed it from the native state."""
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_FETCH_PROT, UC_HOOK_BLOCK
        X = self.X
        state = self.recording.start_of(number)
        fixed, ranges = self.recording.snapshot(number)
        self.u, self.commit_pages = build_emulator(dict(self.meta, tib=state["fs"]), fixed, ranges)
        for address in self.meta["pushfd_sites"]:
            self.u.hook_add(UC_HOOK_CODE, self._pushfd, begin=address, end=address)
        for address, size, permissions, data in ranges[:fixed]:
            # Every translated image (the game and, in sound builds, its DLLs) shares the
            # translator's status-word model.
            if permissions & 4:
                normalised, guarded = status_word_sites(data, address)
                for site in normalised:
                    self.u.hook_add(UC_HOOK_CODE, self._after_fnstsw, begin=site, end=site)
                for site in guarded:
                    self.u.hook_add(UC_HOOK_CODE, self._status_read, begin=site, end=site)
        self.u.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_FETCH_PROT, self._fetch)
        self.u.hook_add(UC_HOOK_BLOCK, self._block)
        self.u.reg_write_batch(list(zip(self.ids, state["registers"])))
        # Only the run's own start has known flags; a window (roadmap D11) starts, like every
        # other interval, where an imported function returns and the flags are undefined.
        flags = self.meta["initial_flags"] if number == 0 and not (self.meta.get("window_from") or self.meta.get("window_from_present")) else 0x202
        self.u.reg_write(X.UC_X86_REG_EFLAGS, (flags & ~0x400) | (state["df"] << 10))
        self.u.reg_write(X.UC_X86_REG_FPCW, state["control"])
        self.u.reg_write(X.UC_X86_REG_MXCSR, 0x1F80)
        self._write_fp(state["top"], state["fp"], 0)
        for k in range(8):
            self.u.reg_write(self.xmm_ids[k], int.from_bytes(state["xmm"][16 * k:16 * k + 16], "little"))
        self.pc = state["resume"]
        return self.capture()

    def adopt(self, ended):
        """Replace the seeded CPU state with the exact state the previous interval ended in."""
        X = self.X
        self.u.reg_write(self.ids[5], ended["ebp"])
        self.u.reg_write(X.UC_X86_REG_EFLAGS, ended["eflags"])
        self.u.reg_write(X.UC_X86_REG_FPSW, ended["fp_status"])
        self.u.reg_write(X.UC_X86_REG_FPCW, ended["fp_control"])
        self.u.reg_write(X.UC_X86_REG_FPTAG, ended["fp_tags"])
        for k in range(8):
            self.u.reg_write(self.fp_ids[k], tuple(ended["fp_raw"][k]))
            self.u.reg_write(self.xmm_ids[k], ended["xmm"][k])
        self.u.reg_write(X.UC_X86_REG_MXCSR, ended["mxcsr"])
        self.flag_slots = set(ended["pending_flag_slots"])
        self.pc = ended["pc"]

    def _write_fp(self, top, values, status):
        """Load the x87 stack from the native model: `top` and eight doubles by physical slot."""
        X = self.X
        top &= 7
        self.u.reg_write(X.UC_X86_REG_FPSW, (status & ~0x3800) | (top << 11))
        tags = 0
        for physical in range(8):
            if top != 0 and physical >= top:
                self.u.reg_write(self.fp_ids[physical], double_to_x87(values[physical]))
            else:
                tags |= 3 << (2 * physical)
        self.u.reg_write(X.UC_X86_REG_FPTAG, tags)

    def capture(self):
        """The CPU state that matters when an interval starts."""
        X = self.X
        status = self.u.reg_read(X.UC_X86_REG_FPSW)
        tags = self.u.reg_read(X.UC_X86_REG_FPTAG)
        raw = [tuple(self.u.reg_read(r)) for r in self.fp_ids]
        eflags = self.u.reg_read(X.UC_X86_REG_EFLAGS)
        return dict(ebp=self.u.reg_read(self.ids[5]), pc=self.pc, eflags=eflags, df=(eflags >> 10) & 1,
                    fp_status=status, fp_top=(status >> 11) & 7, fp_tags=tags,
                    fp_control=self.u.reg_read(X.UC_X86_REG_FPCW), fp_raw=raw,
                    fp=[raw[k] for k in range(8) if ((tags >> (2 * k)) & 3) != 3],
                    xmm=[self.u.reg_read(r) for r in self.xmm_ids], mxcsr=self.u.reg_read(X.UC_X86_REG_MXCSR),
                    pending_flag_slots=sorted(self.flag_slots))

    # --- hooks -----------------------------------------------------------
    def _block(self, uc, address, size, user):
        self.blocks += 1

    def _fetch(self, uc, access, address, size, value, user):
        self.fetch = address
        return False

    def _pushfd(self, uc, address, size, user):
        # Bit 4 (auxiliary carry) of a pushed flags word is undefined after many instructions.
        self.flag_slots.add((uc.reg_read(self.ids[4]) - 4) & 0xFFFFFFFF)

    def _after_fnstsw(self, uc, address, size, user):
        # The translator's `fnstsw ax` gives AL = 0 (see the module docstring).
        eax = uc.reg_read(self.ids[0])
        if eax & 0xFF:
            uc.reg_write(self.ids[0], eax & ~0xFF)
            self.status_cleared += 1

    def _status_read(self, uc, address, size, user):
        status = uc.reg_read(self.X.UC_X86_REG_FPSW)
        if status & 0xFF:
            self.status_read = dict(instruction=hex(address), disassembly=self.disassemble(address),
                                    status_word=hex(status))
            uc.emu_stop()

    def _check_status_read(self, record):
        if self.status_read is not None:
            raise Mismatch("original code reads x87 exception flags the translation does not model",
                           record=record["index"], **self.status_read)

    def _stop(self, uc, address, size, user):
        if address in self.stop_addresses:
            self.hit = address
            uc.emu_stop()

    def describe(self):
        values = self.u.reg_read_batch(self.ids)
        return dict(pc=hex(self.pc), registers={n: hex(v) for n, v in zip(REGISTER_NAMES, values)})

    # --- one guest segment -------------------------------------------------
    def run_guest(self, expected):
        """Run original code from self.pc until it leaves guest code; return the address reached."""
        from unicorn import UcError, UC_HOOK_CODE
        self.fetch = self.hit = self.status_read = None
        why, address = expected["why"], expected["address"]
        # A crossing expected at an address in guest code (a stop, a hooked instruction, an
        # unadmitted function, a sound DLL function the runtime answers) is watched for this
        # segment only. Tokens (0xFC000000 and up) are unmapped and end the run by themselves.
        if 0 < address < TOKEN_SPACE:
            self.stop_addresses = {address}
        elif why == WHY_CPUID and not address:
            self.stop_addresses = set(self.cpuid_sites)
        else:
            self.stop_addresses = set()
        hooks = [self.u.hook_add(UC_HOOK_CODE, self._stop, begin=a, end=a) for a in self.stop_addresses]
        for a in self.stop_addresses:
            # A block translated before this hook existed would run through the address unnoticed.
            self.u.ctl_remove_cache(a, a + 1)
        try:
            self.u.emu_start(self.pc, 0xFFFFFFFF)
        except UcError as error:
            if self.fetch is None:
                raise Mismatch("original code faulted", error=str(error), record=expected["index"], **self.describe())
        finally:
            for hook in hooks:
                self.u.hook_del(hook)
        self._check_status_read(expected)
        if self.hit is not None:
            return self.hit
        if self.fetch is not None:
            return self.fetch
        raise Mismatch("original code stopped without leaving guest code", record=expected["index"], **self.describe())

    # --- one guest segment with a step record before every instruction ------
    def _traced(self, uc, address, size, user):
        step = self.next_step
        if step is None or step["address"] != address:
            if address == self.last_hook:
                return  # a repeated string instruction re-enters the same address
            self.last_hook = address
            if step is None:
                # Steps are used up: the crossing may be at this instruction (a guard stop, RDTSC, CPUID).
                following = self.after_steps
                if following is not None and following["kind"] == REC_IN and following["address"] == address:
                    self.hit = address
                    uc.emu_stop()
                    return
            # The translator folds some instruction groups (a switch through a jump table, for
            # example) into one statement, so a few original instructions have no step record.
            self.unstepped += 1
            if self.unstepped > 64:
                self.trace_failure = dict(kind="control flow", after=self.last_step, original=address,
                                          native=None if step is None else step["address"])
                uc.emu_stop()
            return
        self.unstepped = 0
        state = uc.reg_read_batch(self.in_ids)
        native = step["registers"]
        different = [REGISTER_NAMES[i] for i in COMPARED if state[i] != native[i]]
        if ((state[8] >> 10) & 1) != step["df"]:
            different.append("df")
        if ((state[9] >> 11) & 7) != step["top"] & 7:
            different.append("x87 depth")
        if different:
            self.trace_failure = dict(kind="state", after=self.last_step, at=address, differs=different,
                                      native={REGISTER_NAMES[i]: hex(native[i]) for i in COMPARED},
                                      original={REGISTER_NAMES[i]: hex(state[i]) for i in COMPARED})
            uc.emu_stop()
            return
        self.steps += 1
        self.last_step = self.last_hook = address
        following = self.recording.next()
        if following is not None and following["kind"] == REC_STEP:
            self.next_step = following
            return
        self.next_step = None
        self.after_steps = following
        # The crossing may be this very instruction: a guard stop, RDTSC or CPUID.
        if following is not None and following["kind"] == REC_IN:
            if following["address"] == address or (following["why"] == WHY_CPUID and not following["address"] and address in self.cpuid_sites):
                self.hit = address
                uc.emu_stop()

    def run_traced(self, first_step):
        """Like run_guest, but compare the state before every instruction with the native step
        records. Returns (address reached, the IN record that ends the segment)."""
        from unicorn import UcError, UC_HOOK_CODE
        self.fetch = self.hit = self.status_read = None
        self.next_step, self.after_steps, self.trace_failure = first_step, None, None
        self.last_step = self.last_hook = None
        self.unstepped = 0
        hook = self.u.hook_add(UC_HOOK_CODE, self._traced, begin=self.image[0], end=self.image[1] - 1)
        # Unicorn compiles hook calls into translated blocks: blocks translated before the hook
        # existed would run without it.
        self.u.ctl_flush_tb()
        error_text = None
        try:
            self.u.emu_start(self.pc, 0xFFFFFFFF)
        except UcError as error:
            error_text = str(error)
        finally:
            self.u.hook_del(hook)
        self._check_status_read(first_step)
        if self.trace_failure is not None:
            failure = self.trace_failure
            culprit = failure["after"]
            raise Mismatch("original and native state differ after one instruction" if failure["kind"] == "state"
                           else "original and native code took different paths after one instruction",
                           instruction=None if culprit is None else hex(culprit),
                           disassembly=None if culprit is None else self.disassemble(culprit),
                           **{k: (hex(v) if isinstance(v, int) else v) for k, v in failure.items() if k not in ("kind", "after")},
                           record=first_step["index"])
        record = self.after_steps
        if record is None or record["kind"] != REC_IN:
            raise Mismatch("native step records end without a crossing", record=first_step["index"], **self.describe())
        if self.hit is not None:
            return self.hit, record
        if self.fetch is not None:
            return self.fetch, record
        raise Mismatch("original code stopped without leaving guest code", error=error_text,
                       record=record["index"], **self.describe())

    def disassemble(self, address):
        import capstone
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        for instruction in decoder.disasm(bytes(self.u.mem_read(address, 16)), address):
            return "%s %s" % (instruction.mnemonic, instruction.op_str)
        return "?"

    def check_in(self, record, arrived):
        why = record["why"]
        if why == WHY_CPUID and not record["address"]:
            if arrived not in self.cpuid_sites:
                raise Mismatch("native ran cpuid; original reached %#x" % arrived, record=record["index"], **self.describe())
        elif arrived != record["address"]:
            raise Mismatch("control left guest code at a different address", native=hex(record["address"]),
                           original=hex(arrived), why=WHY_NAMES[why], record=record["index"], **self.describe())
        state = self.u.reg_read_batch(self.in_ids)
        native = record["registers"]
        self.crossings += 1
        if state[5] == native[5]:
            self.ebp_equal += 1
        if (state[0] != native[0] or state[1] != native[1] or state[2] != native[2] or state[3] != native[3] or
                state[4] != native[4] or state[6] != native[6] or state[7] != native[7]):
            raise Mismatch("registers differ entering host code",
                           registers=[REGISTER_NAMES[i] for i in COMPARED if state[i] != native[i]],
                           why=WHY_NAMES[why], address=hex(arrived),
                           native={REGISTER_NAMES[i]: hex(native[i]) for i in COMPARED},
                           original={REGISTER_NAMES[i]: hex(state[i]) for i in COMPARED}, record=record["index"])
        if ((state[8] >> 10) & 1) != record["df"]:
            raise Mismatch("direction flag differs entering host code", address=hex(arrived), record=record["index"])
        if ((state[9] >> 11) & 7) != record["top"] & 7:
            raise Mismatch("x87 stack depth differs entering host code", native=record["top"],
                           original=(state[9] >> 11) & 7, address=hex(arrived), record=record["index"])
        stack_pointer = state[4]
        try:
            words = struct.unpack("<8I", bytes(self.u.mem_read(stack_pointer, 32)))
        except Exception:
            words = []
            for i in range(8):
                try:
                    words.append(struct.unpack("<I", bytes(self.u.mem_read(stack_pointer + 4 * i, 4)))[0])
                except Exception:
                    words.append(0)
            words = tuple(words)
        if words != record["stack"]:
            masked = [(a ^ b) & ~(0x10 if (stack_pointer + 4 * i) in self.flag_slots else 0)
                      for i, (a, b) in enumerate(zip(words, record["stack"]))]
            if any(masked):
                raise Mismatch("stack words differ entering host code", address=hex(arrived),
                               native=[hex(w) for w in record["stack"]], original=[hex(w) for w in words],
                               record=record["index"])
        # Every page the game code wrote since the last crossing must hold the same bytes.
        pages = record["pages"]
        for k in range(0, len(pages), 2):
            page = pages[k]
            try:
                actual = crc32(bytes(self.u.mem_read(page, PAGE)))
            except Exception:
                raise Mismatch("native game code wrote a page the original run has not mapped", page=hex(page),
                               address=hex(arrived), record=record["index"])
            self.pages_checked += 1
            if actual != pages[k + 1]:
                if any(page <= slot < page + PAGE for slot in self.flag_slots):
                    self.pages_unverifiable += 1  # holds a pushed flags word whose AF bit is undefined
                    continue
                raise Mismatch("guest memory written by game code differs at a crossing", page=hex(page),
                               why=WHY_NAMES[why], address=hex(arrived), record=record["index"])
        self.entry_state = state

    def apply_out(self, record, arrived):
        from unicorn import UC_PROT_READ, UC_PROT_WRITE
        X = self.X
        commits = record["commits"]
        pages = None
        if commits != self.last_commits:
            pages = set()
            for k in range(0, len(commits), 2):
                address, size = commits[k], commits[k + 1]
                pages.update(range(address & ~(PAGE - 1), (address + size + PAGE - 1) & ~(PAGE - 1), PAGE))
            for page in sorted(pages - self.commit_pages):
                self.u.mem_map(page, PAGE, UC_PROT_READ | UC_PROT_WRITE)
        for address, data in record["runs"]:
            self.u.mem_write(address, data)
            if self.flag_slots:
                for slot in [s for s in self.flag_slots if address - 3 <= s < address + len(data)]:
                    self.flag_slots.discard(slot)
        if pages is not None:
            # Decommitted pages go last: the host zeroes them before giving them up.
            for page in sorted(self.commit_pages - pages):
                self.u.mem_unmap(page, PAGE)
            self.commit_pages = pages
            self.last_commits = commits
        ours = self.entry_state
        native = record["registers"]
        # A called function may change EAX, ECX, EDX and the stack pointer. A hooked
        # instruction (CPUID, RDTSC) may change the four data registers but not the stack.
        how = record["how"]
        if how in (HOW_JUMP, HOW_SWITCH):
            # longjmp, or another guest thread taking its turn: every general register comes
            # from the native run.
            ids, values = list(self.ids), list(native)
            if how == HOW_SWITCH:
                write_fs(self.u, record["fs"])
        elif how == HOW_RESUME:
            if ours[4] != native[4] or ours[6] != native[6] or ours[7] != native[7]:
                raise Mismatch("hooked instruction changed a preserved register", record=record["index"],
                               native={REGISTER_NAMES[i]: hex(native[i]) for i in COMPARED},
                               original={REGISTER_NAMES[i]: hex(ours[i]) for i in COMPARED})
            ids = [self.ids[0], self.ids[1], self.ids[2], self.ids[3]]
            values = [native[0], native[1], native[2], native[3]]
        else:
            if ours[3] != native[3] or ours[6] != native[6] or ours[7] != native[7]:
                raise Mismatch("host code changed a preserved register", record=record["index"],
                               native={REGISTER_NAMES[i]: hex(native[i]) for i in COMPARED},
                               original={REGISTER_NAMES[i]: hex(ours[i]) for i in COMPARED})
            ids = [self.ids[0], self.ids[1], self.ids[2], self.ids[4]]
            values = [native[0], native[1], native[2], native[4]]
        ids += [X.UC_X86_REG_EFLAGS, X.UC_X86_REG_FPCW]
        values += [(ours[8] & ~0x400) | (record["df"] << 10), record["control"]]
        self.u.reg_write_batch(list(zip(ids, values)))
        if record["fp"] is not None:
            self._write_fp(record["top"], record["fp"], ours[9])
        if record["xmm"] is not None:
            for k in range(8):
                self.u.reg_write(self.xmm_ids[k], int.from_bytes(record["xmm"][16 * k:16 * k + 16], "little"))
        if how in (HOW_RETURN, HOW_CALL, HOW_JUMP, HOW_SWITCH):
            self.pc = record["target"]
        elif how == HOW_RESUME:
            self.pc = arrived + 2  # RDTSC and CPUID are two-byte instructions
        self.segment += 1
        return how != HOW_STOP

    # --- interval end ------------------------------------------------------
    def compare_snapshot(self, record):
        """All guest memory, and the floating-point state the native build does expose."""
        number = record["snapshot"]
        fixed, ranges = self.recording.snapshot(number)
        differences = []
        for address, size, permissions, expected in ranges:
            try:
                actual = bytes(self.u.mem_read(address, size))
            except Exception:
                differences.append(dict(range=hex(address), problem="not mapped in the original run"))
                continue
            if actual == expected:
                continue
            first = None
            count = 0
            for offset in range(0, size, PAGE):
                if actual[offset:offset + PAGE] == expected[offset:offset + PAGE]:
                    continue
                for inner in range(offset, min(offset + PAGE, size)):
                    if actual[inner] == expected[inner]:
                        continue
                    if (address + inner) in self.flag_slots and (actual[inner] ^ expected[inner]) == 0x10:
                        continue
                    count += 1
                    if first is None:
                        first = address + inner
            if count:
                differences.append(dict(range=hex(address), first=hex(first), bytes=count,
                                        native=expected[first - address:first - address + 16].hex(),
                                        original=actual[first - address:first - address + 16].hex()))
        if differences:
            raise Mismatch("guest memory differs at snapshot %d" % number, differences=differences[:8],
                           record=record["index"])
        if record["resume"]:
            # An interval boundary: the x87 stack and XMM registers must agree with the native model.
            ended = self.capture()
            top = record["top"] & 7
            expected_fp = [double_to_x87(record["fp"][k]) for k in range(8) if top != 0 and k >= top]
            if ended["fp_top"] != top or ended["fp"] != expected_fp:
                raise Mismatch("x87 stack differs at snapshot %d" % number, native_top=top,
                               original_top=ended["fp_top"], native=[repr(v) for v in expected_fp],
                               original=[repr(v) for v in ended["fp"]], record=record["index"])
            native_xmm = [int.from_bytes(record["xmm"][16 * k:16 * k + 16], "little") for k in range(8)]
            if ended["xmm"] != native_xmm:
                raise Mismatch("XMM registers differ at snapshot %d" % number,
                               registers=[k for k in range(8) if ended["xmm"][k] != native_xmm[k]],
                               record=record["index"])

    def run_interval(self, number, ended=None):
        """Replay interval `number`. With `ended`, start from that exact state (chained);
        otherwise from the native snapshot alone (seeded). Returns a result dictionary."""
        import time
        began = time.perf_counter()
        seeded = self.load(number)
        if ended is not None:
            self.adopt(ended)
        loaded = time.perf_counter() - began
        guest = 0.0
        final = None
        while True:
            record = self.recording.next()
            if record is None:
                raise Mismatch("recording ended without a stop record")
            self.records += 1
            if record["kind"] == REC_SNAPSHOT:
                self.compare_snapshot(record)
                break
            started = time.perf_counter()
            if record["kind"] == REC_STEP:
                arrived, record = self.run_traced(record)
            elif record["kind"] == REC_IN:
                arrived = self.run_guest(record)
            else:
                raise ValueError("expected an IN record at %d" % record["index"])
            guest += time.perf_counter() - started
            self.check_in(record, arrived)
            out = self.recording.next()
            self.records += 1
            if out is None or out["kind"] != REC_OUT:
                raise ValueError("expected an OUT record after record %d" % record["index"])
            if not self.apply_out(out, arrived):
                final = dict(address=hex(record["address"]), reason=out["target"])
        return dict(interval=number, chained=ended is not None, seeded=seeded, ended=self.capture(), stop=final,
                    records=self.records, crossings=self.crossings, crossings_with_equal_ebp=self.ebp_equal,
                    blocks=self.blocks, steps=self.steps, status_cleared=self.status_cleared, pages_checked=self.pages_checked,
                    pages_unverifiable=self.pages_unverifiable, seconds=round(time.perf_counter() - began, 3),
                    load_seconds=round(loaded, 3), guest_seconds=round(guest, 3),
                    peak_memory_mb=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)


def replay_interval(directory, number, ended=None):
    """Worker entry point: replay one interval and report; a disagreement is a result, not an exception."""
    recording = Recording(directory)
    replay = Replay(recording)
    try:
        return dict(status="passed", **replay.run_interval(number, ended))
    except Mismatch as mismatch:
        # `segment` is the stretch of game code that had just run when the disagreement showed.
        return dict(status="mismatch", interval=number, chained=ended is not None,
                    mismatch=dict(mismatch.details, segment=replay.segment))
    except EOFError:
        return dict(status="mismatch", interval=number, chained=ended is not None,
                    mismatch=dict(message="the recording ends inside this interval: the native run did not finish"))
    finally:
        recording.close()
