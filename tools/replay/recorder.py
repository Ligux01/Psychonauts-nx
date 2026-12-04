"""Build the native program for a profile and run it once in record mode."""
import hashlib
import json
import os
import shutil
import signal
import struct
import threading
import time
from contextlib import nullcontext
from inspect import signature
from pathlib import Path


CONFIGURATIONS = tuple((target, optimization, flat) for target in ("native", "aarch64")
                       for optimization in ("O0", "O2") for flat in (False, True))


def configuration_name(configuration):
    target, optimization, flat = configuration
    return "%s-%s-%s" % ("x86_64" if target == "native" else target, optimization, "flat" if flat else "binary")


# The most disk one recording may take (owner's limit, 2026-11-17: a 140-million-crossing check
# wrote 191 GB). A longer check has to be made in shorter pieces. PSYCHONAUTS_RECORD_LIMIT_GB
# changes it for one run.
RECORD_LIMIT_GB = 20


def record_limit_bytes():
    return int(float(os.environ.get("PSYCHONAUTS_RECORD_LIMIT_GB") or RECORD_LIMIT_GB) * (1 << 30))


def folder_bytes(folder):
    """Disk taken by the files directly in `folder` (a recording has no sub-folders)."""
    total = 0
    try:
        for entry in os.scandir(folder):
            try:
                total += entry.stat(follow_symlinks=False).st_blocks * 512
            except OSError:
                pass
    except OSError:
        pass
    return total


class MemoryGuard:
    """Kill any child process of this one whose resident memory passes the limit, and every
    one of them when the recording folder passes the disk limit.

    A recorded run that goes wrong can otherwise take the machine's memory or disk with it.
    Only direct children started while the guard is active are watched.
    """

    def __init__(self, limit_mb, folder=None, disk_limit=None):
        self.limit_kb = limit_mb * 1024
        self.killed = 0
        self.folder = folder
        self.disk_limit = disk_limit
        self.disk_killed = 0
        self.before = self._children()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._watch, daemon=True)

    @staticmethod
    def _children():
        found = {}
        me = str(os.getpid())
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                fields = dict(line.split(":", 1) for line in open("/proc/%s/status" % entry) if ":" in line)
            except OSError:
                continue
            if fields.get("PPid", "").strip() == me:
                found[int(entry)] = int(fields.get("VmRSS", "0 kB").split()[0])
        return found

    def _watch(self):
        while not self.stop.wait(1.0):
            used = folder_bytes(self.folder) if self.folder is not None and self.disk_limit else 0
            if self.disk_limit and used > self.disk_limit:
                self.disk_killed = used
            for pid, resident_kb in self._children().items():
                if pid in self.before:
                    continue
                if resident_kb > self.limit_kb:
                    self.killed = resident_kb // 1024
                if resident_kb > self.limit_kb or self.disk_killed:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exception):
        self.stop.set()
        self.thread.join()


def crossing_digest(directory):
    """SHA-256 over what every recording of the same run must share, tracked or light: each
    crossing's kind, address and register state, what host code returned, the committed
    regions, and each snapshot's state. Changed bytes and page checksums are left out."""
    from tools.replay.engine import REC_IN, REC_OUT, REC_SNAPSHOT, Recording
    recording = Recording(directory)
    digest = hashlib.sha256()
    pack = struct.pack
    crossings = 0
    try:
        while True:
            record = recording.next()
            if record is None:
                break
            kind = record["kind"]
            if kind == REC_IN:
                crossings += 1
                digest.update(pack("<3I8I3I8I", kind, record["why"], record["address"], *record["registers"],
                                   record["df"], record["control"], record["top"], *record["stack"]))
            elif kind == REC_OUT:
                digest.update(pack("<3I8I3I", kind, record["how"], record["target"], *record["registers"],
                                   record["df"], record["control"], record["top"]))
                digest.update(b"-" if record["fp"] is None else pack("<8d", *record["fp"]))
                digest.update(b"-" if record["xmm"] is None else record["xmm"])
                digest.update(pack("<%dI" % len(record["commits"]), *record["commits"]))
            elif kind == REC_SNAPSHOT:
                digest.update(pack("<3I8I3I8d", kind, record["snapshot"], record["resume"], *record["registers"],
                                   record["df"], record["control"], record["top"], *record["fp"]) + record["xmm"])
    finally:
        recording.close()
    return dict(sha256=digest.hexdigest(), crossings=crossings)


def record(recording_directory, profile_path, snapshot_every, *, plant=None, steps=None, whole_game=None, program=False,
           timeout=None):
    """Write one recording from the x86-64 -O0 build (PSYNX_RECORD_OPT=O2: the -O2 build, for
    checking an optimization of the release-style build such as PSYNX_LTO=1). See record_many."""
    optimization = os.environ.get("PSYNX_RECORD_OPT", "O0")
    if optimization not in ("O0", "O2"):
        raise ValueError("PSYNX_RECORD_OPT must be O0 or O2")
    return record_many({("native", optimization, False): recording_directory}, profile_path, snapshot_every,
                       plant=plant, steps=steps, whole_game=whole_game, program=program,
                       timeout=timeout)[("native", optimization, False)]


def record_many(directories, profile_path, snapshot_every, *, plant=None, steps=None, after=None, timeout=None,
                memory_limit_mb=6000, whole_game=None, program=False):
    """Run several build configurations from the same starting state, each in record mode.

    directories   {(target, optimization, flat): folder to write, which must not exist}
    after         optional callback(configuration, folder, seconds) run after each recording,
                  for example to hash and delete it before the next one is written.
    timeout       seconds allowed for each run; the profile's own limit by default.
    memory_limit_mb   a recorded run whose resident memory passes this is killed.

    ARM64 builds run under QEMU, where tracking every guest write through page faults is far
    too slow. They record in light mode (crossings and snapshots, no changed bytes); use
    `crossing_digest` to compare such a recording with a fully tracked one.
    Returns {configuration: native run time in seconds}.

    plant   address of one instruction to translate wrongly on purpose (checker self-test).
    steps   (interval, first segment, last segment) for which the native build reports the
            register state before every instruction.
    whole_game  folder of a `regenerate_game.py --live-calls` build: functions the start-up
            build did not translate are taken from it instead of stopping (roadmap M2).
    Each option changes PSYCHONAUTS_* variables, which every build cache keys on.
    """
    if whole_game is not None:
        os.environ["PSYCHONAUTS_WHOLE_GAME"] = str(Path(whole_game).resolve())
    # program: build the game program (runtime/guest/game_loader.h), which loads the executable
    # and builds its starting memory itself, instead of the harness fed by this script.
    if program:
        os.environ["PSYCHONAUTS_GAME_PROGRAM"] = "1"
    if plant is not None:
        os.environ["PSYCHONAUTS_PLANT_ERROR"] = hex(plant)
    if steps is not None:
        os.environ["PSYCHONAUTS_RECORD_STEPS"] = "%d:%d:%d" % tuple(steps)
    from tools.contracts.startup_fixture import get
    from tools.contracts.userdata_contract import new_namespace
    from tools.graphics.window_host import WindowHost
    from tools.pipeline import function_manifest as M
    from tools.pipeline.arm64_audit import binary_name, target_settings
    from tools.pipeline.automatic_startup import prepare
    from tools.validation import validate_manifest as W
    from tools.validation.validate_sh2_calls import headless, headless_binary

    profile_path = Path(profile_path)
    profile = json.loads(profile_path.read_text())
    budgets = dict(profile["budgets"], timing_profile=profile["timing_profile"], continue_crt=True,
                   steam_profile="client-unavailable", window_profile="creation-v1", advance_mul=True,
                   engine_services=True, directory_services=True,
                   extra_roots=tuple(int(a, 0) for a in profile["extra_roots"]),
                   indirect_edges=profile["indirect_edges"])
    for key in signature(prepare).parameters:
        if key in profile and key not in budgets:
            budgets[key] = profile[key]
    contract, plan, path, code, instructions = get(1648, budgets)
    contract.config()
    case = contract.make_case(0)
    case["volume_geometry"] = contract.volume_geometry
    vector = contract.make_vector(case, 0)
    process = contract.process()
    # Everything the replay needs to know about the program, so that it needs no contract code.
    meta = dict(profile_sha256=hashlib.sha256(profile_path.read_bytes()).hexdigest(), functions=len(code),
                entry=W.K.CRT_HANDOFF, initial_flags=vector[1], tib=process["tib"],
                image_base=process["base"], image_size=process["size"],
                planted_error=None if plant is None else hex(plant), steps=None if steps is None else list(steps),
                whole_game=os.environ.get("PSYCHONAUTS_WHOLE_GAME"), program=bool(program),
                snapshot_every=snapshot_every, profile=str(profile_path),
                # Windowed check (roadmap D11): crossings run before recording starts; 0 for none.
                window_from=int(os.environ.get("PSYCHONAUTS_RECORD_FROM") or 0) // 2,
                window_from_present=int(os.environ.get("PSYCHONAUTS_RECORD_FROM_PRESENT") or 0),
                cpuid_sites=sorted(i.address for s in instructions.values() for i in s if i.mnemonic == "cpuid"),
                pushfd_sites=sorted(i.address for s in instructions.values() for i in s if i.mnemonic in ("pushfd", "pushf")))
    seconds = {}
    built = set()
    # The game program has its graphics host linked in; only the harness needs the Python one.
    with nullcontext() if program else WindowHost():
        for configuration, recording_directory in directories.items():
            target, optimization, flat = configuration
            recording_directory = Path(recording_directory)
            recording_directory.mkdir(parents=True, exist_ok=False)
            if target not in built:
                if program:
                    from tools.pipeline import game_state
                    meta["game_state"] = game_state.write(path.parent, process, vector, contract.services(case, 0),
                                                           W.K.CRT_HANDOFF)
                W.build(M.load(path), plan["group"], target=target)
                built.add(target)
            binary = path.parent / binary_name(optimization, target)
            if headless(target):
                binary = headless_binary(binary)
            userdata = new_namespace()
            seed = os.environ.get("PSYCHONAUTS_USERDATA_SEED")
            if seed:
                # A starting save (roadmap D13): the seed folder's files are copied into the run's
                # fresh user-data root, so the original stays unchanged.
                shutil.copytree(seed, userdata, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".nx-owner"))
            environment = dict(os.environ, PSYCHONAUTS_USERDATA_ROOT=str(userdata),
                               PSYCHONAUTS_RECORD_DIR=str(recording_directory),
                               PSYCHONAUTS_RECORD_SNAPSHOT_EVERY=str(snapshot_every))
            recording_meta = dict(meta, configuration=configuration_name(configuration), headless=headless(target),
                                  binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
            if program:
                latest_ns = max((p.stat().st_mtime_ns for p in userdata.rglob("*")
                                 if p.name != ".nx-owner" and p.is_file()), default=0)
                # 2026-01-01 UTC for a fresh run. Copied saves retain their times and precede new writes.
                epoch = max(1767225600, latest_ns // 1_000_000_000 + 1)
                environment["PSYCHONAUTS_RECORD_USERDATA_EPOCH"] = str(epoch)
                recording_meta["userdata_epoch"] = epoch
            (recording_directory / "meta.json").write_text(json.dumps(recording_meta, indent=2) + "\n")
            environment.setdefault("PSYCHONAUTS_WINDOW_HIDDEN", "1")
            environment.pop("PSYCHONAUTS_TEST_FLAT", None)
            if flat:
                environment["PSYCHONAUTS_TEST_FLAT"] = "1"
            if target != "native":
                environment["PSYCHONAUTS_RECORD_LIGHT"] = "1"
            began = time.monotonic()
            with MemoryGuard(memory_limit_mb, recording_directory, record_limit_bytes()) as guard:
                native = W.S.native(binary, vector, W.K.CRT_HANDOFF, timeout=timeout or contract.NATIVE_TIMEOUT,
                                    extra_words=contract.EXTRA_WORDS, input_words=contract.services(case, 0),
                                    runner=target_settings(target)[3], env=environment)
            seconds[configuration] = round(time.monotonic() - began, 3)
            if guard.disk_killed:
                # Over the limit: the recording is removed, not left for someone to find.
                shutil.rmtree(recording_directory, ignore_errors=True)
                raise RuntimeError("%s run was killed: its recording passed %.1f GB, the limit (%s GB; "
                                   "check a shorter stretch, or set PSYCHONAUTS_RECORD_LIMIT_GB). "
                                   "The recording was deleted."
                                   % (configuration_name(configuration), guard.disk_killed / (1 << 30),
                                      os.environ.get("PSYCHONAUTS_RECORD_LIMIT_GB") or RECORD_LIMIT_GB))
            if "error" not in native and native.get("stderr"):
                (recording_directory / "native-stderr.txt").write_text(native["stderr"])
            if "error" in native:
                error = {k: v for k, v in native.items() if k != "memory"}
                index = recording_directory / "snapshots.idx"
                started_recording = index.exists() and index.stat().st_size >= 8
                stopped_worker = False
                if native.get("exit_code") == 100 and started_recording:
                    # The guest worker records its stop before ending the process. Only the
                    # main thread owns the normal stdout protocol and recovery environment.
                    from tools.replay.engine import Recording
                    stopped = Recording(recording_directory)
                    try:
                        stopped_worker = stopped.complete
                    except EOFError:
                        pass
                    finally:
                        stopped.close()
                name = "native-stop-exit.json" if stopped_worker else "native-error.json"
                (recording_directory / name).write_text(json.dumps(error, indent=2, default=str) + "\n")
                # A native run that died mid-recording still gives the replay evidence
                # through its last complete crossing.
                if not started_recording and not guard.killed:
                    raise RuntimeError("%s run failed: %r" % (configuration_name(configuration), error))
            if guard.killed:
                raise RuntimeError("%s run was killed: it used %d MB, over the %d MB limit" %
                                   (configuration_name(configuration), guard.killed, memory_limit_mb))
            if after is not None:
                after(configuration, recording_directory, seconds[configuration])
    return seconds
