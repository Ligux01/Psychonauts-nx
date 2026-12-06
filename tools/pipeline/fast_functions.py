"""Fast functions: a cheaper form of the translator's output for the functions that profit from it.

The translator's C keeps the guest's integer registers in thread-local globals, guest memory
volatile, and the x87 stack in a thread-local array indexed by a thread-local top. Every guest
store may alias all of those, so the compiler reloads them constantly. For the functions listed in
manifests/switch/fast_functions.json (chosen with tools/perf: those whose estimated executed ARM
instructions drop), fast_function() rewrites the translated text so that, inside the function:

  - eax..edi are locals (runtime/guest/fast_functions/recomp_types.h, RECOMP_REGS_*);
  - guest memory is plain (MEM*_PLAIN);
  - the x87 stack is a local copy fp_s[8], indexed relative to the top at entry (fp_r), with the
    slots written since the last sync in fp_dirty: in the game's x87 code the depth at each point is
    a constant, so the compiler keeps the slots in machine registers;
    the syncs (FP_LOAD, FP_SAVE) are written out slot by slot: as loops the compiler kept fp_s in
    memory and copied all eight slots after every call (about 60 instructions a call), which made
    call-heavy functions slower than the translator's text (2026-11-29);
  - the x87 control word is a local too (fp_cw, loaded with the stack): every operation's precision
    rounding (RECOMP_FP_PC) tests it, and fldcw writes both it and the global;

and writes the globals back before anything else can see them: every call, return, tail jump, host
helper, recorded crossing and setjmp (and loads them again after). The globals hold the guest's
state at every call and return exactly as before, which the replay checks.

Line numbers stay those of the translator's text (#line after inserted lines), so gcov counts and
tools/perf/estimate_arm.py line up with the original functions.

Frame shadows (frame_shadow(), for the functions of manifests/switch/frame_shadow_functions.json,
chosen by tools/perf/select_frame_shadow.py where the estimate drops): in a fast function whose
frame address never escapes (every use of ebp is a constant-offset access, the prologue, the
epilogue or the frame's publication; no esp-relative access; one prologue), each 4-byte frame slot
used only as MEM32/MEMF lives in a host variable. A store sets the variable and a dirty bit;
RECOMP_REGS_SAVE, which runs before every call, return, tail jump, host helper, crossing and setjmp,
also writes the dirty slots to guest memory at the frame base taken after the prologue (the
epilogue has already moved ebp by the time a return saves), and RECOMP_REGS_LOAD reads every slot
back. Guest memory is therefore exactly the translator's wherever anything else can see it.
"""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIST = ROOT / "manifests/switch/fast_functions.json"

FP_MACROS = '''    #define fp_push(v) do { double _fp_value = (v); \\
        g_fp_top = (g_fp_top + 7u) & 7u; \\
        g_fp_stack[g_fp_top] = _fp_value; } while (0)
    #define fp_pop() (g_fp_top = (g_fp_top + 1u) & 7u)
    #define fp_top() g_fp_stack[g_fp_top]
    #define fp_st(i) g_fp_stack[(g_fp_top + (i)) & 7u]
    #define fp_st1() fp_st(1)
'''
FP_LOCAL = '''    double fp_s[8]; uint32_t fp_t0 = 0, fp_r = 0, fp_dirty = 0; uint16_t fp_cw = 0;
    #pragma push_macro("RECOMP_FP_PC")
    #undef RECOMP_FP_PC
    #define RECOMP_FP_PC(x) (__builtin_expect((fp_cw & 0x300u) != 0, 1) ? (double)(x) : recomp_fp_round24_cold(x))
    #define FP_LOAD() do { fp_t0 = g_fp_top; fp_r = 0; fp_dirty = 0; fp_cw = g_fp_control_word; \\
        fp_s[0] = g_fp_stack[(fp_t0 + 0u) & 7u]; fp_s[1] = g_fp_stack[(fp_t0 + 1u) & 7u]; fp_s[2] = g_fp_stack[(fp_t0 + 2u) & 7u]; fp_s[3] = g_fp_stack[(fp_t0 + 3u) & 7u]; fp_s[4] = g_fp_stack[(fp_t0 + 4u) & 7u]; fp_s[5] = g_fp_stack[(fp_t0 + 5u) & 7u]; fp_s[6] = g_fp_stack[(fp_t0 + 6u) & 7u]; fp_s[7] = g_fp_stack[(fp_t0 + 7u) & 7u]; } while (0)
    #define FP_SAVE() do { if (fp_dirty & 1u) g_fp_stack[(fp_t0 + 0u) & 7u] = fp_s[0]; if (fp_dirty & 2u) g_fp_stack[(fp_t0 + 1u) & 7u] = fp_s[1]; if (fp_dirty & 4u) g_fp_stack[(fp_t0 + 2u) & 7u] = fp_s[2]; if (fp_dirty & 8u) g_fp_stack[(fp_t0 + 3u) & 7u] = fp_s[3]; if (fp_dirty & 16u) g_fp_stack[(fp_t0 + 4u) & 7u] = fp_s[4]; if (fp_dirty & 32u) g_fp_stack[(fp_t0 + 5u) & 7u] = fp_s[5]; if (fp_dirty & 64u) g_fp_stack[(fp_t0 + 6u) & 7u] = fp_s[6]; if (fp_dirty & 128u) g_fp_stack[(fp_t0 + 7u) & 7u] = fp_s[7]; \\
        g_fp_top = (fp_t0 + fp_r) & 7u; fp_dirty = 0; } while (0)
    #define fp_push(v) do { double _fp_value = (v); fp_r = (fp_r + 7u) & 7u; \\
        fp_s[fp_r] = _fp_value; fp_dirty |= 1u << fp_r; } while (0)
    #define fp_pop() (fp_r = (fp_r + 1u) & 7u)
    #define fp_st(i) (*(fp_dirty |= 1u << ((fp_r + (i)) & 7u), &fp_s[(fp_r + (i)) & 7u]))
    #define fp_top() fp_st(0)
    #define fp_st1() fp_st(1)
    FP_LOAD();
'''
CALL = re.compile(r'(RECOMP_(?:ABI_CALL|ICALL_SAFE_AT|ICALL_SAFE|ICALL|ITAIL)\([^;]*\));')
DIRECT = re.compile(r'\b((?:sub|auto)_[0-9A-Fa-f]{8})\(\);(\s*return;)?')
# Host helpers generated code calls as statements; they read or change the guest's state.
HELPERS = ('psychonauts_timing_begin', 'psychonauts_timing_end', 'psychonauts_cpp_cpuid', 'psychonauts_step',
           'psychonauts_dinput_call', 'psychonauts_checked_function_pointer', 'psychonauts_instruction_stop',
           'psychonauts_checked_indirect', 'psychonauts_probe_popfd', 'psychonauts_stack_probe_call',
           'psychonauts_cpp_epilog_call', 'PSYCHONAUTS_SEH_CALL', 'recomp_cpuid', 'psychonauts_bulk_stop')
HELPER = re.compile(r'\b(%s)\(([^;]*)\);' % '|'.join(HELPERS))
REGISTERS = ('eax', 'ecx', 'edx', 'esp', 'ebx', 'esi', 'edi')
CALLS = ('RECOMP_ABI_CALL', 'RECOMP_ICALL', 'RECOMP_ICALL_SAFE', 'RECOMP_ICALL_SAFE_AT', 'RECOMP_ITAIL',
         'RECOMP_TRACE_ENTER', 'RECOMP_TRACE_EXIT', 'RECOMP_TRACE_ESP')
MEMORY = ('MEM8', 'MEM16', 'MEM32', 'SMEM8', 'SMEM16', 'SMEM32', 'SMEM64', 'MEMF', 'MEMD')
# SSE registers (2026-12-05): in a function that names any, those it names are locals too, written
# back (all of them: lane and helper writes are many forms) and read again at the same points as
# the integer registers, and the translator's SSE memory moves go to plain memory; its packed
# arithmetic and lane moves to the vector forms of runtime/guest/fast_functions/recomp_types.h.
XMM_REGISTERS = tuple('xmm%d' % i for i in range(8))
XMM_MEMORY = ('XMM_MEM', 'XMM_STORE', 'XMM_LOAD_LOW', 'XMM_LOAD_HIGH', 'XMM_STORE_LOW', 'XMM_STORE_HIGH')
XMM_VECTOR = (('XMM_ADD', '(a, b)', 'recomp_fast_xmm_add(a, b)'), ('XMM_SUB', '(a, b)', 'recomp_fast_xmm_sub(a, b)'),
              ('XMM_MUL', '(a, b)', 'recomp_fast_xmm_mul(a, b)'), ('XMM_SHUFFLE', '(a, b, i)', 'recomp_fast_xmm_shuffle(a, b, i)'),
              ('XMM_UNPACK_LOW', '(a, b)', 'recomp_fast_xmm_unpack_low(a, b)'), ('XMM_SCALAR', '(v)', 'recomp_fast_xmm_scalar(v)'))
MARK = 'RECOMP_REGS_IN'
# A register is written where it is assigned, incremented or decremented, has its address taken,
# or is the parameter of a macro of the translator's recomp_types.h that assigns it (every such
# macro: SET_LO8, SET_HI8, SET_LO16; PUSH32 and POP32 the stack pointer, POP32 its destination).
WRITE = (r'\b{r}\s*(?:=(?!=)|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|\+\+|--)', r'(?:\+\+|--|&)\s*{r}\b',
         r'\bSET_(?:LO8|HI8|LO16)\(\s*{r}\s*,', r'\b(?:PUSH32|POP32)\(\s*{r}\s*,', r'\bPOP32\([^,;]*,\s*{r}\s*\)')


def selected():
    """{address: True} for the listed functions, and a digest of the list (for cache keys)."""
    if not LIST.exists():
        return {}, 'none'
    text = LIST.read_text()
    return {int(a, 16): True for a in json.loads(text)["functions"]}, hashlib.sha256(text.encode()).hexdigest()


HOT = ROOT / "manifests/switch/hot_functions.json"


def hot_selected():
    """{address: True} for the functions of manifests/switch/hot_functions.json, and a digest of the list."""
    if not HOT.exists():
        return {}, 'none'
    text = HOT.read_text()
    return {int(a, 16): True for a in json.loads(text)["functions"]}, hashlib.sha256(text.encode()).hexdigest()


def hot_function(body, address):
    """The function's definition placed in the Switch build's hot code (PSYNX_HOT_SECTION in
    runtime/guest/fast_functions/recomp_types.h; nothing on other targets). Same line count."""
    head = '\nvoid sub_%08X(void)' % address
    if body.count(head) != 1:
        raise ValueError('hot function 0x%08X: no single definition line' % address)
    return body.replace(head, '\nPSYNX_HOT_SECTION(sub_%08X) void sub_%08X(void)' % (address, address))


def _x87(code, after_block):
    """The local x87 stack: syncs around calls, helpers, setjmp and returns; FP_SAVE at the end."""
    code = re.sub(r'g_fp_stack\[\(g_fp_top \+ (\d+)\) & 7\]', r'fp_st(\1)', code)
    code = re.sub(r'\(\(g_fp_top & (\d+u?)\) << (\d+)\)', r'(((fp_t0 + fp_r) & \1) << \2)', code)
    code = CALL.sub(r'{ FP_SAVE(); \1; FP_LOAD(); }', code)

    def direct(m):
        if m.group(2):
            return '{ FP_SAVE(); %s(); } return/*tail*/;' % m.group(1)
        return '{ FP_SAVE(); %s(); FP_LOAD(); }' % m.group(1)
    code = DIRECT.sub(direct, code)
    code = re.sub(r'\breturn;', '{ FP_SAVE(); return; }', code).replace('return/*tail*/;', 'return;')
    code = HELPER.sub(lambda m: '{ FP_SAVE(); %s(%s); FP_LOAD(); }' % (m.group(1), m.group(2)), code)
    code = code.replace('uint64_t _tsc = xbox_ReadTimeStampCounter();',
                        'FP_SAVE(); uint64_t _tsc = xbox_ReadTimeStampCounter(); FP_LOAD();')
    code = re.sub(r'(int _sjv = setjmp\([^;]*\);)', r'FP_SAVE(); \1 FP_LOAD();', code)
    # The control word: fldcw writes both; every other use reads the local.
    code = re.sub(r'\bg_fp_control_word = ([^;]*);', r'fp_cw = G_FP_CONTROL_WORD = \1;', code)
    code = re.sub(r'\bg_fp_control_word\b', 'fp_cw', code).replace('G_FP_CONTROL_WORD', 'g_fp_control_word')
    undef = '    #undef fp_push\n'
    at = code.find(undef)
    if at < 0:
        raise ValueError('no #undef fp_push')
    line = after_block + code[:at].count('\n')
    return code[:at] + ('    FP_SAVE();\n    #undef FP_LOAD\n    #undef FP_SAVE\n    #pragma pop_macro("RECOMP_FP_PC")\n'
                        '#line %d\n' % line) + code[at:]


def _written(code, register):
    return any(re.search(pattern.format(r=register), code) for pattern in WRITE)


def _registers(body):
    """Locals for eax..edi, plain memory, and the *_LOCALS call forms, around the function's text.

    The globals are written back only for the registers the function writes (the others still
    hold the value its local has) and read again after a call only for those it mentions."""
    head = re.search(r'void\s+\w+\(void\)\s*\{', body)
    if not head:
        raise ValueError('no function definition')
    start = head.end()
    code = re.sub(r'\bg_(eax|ecx|edx|esp|ebx|esi|edi)\b', r'\1', body[start:])

    def direct(m):
        if m.group(2):
            return '(RECOMP_REGS_SAVE(), %s()); return/*tail*/;' % m.group(1)
        return '(RECOMP_REGS_SAVE(), %s(), RECOMP_REGS_LOAD());' % m.group(1)
    code = DIRECT.sub(direct, code)
    code = re.sub(r'\breturn;', '{ RECOMP_REGS_SAVE(); return; }', code).replace('return/*tail*/;', 'return;')
    code = HELPER.sub(lambda m: '(RECOMP_REGS_SAVE(), %s(%s), RECOMP_REGS_LOAD());' % (m.group(1), m.group(2)), code)
    code = code.replace('psychonauts_probe_pushfd(', '(RECOMP_REGS_SAVE(), psychonauts_probe_pushfd)(')
    code = code.replace('uint64_t _tsc = xbox_ReadTimeStampCounter();',
                        'uint64_t _tsc = (RECOMP_REGS_SAVE(), xbox_ReadTimeStampCounter()); RECOMP_REGS_LOAD();')
    code = re.sub(r'(int _sjv = setjmp\([^;]*\);)', r'RECOMP_REGS_SAVE(); \1 RECOMP_REGS_LOAD();', code)
    end = code.rstrip().rfind('}')
    code = code[:end] + 'RECOMP_REGS_SAVE(); ' + code[end:]
    written = [r for r in REGISTERS if _written(code, r)]
    used = [r for r in REGISTERS if re.search(r'\b%s\b' % r, code)]
    if re.search(r'\bg_xmm[0-7]\b', code):
        raise ValueError('an SSE register named as its global')
    xmm = [r for r in XMM_REGISTERS if re.search(r'\b%s\b' % r, code)]
    names = REGISTERS + CALLS + MEMORY + ('RECOMP_REGS_SAVE', 'RECOMP_REGS_LOAD') + (tuple(xmm) + XMM_MEMORY + tuple(n for n, _, _ in XMM_VECTOR) if xmm else ())
    prefix = ''.join('#pragma push_macro("%s")\n#undef %s\n' % (n, n) for n in names)
    prefix += '#define RECOMP_REGS_SAVE() ((void)(%s))\n' % ', '.join(['0'] + ['g_%s = r_%s' % (r, r) for r in written + xmm])
    prefix += '#define RECOMP_REGS_LOAD() ((void)(%s))\n' % ', '.join(['0'] + ['r_%s = g_%s' % (r, r) for r in used + xmm])
    prefix += ''.join('#define %s r_%s\n' % (n, n) for n in REGISTERS + tuple(xmm))
    prefix += ''.join('#define %s %s_LOCALS\n' % (n, n) for n in CALLS)
    prefix += ''.join('#define %s(a) %s_PLAIN(a)\n' % (n, n) for n in MEMORY)
    if xmm:
        prefix += '#define XMM_MEM(a) RECOMP_FAST_XMM_MEM(a)\n#define XMM_STORE(a, v) RECOMP_FAST_XMM_STORE(a, v)\n'
        prefix += ''.join('#define XMM_%s(x, a) RECOMP_FAST_XMM_%s(x, a)\n' % (n, n) for n in ('LOAD_LOW', 'LOAD_HIGH', 'STORE_LOW', 'STORE_HIGH'))
        prefix += ''.join('#define %s%s %s\n' % form for form in XMM_VECTOR)
    declare = ' RecompXmm %s;' % ', '.join('r_%s = g_%s' % (r, r) for r in xmm) if xmm else ''
    prefix += '#line %d\n' % (body[:head.start()].count('\n') + 1)
    suffix = ''.join('\n#pragma pop_macro("%s")' % n for n in names)
    return body[:head.start()] + prefix + body[head.start():start] + ' ' + MARK + declare + code + suffix


SHADOW_LIST = ROOT / "manifests/switch/frame_shadow_functions.json"


def shadow_selected():
    """{address: True} for the functions of frame_shadow_functions.json, and a digest of the list."""
    if not SHADOW_LIST.exists():
        return {}, 'none'
    text = SHADOW_LIST.read_text()
    return {int(a, 16): True for a in json.loads(text)["functions"]}, hashlib.sha256(text.encode()).hexdigest()


SHADOW_ACCESS = re.compile(r'\b(S?MEM(?:8|16|32|64|F|D))\(ebp \+ (-?(?:0x[0-9A-Fa-f]+|\d+))\)')
SHADOW_ALLOWED = ('uint32_t ebp = 0;', 'ebp = g_ebp;', 'ebp = esp;', 'g_ebp = ebp;', 'g_seh_ebp = ebp;',
                  'esp = ebp;', 'POP32(esp, ebp);', 'PUSH32(esp, ebp);')
SHADOW_SIZE = {'MEM8': 1, 'SMEM8': 1, 'MEM16': 2, 'SMEM16': 2, 'MEM32': 4, 'SMEM32': 4, 'MEMF': 4,
               'MEM64': 8, 'SMEM64': 8, 'MEMD': 8}
SHADOW_STORE = re.compile(r'\b(MEM32|MEMF)\(ebp \+ (-?(?:0x[0-9A-Fa-f]+|\d+))\) = ([^;]+);')


def frame_shadow(text):
    """The frame-shadow form of a fast function's text (see the top), or None with the reason it
    does not apply: (text or None, reason)."""
    if MARK not in text:
        return None, 'not fast'
    head = text.index(MARK)
    body = text[head:]
    if body.count('ebp = esp;') != 1:
        return None, 'not one prologue'
    if SHADOW_ACCESS.search(body[:body.index('ebp = esp;')]):
        return None, 'frame access before the prologue'
    stripped = re.sub(r'/\*.*?\*/', '', SHADOW_ACCESS.sub('', body), flags=re.S)
    for line in stripped.split('\n'):
        if re.search(r'\bebp\b', line):
            rest = line
            for allowed in SHADOW_ALLOWED:
                rest = rest.replace(allowed, '')
            if re.search(r'\bebp\b', rest):
                return None, 'ebp used otherwise'
    if re.search(r'\bS?MEM(?:8|16|32|64|F|D)\(esp \+ ', stripped):
        return None, 'esp-relative access'
    widths = {}
    for kind, offset in SHADOW_ACCESS.findall(body):
        widths.setdefault(int(offset, 0), set()).add(kind)
    slots = sorted(o for o, k in widths.items() if k <= {'MEM32', 'MEMF'})
    for o, kinds in widths.items():
        size = max(SHADOW_SIZE[k] for k in kinds)
        slots = [s for s in slots if s == o or not (o < s + 4 and s < o + size)]
    slots = slots[:64]
    if not slots:
        return None, 'no slots'
    bit = {s: i for i, s in enumerate(slots)}
    name = {s: ('sv_m%d' % -s if s < 0 else 'sv_p%d' % s) for s in slots}

    def read(m):
        offset = int(m.group(2), 0)
        if offset not in name:
            return m.group(0)
        return name[offset] if m.group(1) == 'MEM32' else 'recomp_sv_f(%s)' % name[offset]

    def write(m):
        kind, offset, value = m.group(1), int(m.group(2), 0), m.group(3)
        if offset not in name:
            return m.group(0)
        value = SHADOW_ACCESS.sub(read, value)
        converted = '(uint32_t)(%s)' % value if kind == 'MEM32' else 'recomp_sv_u((float)(%s))' % value
        return '%s = %s; sv_dirty |= (uint64_t)1 << %d;' % (name[offset], converted, bit[offset])
    new = SHADOW_ACCESS.sub(read, SHADOW_STORE.sub(write, body))
    for s in slots:
        if re.search(r'\bS?MEM(?:8|16|32|64|F|D)\(ebp \+ %s\)' % re.escape(str(s)), new):
            return None, 'slot left in another form'
    address = {s: '0x%08Xu' % (s & 0xffffffff) for s in slots}
    load = ' '.join('%s = MEM32(sv_base + %s);' % (name[s], address[s]) for s in slots)
    new = new.replace('ebp = esp;', 'ebp = esp; sv_base = ebp; sv_live = 1; %s' % load, 1)
    declarations = 'uint32_t sv_base = 0, sv_live = 0, %s; uint64_t sv_dirty = 0;' % ', '.join(name[s] + ' = 0' for s in slots)
    if new.count('    uint32_t ebp = 0;') != 1:
        return None, 'no frame declaration'
    new = new.replace('    uint32_t ebp = 0;', '    uint32_t ebp = 0; ' + declarations, 1)
    flush = ', '.join('(sv_dirty & ((uint64_t)1 << %d) ? (void)(MEM32(sv_base + %s) = %s) : (void)0)'
                      % (bit[s], address[s], name[s]) for s in slots)
    reload = ', '.join('(void)(%s = MEM32(sv_base + %s))' % (name[s], address[s]) for s in slots)
    prefix = text[:head]
    saves = re.subn(r'#define RECOMP_REGS_SAVE\(\) \(\(void\)\((.*)\)\)\n',
                    lambda m: '#define RECOMP_REGS_SAVE() ((void)(%s, %s, sv_dirty = 0))\n' % (m.group(1), flush), prefix, count=1)
    prefix = saves[0]
    loads = re.subn(r'#define RECOMP_REGS_LOAD\(\) \(\(void\)\((.*)\)\)\n',
                    lambda m: '#define RECOMP_REGS_LOAD() ((void)(%s, sv_live ? (%s, (void)0) : (void)0))\n' % (m.group(1), reload),
                    prefix, count=1)
    prefix = loads[0]
    if saves[1] != 1 or loads[1] != 1:
        return None, 'no register sync macros'
    return prefix + new, '%d slots' % len(slots)


def fast_function(body, shadow=False):
    """The fast form of one translated function's text (see the top), with frame shadows when
    `shadow` and they apply. Idempotent."""
    if MARK in body or 'recomp_setjmp_slot' in body:
        return body
    if FP_MACROS in body:
        head, rest = body.split(FP_MACROS, 1)
        after_block = head.count('\n') + FP_MACROS.count('\n') + 1
        body = head + FP_LOCAL + '#line %d\n' % after_block + _x87(rest, after_block)
    body = _registers(body)
    if shadow:
        shadowed, _ = frame_shadow(body)
        if shadowed:
            body = shadowed
    return body
