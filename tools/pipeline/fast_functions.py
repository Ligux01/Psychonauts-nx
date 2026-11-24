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
  - the x87 control word is a local too (fp_cw, loaded with the stack): every operation's precision
    rounding (RECOMP_FP_PC) tests it, and fldcw writes both it and the global;

and writes the globals back before anything else can see them: every call, return, tail jump, host
helper, recorded crossing and setjmp (and loads them again after). The globals hold the guest's
state at every call and return exactly as before, which the replay checks.

Line numbers stay those of the translator's text (#line after inserted lines), so gcov counts and
tools/perf/estimate_arm.py line up with the original functions.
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
        for (unsigned _fi = 0; _fi < 8u; _fi++) fp_s[_fi] = g_fp_stack[(fp_t0 + _fi) & 7u]; } while (0)
    #define FP_SAVE() do { for (unsigned _fi = 0; _fi < 8u; _fi++) \\
        if (fp_dirty & (1u << _fi)) g_fp_stack[(fp_t0 + _fi) & 7u] = fp_s[_fi]; \\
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
    names = REGISTERS + CALLS + MEMORY + ('RECOMP_REGS_SAVE', 'RECOMP_REGS_LOAD')
    prefix = ''.join('#pragma push_macro("%s")\n#undef %s\n' % (n, n) for n in names)
    prefix += '#define RECOMP_REGS_SAVE() ((void)(%s))\n' % ', '.join(['0'] + ['g_%s = r_%s' % (r, r) for r in written])
    prefix += '#define RECOMP_REGS_LOAD() ((void)(%s))\n' % ', '.join(['0'] + ['r_%s = g_%s' % (r, r) for r in used])
    prefix += ''.join('#define %s r_%s\n' % (n, n) for n in REGISTERS)
    prefix += ''.join('#define %s %s_LOCALS\n' % (n, n) for n in CALLS)
    prefix += ''.join('#define %s(a) %s_PLAIN(a)\n' % (n, n) for n in MEMORY)
    prefix += '#line %d\n' % (body[:head.start()].count('\n') + 1)
    suffix = ''.join('\n#pragma pop_macro("%s")' % n for n in names)
    return body[:head.start()] + prefix + body[head.start():start] + ' ' + MARK + code + suffix


def fast_function(body):
    """The fast form of one translated function's text (see the top). Idempotent."""
    if MARK in body or 'recomp_setjmp_slot' in body:
        return body
    if FP_MACROS in body:
        head, rest = body.split(FP_MACROS, 1)
        after_block = head.count('\n') + FP_MACROS.count('\n') + 1
        body = head + FP_LOCAL + '#line %d\n' % after_block + _x87(rest, after_block)
    return _registers(body)
