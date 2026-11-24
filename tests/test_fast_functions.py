"""The fast-function transform (tools/pipeline/fast_functions.py) on a small translated body."""
import unittest

from tools.pipeline import fast_functions as F

BODY = '''#include "function-00400000.h"
void sub_00400000(void)
{
    uint32_t ebp = 0;
''' + F.FP_MACROS + '''
loc_00400000: ;
    g_eax = MEM32(g_esp + 4);
    MEM16(g_ebp + -2) = g_fp_control_word; /* fnstcw */
    g_fp_control_word = MEM16(g_ebp + -4); /* fldcw */
    fp_push(MEMF(g_eax));
    fp_top() = RECOMP_FP_PC(fp_top() * MEMF(g_eax + 4));
    SMEM32(g_ebp + -8) = (int32_t)recomp_fist(fp_top(), g_fp_control_word, 32); fp_pop();
    sub_00401000();
    RECOMP_ICALL(MEM32(g_eax));
    return;
    #undef fp_push
}
'''


class FastFunctionTests(unittest.TestCase):
    def setUp(self):
        self.out = F.fast_function(BODY)

    def test_idempotent(self):
        self.assertEqual(F.fast_function(self.out), self.out)

    def test_control_word_local(self):
        self.assertIn('fp_cw = g_fp_control_word = MEM16(g_ebp + -4);', self.out)
        self.assertIn('MEM16(g_ebp + -2) = fp_cw;', self.out)
        self.assertIn('recomp_fist(fp_st(0), fp_cw, 32)', self.out.replace('fp_top()', 'fp_st(0)'))
        self.assertIn('#define RECOMP_FP_PC(x) (__builtin_expect((fp_cw & 0x300u) != 0, 1) ? (double)(x) : '
                      'recomp_fp_round24_cold(x))', self.out)
        self.assertEqual(self.out.count('#pragma push_macro("RECOMP_FP_PC")'), 1)
        self.assertEqual(self.out.count('#pragma pop_macro("RECOMP_FP_PC")'), 1)
        self.assertIn('fp_cw = g_fp_control_word;', self.out)  # FP_LOAD reloads it after calls

    def test_globals_synced_around_calls_and_return(self):
        self.assertIn('{ FP_SAVE(); (RECOMP_REGS_SAVE(), sub_00401000(), RECOMP_REGS_LOAD()); FP_LOAD(); }', self.out)
        self.assertIn('{ FP_SAVE(); RECOMP_ICALL(MEM32(eax)); FP_LOAD(); }', self.out)
        self.assertIn('{ FP_SAVE(); { RECOMP_REGS_SAVE(); return; } }', self.out)
        self.assertNotIn('g_eax', self.out.split('RECOMP_REGS_IN', 1)[1].split('#pragma pop_macro', 1)[0])

    def test_only_written_registers_saved(self):
        # eax is written, esp only read; ecx..edi never appear.
        self.assertIn('#define RECOMP_REGS_SAVE() ((void)(0, g_eax = r_eax))', self.out)
        self.assertIn('#define RECOMP_REGS_LOAD() ((void)(0, r_eax = g_eax, r_esp = g_esp))', self.out)
        for written in ('PUSH32(esp, 0);', 'POP32(esp, ebx);', 'SET_LO8(ecx, 1);', 'esi += 4;', 'edi++;', 'f(&edx);'):
            out = F.fast_function(BODY.replace('    sub_00401000();', '    %s\n    sub_00401000();' % written))
            save = out.split('#define RECOMP_REGS_SAVE() ', 1)[1].split('\n', 1)[0]
            for register in ('esp', 'ebx', 'ecx', 'esi', 'edi', 'edx'):
                if register in written:
                    self.assertIn('g_%s = r_%s' % (register, register), save, written)

    def test_setjmp_functions_untouched(self):
        body = BODY.replace('return;', 'recomp_setjmp_slot(); return;')
        self.assertEqual(F.fast_function(body), body)


if __name__ == '__main__':
    unittest.main()
