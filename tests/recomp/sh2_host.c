/* Original test-only I/O glue for the upstream xboxrecomp ABI.
 * No instruction emulation, import stubs, game replacements or interpreter. */
#include "recomp_types.h"
#include <stdio.h>
#include <stdlib.h>
void SELECTED_FUNCTION(void);
int main(void) {
    uint32_t input[11], output[9];
    if (fread(input,sizeof input,1,stdin)!=1) return 71;
    uint8_t *arena=malloc(0x20000);
    if (!arena || fread(arena,0x20000,1,stdin)!=1) return 72;
    g_xbox_mem_offset=(ptrdiff_t)arena;
    g_eax=input[0]; g_ecx=input[1]; g_edx=input[2]; g_ebx=input[3];
    g_esp=input[4]; g_ebp=input[5]; g_esi=input[6]; g_edi=input[7];
    g_df=(input[8]>>10)&1;
    g_fp_control_word=(uint16_t)input[9];
    SELECTED_FUNCTION();
    output[0]=g_eax; output[1]=g_ecx; output[2]=g_edx; output[3]=g_ebx;
    output[4]=g_esp; output[5]=g_ebp; output[6]=g_esi; output[7]=g_edi;
    output[8]=g_df;
    if (fwrite(output,sizeof output,1,stdout)!=1 ||
        fwrite(arena,0x20000,1,stdout)!=1) return 73;
    free(arena);
    return 0;
}
