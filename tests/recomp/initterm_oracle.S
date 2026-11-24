/* Independent, project-owned x86 reference for the required _initterm_e contract.
 * Private cursor/end storage belongs to the oracle, not the guest environment.
 * The actual CALL below returns to SH2 guest_call's reviewed 0xFFFFFFF0 sentinel. */
.code32
.section .reference,"ax"
.global walker_reference,walker_selected,walker_after_callback,walker_return
.type walker_reference,@function
walker_reference:
    movl $1,0x03002008
    jmp walker_begin
.global walker_void_reference
walker_void_reference:
    movl $0,0x03002008
walker_begin:
    movl 4(%esp),%eax
    movl %eax,0x03002000
    movl 8(%esp),%eax
    movl %eax,0x03002004
1:
    movl 0x03002000,%eax
    cmpl 0x03002004,%eax
    jae 3f
    movl (%eax),%eax
walker_selected:
    addl $4,0x03002000
    testl %eax,%eax
    jz 1b
    jmp walker_call
walker_after_callback:
    cmpl $0,0x03002008
    je 1b
    testl %eax,%eax
    jnz 4f
    jmp 1b
3:
    xorl %eax,%eax
4:
walker_return:
    ret
.size walker_reference,.-walker_reference
/* Independent implementation of the reached external _CIsqrt contract.
 * Not a replacement for any original game function. */
.global crt_sqrt_reference
crt_sqrt_reference:
    fsqrt
    movl $0,%eax
    ret
.section .return_stub,"ax"
.global walker_call,walker_callback_return
walker_call:
    call *%eax
walker_callback_return:
    jmp walker_after_callback

/* Independently validated external CRT contract, never original game code. */
.section .reference,"ax"
.global crt_pow_one_reference
crt_pow_one_reference:
    fstp %st(0)
    movl $0,%eax
    ret
