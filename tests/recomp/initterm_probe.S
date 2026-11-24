/* Original synthetic caller and int(void) callbacks, not game code. */
.code32
.text
.global initializer_probe
.type initializer_probe,@function
initializer_probe:
    movl 4(%esp),%eax
    movl 8(%esp),%edx
    pushl %edx
    pushl %eax
    call *0x11004
    addl $8,%esp
    ret
.size initializer_probe,.-initializer_probe

.macro CB name,id
.global \name
.type \name,@function
\name:
    movl 0x1100c,%eax
    movl $\id,0x11040(,%eax,4)
    incl 0x1100c
.if \id == 1
    cmpl $0,0x11010
    je 1f
    movl 0x11014,%eax
    movl %eax,0x11108
1:
.endif
    movl 0x11020+4*\id,%eax
    movl $0xcccc0000+\id,%ecx
    movl $0xdddd0000+\id,%edx
    ret
.size \name,.-\name
.endm
CB initializer_a,0
CB initializer_b,1
CB initializer_c,2
.global bad_initializer_register
.type bad_initializer_register,@function
bad_initializer_register:
    movl $0xdeadbeef,%ebx
    ret
.size bad_initializer_register,.-bad_initializer_register
.global bad_initializer_cleanup
.type bad_initializer_cleanup,@function
bad_initializer_cleanup:
    ret $4
.size bad_initializer_cleanup,.-bad_initializer_cleanup
