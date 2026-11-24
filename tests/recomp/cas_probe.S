/* Original synthetic guest code: exercise the real generated import call/return. */
.code32
.text
.global cas_probe
.type cas_probe,@function
cas_probe:
    movl 4(%esp), %eax
    movl 8(%esp), %ecx
    movl 12(%esp), %edx
    pushl %edx
    pushl %ecx
    pushl %eax
    call *0x00011004
    ret
.size cas_probe, .-cas_probe
