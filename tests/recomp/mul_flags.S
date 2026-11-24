.intel_syntax noprefix
.text
.global mul_edx
.type mul_edx,@function
mul_edx:
mul edx
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_edx,.-mul_edx
.global mul_ecx
.type mul_ecx,@function
mul_ecx:
mul ecx
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_ecx,.-mul_ecx
.global mul_eax
.type mul_eax,@function
mul_eax:
mul eax
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_eax,.-mul_eax
.global mul_memory
.type mul_memory,@function
mul_memory:
mul DWORD PTR [edi+8]
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_memory,.-mul_memory
.global mul_overwritten_high
.type mul_overwritten_high,@function
mul_overwritten_high:
mul edx
mov edx,0
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_overwritten_high,.-mul_overwritten_high
.global mul_preserve
.type mul_preserve,@function
mul_preserve:
mul edx
push eax
lea esi,[esi+4]
not esi
pop eax
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_preserve,.-mul_preserve
.global mul_clc
.type mul_clc,@function
mul_clc:
mul edx
clc
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_clc,.-mul_clc
.global mul_stc
.type mul_stc,@function
mul_stc:
mul edx
stc
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_stc,.-mul_stc
.global mul_cmc
.type mul_cmc,@function
mul_cmc:
mul edx
cmc
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_cmc,.-mul_cmc
.global mul_add
.type mul_add,@function
mul_add:
mul edx
add esi,1
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_add,.-mul_add
.global mul_sub
.type mul_sub,@function
mul_sub:
mul edx
sub esi,1
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_sub,.-mul_sub
.global mul_inc
.type mul_inc,@function
mul_inc:
mul edx
inc esi
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_inc,.-mul_inc
.global mul_jump
.type mul_jump,@function
mul_jump:
mul edx
jmp 1f
1:
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_jump,.-mul_jump
.global mul_join
.type mul_join,@function
mul_join:
test esi,esi
jz 1f
mul edx
jmp 2f
1: mul ecx
2:
seto cl
setb bl
mov DWORD PTR [edi],edx
mov DWORD PTR [edi+4],eax
ret
.size mul_join,.-mul_join
