/* Original synthetic programs. GNU as Intel syntax, i386. No game code. */
.intel_syntax noprefix
.code32
.text
.macro begin name
.p2align 4
.global case_\name
.type case_\name,@function
case_\name:
.endm
.macro end name
.size case_\name, .-case_\name
.endm

begin add
add eax, ecx
ret
end add
begin adc
adc eax, ecx
ret
end adc
begin sub
sub eax, ecx
ret
end sub
begin sbb
sbb eax, ecx
ret
end sbb
begin neg
neg eax
ret
end neg
begin incdec
inc eax
dec ecx
ret
end incdec
begin logic
and eax, ecx
or eax, edx
xor eax, ebx
not eax
test eax, eax
ret
end logic
begin shl1
shl eax, 1
ret
end shl1
begin sar1
sar eax, 1
ret
end sar1
begin imul
imul eax, ecx
ret
end imul
begin signed_branch
cmp eax, ecx
jle 1f
mov edx, 1
jmp 2f
1: mov edx, -1
2: ret
end signed_branch
begin unsigned_branch
cmp eax, ecx
jb 1f
mov edx, 1
jmp 2f
1: mov edx, 0
2: ret
end unsigned_branch
begin flag_join
test edx, edx
jz 1f
add eax, ecx
jmp 2f
1: sub eax, ecx
2: seto bl
setb bh
setz dl
ret
end flag_join
begin stack
push ebp
mov ebp, esp
push eax
push ecx
pop eax
pop ecx
leave
ret
end stack
begin flags_stack
pushfd
pop edx
push edx
popfd
ret
end flags_stack
begin calls
push ecx
call helper_double
add esp, 4
add eax, ecx
ret
end calls
.type helper_double,@function
helper_double:
mov eax, DWORD PTR [esp+4]
add eax, eax
ret
.size helper_double, .-helper_double
begin indirect_call
mov edx, OFFSET FLAT:helper_double
push ecx
call edx
add esp, 4
ret
end indirect_call
begin ret_imm
push ecx
call helper_stdcall
ret
end ret_imm
.type helper_stdcall,@function
helper_stdcall:
mov eax, DWORD PTR [esp+4]
ret 4
.size helper_stdcall, .-helper_stdcall
begin memory
mov eax, DWORD PTR [esi]
mov WORD PTR [edi+1], ax
mov BYTE PTR [edi+7], ah
lea ebx, [edi+ecx*4+16]
mov edx, DWORD PTR [ebx]
mov DWORD PTR [edi+12], edx
movzx eax, BYTE PTR [esi+5]
movsx edx, WORD PTR [esi+6]
ret
end memory
begin x87_add
fld QWORD PTR [esi]
fadd QWORD PTR [esi+8]
fstp QWORD PTR [edi]
ret
end x87_add
begin x87_round
fld QWORD PTR [esi]
fistp DWORD PTR [edi]
ret
end x87_round
begin x87_precision
fld QWORD PTR [esi]
fadd QWORD PTR [esi+8]
fsub QWORD PTR [esi]
fstp QWORD PTR [edi]
ret
end x87_precision
/* Negative controls are never counted as differential passes. */
begin unknown_target
call eax
ret
end unknown_target
begin timeout
1: jmp 1b
end timeout
begin avx
vaddps ymm0, ymm0, ymm0
ret
end avx
begin rdrand
rdrand eax
ret
end rdrand
