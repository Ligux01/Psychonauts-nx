/* Original synthetic x86, no game code. Two calls stress stale frame bridges. */
.intel_syntax noprefix
.section .text
.macro CALLER name, indirect
.global \name
.type \name,@function
\name:
 push ebp
 mov ebp,esp
 push ebx
 push esi
 push edi
 sub esp,4
 mov ebx,[ebp+8]
 mov esi,[ebp+12]
 mov edi,[ebp+16]
 push edi
 push esi
 push ebx
 .if \indirect
 call DWORD PTR [ebp+20]
 .else
 call callee_cdecl
 add esp,12
 .endif
 mov [ebp-16],eax
 add edi,16
 push edi
 push ebx
 push esi
 .if \indirect
 call DWORD PTR [ebp+20]
 .else
 call callee_cdecl
 add esp,12
 .endif
 add eax,[ebp-16]
 cmp eax,0
 jl 1f
 xor eax,0x13579bdf
 jmp 2f
1:
 xor eax,0x2468ace0
2:
 mov [edi+16],ecx
 mov [edi+20],edx
 add esp,4
 pop edi
 pop esi
 pop ebx
 pop ebp
 ret
.size \name,.-\name
.endm

.macro CALLEE name, cleanup
.global \name
.type \name,@function
\name:
 push ebp
 mov ebp,esp
 push ebx
 push esi
 push edi
 mov ebx,[ebp+8]
 mov esi,[ebp+12]
 mov edi,[ebp+16]
 mov eax,ebx
 cmp ebx,0
 jl 3f
 add eax,esi
 jmp 4f
3:
 sub eax,esi
4:
 mov [edi],eax
 mov ecx,[ebp+4]
 mov [edi+4],ecx
 mov ecx,[ebp]
 mov [edi+8],ecx
 mov ecx,esi
 add ecx,3
 mov edx,ebx
 xor edx,0xa5a55a5a
 mov ebx,0xbad00001
 mov esi,0xbad00002
 mov edi,0xbad00003
 pop edi
 pop esi
 pop ebx
 pop ebp
 .if \cleanup
 ret 12
 .else
 ret
 .endif
.size \name,.-\name
.endm

CALLER caller_direct,0
CALLER caller_indirect,1
CALLEE callee_cdecl,0
CALLEE callee_stdcall,1
.section .note.GNU-stack,"",@progbits
