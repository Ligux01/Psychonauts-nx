# Guarded SM2 subset

Default D3D9 shader caps stay zero. An explicit desktop-only `sm2-core-desktop-v1`
diagnostic profile reports the validated SM2 processor limits; it is compile-time
guarded on Horizon and does not assert legacy shader/API or raster conformance. Guest shader creation/binding entry points
remain guarded; this module provides owner-thread host stages/programs for the
next guest integration slice. It neither executes guest logic nor exposes draws.

Admission: exact vs_2_0 or ps_2_0, <=64 KiB, <=256 VS model slots or <=64 PS arithmetic +32 texture slots, <=512 decoded
instructions, exact bounded
operand lengths, final END, bounded comments, supported register banks and
modifiers, declaration/DEF ordering, VS a0.x and in-scope aL relative addressing. One-level VS
CALL/CALLNZ/LABEL/RET is expanded at compile time with <=512 expanded instructions and
<=64 KiB expanded bytecode; undefined/duplicate labels, missing RET, recursion
and nested calls guard before GL. No hash-only or
unbounded decode cache. Host frontend ABI v2 validates the metadata-buffer size. All failures precede GL object issuance.

Generated subset (subject to stage/register validation): NOP, MOV, ADD, SUB, MAD,
MUL, RCP, RSQ, DP3, DP4, MIN, MAX, SLT, SGE, EXP(base2), LOG, LIT, DST, LRP,
FRC, M4X4/M4X3/M3X4/M3X3/M3X2, DCL, POW, CRS, ABS, NRM, MOVA, DEF, 2D TEX,
VS SGN with undefined scratch-read rejection, CMP, DP2ADD, SM2 TEXKILL (all four components), and SINCOS with the canonical
local coefficient DEFs captured from native D3DX. Arbitrary coefficient sources
remain guarded. SAT, swizzles and write masks supported; only NONE/NEG/ABS/ABSNEG
source modifiers admitted. VS IF/ELSE/ENDIF, REP/ENDREP and LOOP/ENDLOOP use raw 16-register
integer and bool API banks; DEFI/DEFB overlay local values without changing API
state. Boolean getters preserve raw nonzero words; shader tests use !=0. REP
counts outside 0..255 fail before GL binding, without clamping or float conversion.
LOOP start/step use integer arithmetic; signed overflow guards before GL effects.
Relative-address checks precede addition/conversion, preserving aL versus a0 and
returning zero outside the constant bank.
Blocks/calls cannot nest beyond one level; PS static flow remains unadmitted.
PS float constants32; VS float constants256. Shader DEF overlays
are applied on upload, without changing API constant banks. Out-of-bank relative
reads return zero rather than clamping to another constant.

Native Windows pixel comparisons cover representative arithmetic/swizzles/masks/
saturation, EXP, DP3/RSQ, 2D point sampling and coordinate interpolation, stage
passing, MOVA/relative addressing including out-of-range, VS/PS DEF overrides,
M4X4 rows, depth export/rejection, TEXKILL sign/zero behavior, vertex/pixel SINCOS
and shared-register static calls, conditional calls, bool NOT, local integer/bool
overrides and REP counts0/2/3/255. They do NOT establish every opcode's edge
semantics or complete rasterization conformance. RGBA8 tolerance is one code value.

Missing/unadmitted: further structured/dynamic flow;
predication/coissue; SM3; volume/depth-sampler variants; MRT; additional
modifiers/instructions and integer vertex declarations. A fixed float4 binding
slice disables fog/alpha test and uses the upstream 63/64 subpixel bias, compared
against the authored Windows cases. Broad edge-coverage, viewport/depth-range,
precision and instruction-limit conformance remain open. Passing corpus programs
is not minimum-SM2 compliance or permission to advertise it. No HLSL/D3DX compiler.

GL objects belong to the existing DeviceContext owner and lock. Stage handles are
host-only monotonically issued IDs, never guest pointers. Real compilation/linking
must succeed. Program and UBO teardown precedes context/window teardown. Native
frontend input/output ABI is host-only; the guest ABI is untouched.

MIT upstream attribution/pin and local changes: vendor/UPSTREAM.md and LICENSE.

The local d3d9caps.h defines VS2 minimum StaticFlowControlDepth=1 (PS2 minimum=0).
Plain depth-one CALL support is only part of that contract; remaining ISA/precision/limit checks
still prevent an SM2 cap claim.
Native captures and expanded verification live under build/fixtures/phase41/ through phase44/.

Current evidence: build/fixtures/phase42/. The project-wide sequence and exit gates are
in the project roadmap. Guest shader API dispatch remains unconnected.

Latest loop evidence: build/fixtures/phase43/. Capability gaps are tracked in
docs/GRAPHICS.md; no production shader-version claim is made.

Phase44: 55 native Windows/GL pixel comparisons include SGN and valid masked PS
matrices/CRS. PS output arithmetic is rejected (native X5406); use MOV. Model slot
costs are independently captured from native D3DX disassembly. SGN scratch temps
are conservatively invalidated across branches until full reassignment. Samplers
map to GL units0..15, separately from UBO binding points. The diagnostic profile
passes original version checks but leaves unknown resource/API/draw paths guarded.
No original shader call, Clear, draw, Present or frame is claimed.

`ps_1_1` is rewritten to `ps_2_0` before decoding (see `frontend.cpp`). `texbem` reads its
2x2 matrix from `c24+stage` as (M00, M01, M10, M11). The draw path must load those registers
from `D3DTSS_BUMPENVMAT00..11` of that stage; until it does, such shaders compile but are
not correct to draw.
