Pure decoder/code generator only. Copyright 2026 veritr1x, MIT (LICENSE).
Upstream local reference: nfsmw-recomp/kit, revision eb32cc42623e0e9e868b9d27423a57d5a5cba56b.
No original game data, interpreter, runtime or GPU backend imported.
Local changes: strict SM2 validation before decode, uncached decoding, EXP base2 fix, safe relative constant reads, preserve written point-size output.
Bounded SM2 TEXKILL/SINCOS admission and compile-time depth-one static CALL expansion were added by this project. No CPU shader execution path is imported.
GLSL uniform integer/bool banks, DEFI/DEFB overlays, bounded IF/REP and conditional-call expansion are project additions; host-only frontend ABI is versioned.
Project changes also preserve aL relative operands, emit integer LOOP counters, and guard relative-address conversion/addition and loop-register overflow.

NOTICE is retained verbatim from the pinned kit. Its references to other kit
components describe that upstream project; those components are not bundled here.
This project also admits cube sampler declarations in `sm2_validate.h`; `ps_1_1` is rewritten to `ps_2_0` in `../frontend.cpp` before decoding.
