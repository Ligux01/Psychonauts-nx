/* D3D9 declaration -> SH2 D3D8 fixed-function attribute layout.
 * This is a checked data adapter, NOT a COM CreateVertexDeclaration/device.
 * No GPU operation or successful D3D9 API is fabricated here. */
#ifndef PSYCHONAUTS_D3D9_VERTEX_DECL_H
#define PSYCHONAUTS_D3D9_VERTEX_DECL_H
#include <stdint.h>
#include <stddef.h>
enum { PSYCH_D9_DECL_OK=0, PSYCH_D9_DECL_INVALID=1, PSYCH_D9_DECL_UNSUPPORTED=2 };
typedef struct { int stream,offset,type; } PsychD9Input;
typedef struct { PsychD9Input input[16]; uint32_t min_stride[16]; unsigned elements; } PsychD9Decl;
int psych_d9_ffp_declaration(const uint8_t *bytes,size_t length,PsychD9Decl *out);
#endif
