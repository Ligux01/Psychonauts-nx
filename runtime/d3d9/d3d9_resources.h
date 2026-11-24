#pragma once
#include <stdint.h>
#include <stddef.h>
/* Host API only: no pointer or GL name from this interface belongs in guest memory.
 * Caller supplies the existing GL context's resolver and owner-thread predicate. */
typedef void *(*PsychD9GetProc)(void *,const char *);
typedef int (*PsychD9IsOwner)(void *);
typedef struct PsychD9Resources PsychD9Resources;
enum {PSYCH_D9_RGBA8_TARGET=1,PSYCH_D9_L8_MANAGED=2,PSYCH_D9_ARGB_MANAGED=3,PSYCH_D9_L8_MIP=4,PSYCH_D9_XRGB_CUBE=5,PSYCH_D9_VERTEX_BUFFER=6,PSYCH_D9_INDEX_BUFFER=7,PSYCH_D9_DXT1_MANAGED=8,PSYCH_D9_DXT5_MANAGED=9,PSYCH_D9_ARGB_IMAGE=10,PSYCH_D9_DXT3_MANAGED=11,PSYCH_D9_DXT1_CUBE=12,PSYCH_D9_DXT3_CUBE=13,PSYCH_D9_DXT5_CUBE=14,
 /* A depth-stencil surface. Height carries the Direct3D format in its high half: D24S8 (75), D24X8 (77) or D16 (80). */
 PSYCH_D9_DEPTH_STENCIL=15,
 /* As PSYCH_D9_ARGB_IMAGE, for X8R8G8B8: the fourth byte is ignored and alpha reads as 1. */
 PSYCH_D9_XRGB_IMAGE=16, PSYCH_D9_ARGB_CUBE=17, PSYCH_D9_V8U8=18};
PsychD9Resources *psych_d9_resources_open(PsychD9GetProc,PsychD9IsOwner,void *);
/* No GPU (replay and QEMU runs): the same checks and handles, no OpenGL calls. */
PsychD9Resources *psych_d9_resources_open_null(void);
int psych_d9_resource_create(PsychD9Resources *,uint32_t kind,uint32_t width,uint32_t height,uint32_t *handle);
/* verify_readback: 0 keeps the GL state checks; 1 also reads back the bytes; 2
 * verifies a resource's first upload, then uses the host's known default states.
 * VERIFY_UPLOAD_KIND reads back the first successful upload of each resource
 * kind in a context. New resources still get GL error and state checks.
 * PSYNX_VERIFY_UPLOADS=1 enables full readback in both automatic modes. */
enum { PSYCH_D9_VERIFY_UPLOAD_KIND = 3 };
int psych_d9_resource_upload(PsychD9Resources *,uint32_t handle,const void *data,size_t size,int verify_readback);
int psych_d9_resource_upload_level(PsychD9Resources *,uint32_t handle,uint32_t level,const void *data,size_t size,int verify_readback);
int psych_d9_resource_upload_cube(PsychD9Resources *,uint32_t handle,uint32_t face,const void *data,size_t size,int verify_readback);
int psych_d9_resource_create_buffer(PsychD9Resources *,uint32_t bytes,uint32_t *handle);
int psych_d9_resource_create_dynamic_buffer(PsychD9Resources *,uint32_t bytes,uint32_t *handle);
int psych_d9_resource_create_index_buffer(PsychD9Resources *,uint32_t bytes,uint32_t *handle);
int psych_d9_resource_create_managed_buffer(PsychD9Resources *,uint32_t bytes,uint32_t *handle);
int psych_d9_resource_create_managed_index_buffer(PsychD9Resources *,uint32_t bytes,uint32_t *handle);
int psych_d9_resource_upload_buffer(PsychD9Resources *,uint32_t handle,uint32_t offset,const void *data,size_t size,int verify_readback);
int psych_d9_resource_release(PsychD9Resources *,uint32_t handle);
/* Kind, size, detail (mip levels of a texture, Direct3D format of a depth-stencil surface) and OpenGL name
 * (texture, buffer or renderbuffer; 0 without a GPU) of a live resource. Returns 1 on failure. */
int psych_d9_resource_describe(PsychD9Resources *,uint32_t handle,uint32_t *kind,uint32_t *width,uint32_t *height,uint32_t *detail,uint32_t *name);
int psych_d9_resources_close(PsychD9Resources *);
const char *psych_d9_resources_error(PsychD9Resources *);
