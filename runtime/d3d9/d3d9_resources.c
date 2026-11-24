/* Project-owned narrow GL resource core. Uses the caller's context; no SDL,
 * guest memory, COM, renderer, worker thread or context creation lives here. */
#include "d3d9_resources.h"
#include <stdlib.h>
#include <string.h>
typedef uint32_t U;typedef int32_t I;
#define FN(ret,name,...) ret(*name)(__VA_ARGS__)
enum { UPLOAD_CHECKED = 1, UPLOAD_READ_BACK = 2 };
struct Resource {U id,texture,framebuffer,kind,width,height,levels,upload_status;};
#define PSYCH_D9_RESOURCE_ROWS 16384u /* a level holds more than 4,096 live resources */
#define RESOURCE_BUCKETS (2u * PSYCH_D9_RESOURCE_ROWS)
_Static_assert(PSYCH_D9_RESOURCE_ROWS <= UINT16_MAX, "resource row index");
struct PsychD9Resources {
 PsychD9IsOwner owner;void *user;const char *error;U next;
 int null; /* No GPU: every request is checked and tracked, but no OpenGL call is made. */
 int verify_all;
 U readback_kinds;
 unsigned rows_used;
 uint16_t free_row;
 /* Links are one-based row indices. Each row belongs to a handle bucket or the free list. */
 uint16_t buckets[RESOURCE_BUCKETS], links[PSYCH_D9_RESOURCE_ROWS];
 struct Resource rows[PSYCH_D9_RESOURCE_ROWS];
 FN(U,glGetError,void);FN(void,glGetIntegerv,U,I *);
 FN(void,glGenTextures,I,U *);FN(void,glDeleteTextures,I,const U *);
 FN(void,glBindTexture,U,U);FN(void,glTexStorage2D,U,I,U,I,I);
 FN(void,glGetTexLevelParameteriv,U,I,U,I *);FN(void,glTexParameteri,U,U,I);FN(void,glGetTexParameteriv,U,U,I *);
 FN(void,glGenFramebuffers,I,U *);FN(void,glDeleteFramebuffers,I,const U *);
 FN(void,glBindFramebuffer,U,U);FN(void,glFramebufferTexture2D,U,U,U,U,I);FN(U,glCheckFramebufferStatus,U);
 FN(void,glGenBuffers,I,U*);FN(void,glDeleteBuffers,I,const U*);FN(void,glBufferData,U,intptr_t,const void*,U);FN(void,glBufferSubData,U,intptr_t,intptr_t,const void*);FN(void,glGetBufferSubData,U,intptr_t,intptr_t,void*);FN(void,glGetBufferParameteriv,U,U,I*);
 FN(void,glBindBuffer,U,U);FN(void,glPixelStorei,U,I);
 FN(void,glGenRenderbuffers,I,U *);FN(void,glDeleteRenderbuffers,I,const U *);FN(void,glBindRenderbuffer,U,U);FN(void,glRenderbufferStorage,U,U,I,I);FN(void,glGetRenderbufferParameteriv,U,U,I *);
 FN(void,glTexSubImage2D,U,I,I,I,I,I,U,U,const void *);FN(void,glCompressedTexSubImage2D,U,I,I,I,I,I,U,I,const void *);FN(void,glGetCompressedTexImage,U,I,void *);FN(void,glGetTexImage,U,I,U,U,void *);
};
static int fail(PsychD9Resources*s,const char*m){if(s)s->error=m;return 1;}
static int ready(PsychD9Resources*s){return s&&(s->null||(s->owner&&s->owner(s->user)));}
static unsigned resource_bucket(U id) {
    return (id ^ (id >> 15)) & (RESOURCE_BUCKETS - 1u);
}

static uint16_t *resource_link(PsychD9Resources *s, U id) {
    uint16_t *link = &s->buckets[resource_bucket(id)];
    while (*link && s->rows[*link - 1u].id != id)
        link = &s->links[*link - 1u];
    return link;
}

static struct Resource *find(PsychD9Resources *s, U id) {
    if (!id) return NULL;
    const uint16_t row = *resource_link(s, id);
    return row ? &s->rows[row - 1u] : NULL;
}

static int resource_has_room(const PsychD9Resources *s) {
    return s->next && (s->free_row || s->rows_used < PSYCH_D9_RESOURCE_ROWS);
}

/* Publish the handle only after the GL allocation passes all its checks. */
static void resource_add(PsychD9Resources *s, struct Resource resource, U *out) {
    unsigned row;
    if (s->free_row) {
        row = s->free_row - 1u;
        s->free_row = s->links[row];
    } else {
        row = s->rows_used++;
    }
    resource.id = s->next++;
    const unsigned bucket = resource_bucket(resource.id);
    s->rows[row] = resource;
    s->links[row] = s->buckets[bucket];
    s->buckets[bucket] = (uint16_t)(row + 1u);
    *out = resource.id;
}
const char *psych_d9_resources_error(PsychD9Resources*s){return s&&s->error?s->error:"resource core unavailable";}
PsychD9Resources *psych_d9_resources_open(PsychD9GetProc resolver,PsychD9IsOwner owner,void *user){
 if(!resolver||!owner||!owner(user))return NULL;
 PsychD9Resources*s=calloc(1,sizeof *s);if(!s)return NULL;s->owner=owner;s->user=user;s->next=1;
 {const char*all=getenv("PSYNX_VERIFY_UPLOADS");s->verify_all=all&&*all=='1';}
#define LOAD(name) do{void *p=resolver(user,#name);_Static_assert(sizeof p==sizeof s->name,"host GL procedure representation");if(!p){free(s);return NULL;}memcpy(&s->name,&p,sizeof p);}while(0)
 LOAD(glGenBuffers);LOAD(glDeleteBuffers);LOAD(glBufferData);LOAD(glBufferSubData);LOAD(glGetBufferSubData);LOAD(glGetBufferParameteriv);
 LOAD(glCompressedTexSubImage2D);LOAD(glGetCompressedTexImage);LOAD(glGetError);LOAD(glGetIntegerv);LOAD(glGenTextures);LOAD(glDeleteTextures);LOAD(glBindTexture);LOAD(glTexStorage2D);LOAD(glGetTexLevelParameteriv);LOAD(glTexParameteri);LOAD(glGetTexParameteriv);LOAD(glGenFramebuffers);LOAD(glDeleteFramebuffers);LOAD(glBindFramebuffer);LOAD(glFramebufferTexture2D);LOAD(glCheckFramebufferStatus);LOAD(glBindBuffer);LOAD(glPixelStorei);LOAD(glTexSubImage2D);LOAD(glGetTexImage);
 LOAD(glGenRenderbuffers);LOAD(glDeleteRenderbuffers);LOAD(glBindRenderbuffer);LOAD(glRenderbufferStorage);LOAD(glGetRenderbufferParameteriv);
#undef LOAD
 return s;
}
/* The no-GPU variant for replay and QEMU runs: same checks and handles, no OpenGL. */
PsychD9Resources *psych_d9_resources_open_null(void){
 PsychD9Resources*s=calloc(1,sizeof *s);
 if(!s)return NULL;
 s->null=1;
 s->next=1;
 return s;
}
#define IS_BLOCK_CUBE(k) ((k)==PSYCH_D9_DXT1_CUBE||(k)==PSYCH_D9_DXT3_CUBE||(k)==PSYCH_D9_DXT5_CUBE)
#define IS_CUBE(k) ((k)==PSYCH_D9_XRGB_CUBE||(k)==PSYCH_D9_ARGB_CUBE||IS_BLOCK_CUBE(k))
/* Managed block textures: power-of-two sizes and an explicit mip count that fits the full chain. */
/* Managed A8R8G8B8 images: any size up to 2048 (the device reports no power-of-two
 * restriction), with a mip count that fits the full chain. */
static int argb_layout(U width,U height,U levels){
 if(!width||!height||width>2048u||height>2048u||!levels)return 0;
 U largest=width>height?width:height,full=1;
 while(largest>1u){largest>>=1;full++;}
 return levels<=full;
}
static int compressed_layout(U width,U height,U levels){
    return !(width & (width - 1u)) && !(height & (height - 1u)) && argb_layout(width, height, levels);
}
/* A depth-stencil surface: a renderbuffer of up to 4096 on a side. The texture field of its
 * row holds the renderbuffer name. The renderbuffer binding is restored. */
static int create_depth_stencil(PsychD9Resources*s,U width,U packed,U*out){
 const U height=packed&0xffffu,d3d_format=packed>>16;
 const U format=d3d_format==80u?0x81a5u:0x88f0u; /* GL_DEPTH_COMPONENT16, else GL_DEPTH24_STENCIL8 */
 if(!out||!width||!height||width>4096u||height>4096u||(d3d_format!=75u&&d3d_format!=77u&&d3d_format!=80u))return fail(s,"unsupported depth-stencil layout");
 if(!resource_has_room(s))return fail(s,"resource handle budget");
 U name=0;
 if(!s->null){
  if(s->glGetError())return fail(s,"pending GL error");
  I old=0,stored_width=0,stored_height=0,stored_format=0;
  s->glGetIntegerv(0x8ca7,&old);
  s->glGenRenderbuffers(1,&name);
  s->glBindRenderbuffer(0x8d41,name);
  s->glRenderbufferStorage(0x8d41,format,(I)width,(I)height);
  s->glGetRenderbufferParameteriv(0x8d41,0x8d42,&stored_width);
  s->glGetRenderbufferParameteriv(0x8d41,0x8d43,&stored_height);
  s->glGetRenderbufferParameteriv(0x8d41,0x8d44,&stored_format);
  s->glBindRenderbuffer(0x8d41,(U)old);
  if(!name||stored_width!=(I)width||stored_height!=(I)height||stored_format!=(I)format||s->glGetError()){
   if(name)s->glDeleteRenderbuffers(1,&name);
   return fail(s,"GL depth-stencil allocation failure");
  }
 }
 /* The levels field of a depth-stencil row holds its Direct3D format. */
 resource_add(s,(struct Resource){0,name,0,PSYCH_D9_DEPTH_STENCIL,width,height,d3d_format,0},out);
 s->error=NULL;
 return 0;
}
int psych_d9_resource_create(PsychD9Resources*s,U kind,U width,U height,U*out){
 if(!ready(s))return fail(s,"resource owner mismatch");
 if(kind==PSYCH_D9_DEPTH_STENCIL)return create_depth_stencil(s,width,height,out);
 /* Explicit-layout kinds carry the requested mip count in the high half of height. */
 const int signed_uv = kind == PSYCH_D9_V8U8;
 const int image = kind == PSYCH_D9_ARGB_IMAGE || kind == PSYCH_D9_XRGB_IMAGE || signed_uv;
 const int compressed = kind == PSYCH_D9_DXT1_MANAGED || kind == PSYCH_D9_DXT3_MANAGED ||
                        kind == PSYCH_D9_DXT5_MANAGED;
 U levels = 1;
 if (image || compressed) {
     levels = height >> 16;
     height &= 0xffffu;
 }
 const int square = width && width == height;
 const int pow2_square = square && !(width & (width - 1u));
 const int valid =
     (kind == PSYCH_D9_RGBA8_TARGET && width && height && width <= 2048u && height <= 2048u) ||
     ((kind == PSYCH_D9_L8_MANAGED || kind == PSYCH_D9_ARGB_MANAGED) && square && width == 1u) ||
     (kind == PSYCH_D9_L8_MIP && square && (width == 64u || width == 256u)) ||
     (kind == PSYCH_D9_XRGB_CUBE && square && width == 256u) ||
     (kind == PSYCH_D9_ARGB_CUBE && pow2_square && width <= 256u) ||
     (IS_BLOCK_CUBE(kind) && pow2_square && width <= 512u) ||
     (image && argb_layout(width, height, levels)) ||
     (compressed && compressed_layout(width, height, levels));
 if (!out || !valid) return fail(s, "unsupported resource layout");
 if (!resource_has_room(s)) return fail(s, "resource handle budget");
 const int luminance = kind == PSYCH_D9_L8_MANAGED || kind == PSYCH_D9_L8_MIP;
 if (kind == PSYCH_D9_L8_MIP) levels = width == 64u ? 7u : 9u;
 if(s->null){resource_add(s,(struct Resource){0,0,0,kind,width,height,levels,0},out);s->error=NULL;return 0;}
 if(s->glGetError())return fail(s,"pending GL error");
 int cube=IS_CUBE(kind);U target=cube?0x8513:0xde1,binding=cube?0x8514:0x8069;
 I oldtex=0,oldfb=0;s->glGetIntegerv(binding,&oldtex);s->glGetIntegerv(0x8ca6,&oldfb);
 U tex=0,fb=0,format=(kind==PSYCH_D9_DXT1_MANAGED||kind==PSYCH_D9_DXT1_CUBE)?0x83f1:(kind==PSYCH_D9_DXT3_MANAGED||kind==PSYCH_D9_DXT3_CUBE)?0x83f2:(kind==PSYCH_D9_DXT5_MANAGED||kind==PSYCH_D9_DXT5_CUBE)?0x83f3:luminance?0x8229:signed_uv?0x8f95:0x8058;int error=0;
 s->glGenTextures(1,&tex);s->glBindTexture(target,tex);s->glTexStorage2D(target,(I)levels,format,(I)width,(I)height);
 const U names[]={0x1000,0x1001,0x1003};const I values[]={(I)width,(I)height,(I)format};
 for(U face=0;face<(cube?6u:1u);face++)for(U level=0;level<levels;level++)for(unsigned i=0;i<3;i++){I value=0,expected=values[i];if(i<2){expected>>=level;if(!expected)expected=1;}s->glGetTexLevelParameteriv(cube?0x8515+face:target,(I)level,names[i],&value);if(value!=expected)error=1;}
 if(kind!=PSYCH_D9_RGBA8_TARGET){
  const U names2[]={0x8e42,0x8e43,0x8e44,0x8e45,0x813c,0x813d};const I values2[]={0x1903,luminance?0x1903:0x1904,luminance?0x1903:signed_uv?1:0x1905,
      (luminance||signed_uv||kind==PSYCH_D9_XRGB_CUBE||kind==PSYCH_D9_XRGB_IMAGE)?1:0x1906,0,(I)levels-1};
  for(unsigned i=0;i<6;i++){I value=0;s->glTexParameteri(target,names2[i],values2[i]);s->glGetTexParameteriv(target,names2[i],&value);if(value!=values2[i])error=1;}
 }else{
  s->glGenFramebuffers(1,&fb);s->glBindFramebuffer(0x8ca9,fb);s->glFramebufferTexture2D(0x8ca9,0x8ce0,0xde1,tex,0);if(s->glCheckFramebufferStatus(0x8ca9)!=0x8cd5)error=1;
 }
 if(!tex||(kind==PSYCH_D9_RGBA8_TARGET&&!fb)||s->glGetError())error=1;
 s->glBindTexture(target,(U)oldtex);s->glBindFramebuffer(0x8ca9,(U)oldfb);
 I checktex=0,checkfb=0;s->glGetIntegerv(binding,&checktex);s->glGetIntegerv(0x8ca6,&checkfb);
 if(checktex!=oldtex||checkfb!=oldfb||s->glGetError())error=1;
 if(error){if(fb)s->glDeleteFramebuffers(1,&fb);if(tex)s->glDeleteTextures(1,&tex);return fail(s,"GL resource allocation/layout/binding failure");}
 resource_add(s,(struct Resource){0,tex,fb,kind,width,height,levels,0},out);s->error=NULL;return 0;
}
static int upload_can_reuse_state(const PsychD9Resources *s, const struct Resource *r, int verify) {
    if (s->verify_all) return 0;
    if (verify == PSYCH_D9_VERIFY_UPLOAD_KIND)
        return (r->upload_status & UPLOAD_CHECKED) && (s->readback_kinds & (1u << r->kind));
    return verify == 2 && (r->upload_status & UPLOAD_READ_BACK);
}

static int upload_needs_readback(const PsychD9Resources *s, const struct Resource *r, int verify) {
    if (verify != PSYCH_D9_VERIFY_UPLOAD_KIND) return verify != 0;
    return s->verify_all || !(s->readback_kinds & (1u << r->kind));
}

static void upload_checked(PsychD9Resources *s, struct Resource *r, int readback) {
    r->upload_status |= UPLOAD_CHECKED;
    if (readback) {
        r->upload_status |= UPLOAD_READ_BACK;
        s->readback_kinds |= 1u << r->kind;
    }
}

static int upload(PsychD9Resources*s,U handle,U level,const void*data,size_t bytes,int verify,int cube){
 if(!ready(s))return fail(s,"resource owner mismatch");
 struct Resource*r=find(s,handle);
 if(!r||(r->kind==PSYCH_D9_RGBA8_TARGET||r->kind==PSYCH_D9_VERTEX_BUFFER||r->kind==PSYCH_D9_INDEX_BUFFER||r->kind==PSYCH_D9_DEPTH_STENCIL)||(IS_CUBE(r->kind)!=cube)||level>=(cube?6u:r->levels)||!data||verify<0||verify>PSYCH_D9_VERIFY_UPLOAD_KIND)return fail(s,"unsupported upload/stale resource");
 U width=r->width>>(cube?0:level),height=r->height>>(cube?0:level);if(!width)width=1;if(!height)height=1;
 int luminance=r->kind==PSYCH_D9_L8_MANAGED||r->kind==PSYCH_D9_L8_MIP;
 int dxt1=r->kind==PSYCH_D9_DXT1_MANAGED||r->kind==PSYCH_D9_DXT1_CUBE,dxt3=r->kind==PSYCH_D9_DXT3_MANAGED||r->kind==PSYCH_D9_DXT3_CUBE,block=dxt1||dxt3||r->kind==PSYCH_D9_DXT5_MANAGED||r->kind==PSYCH_D9_DXT5_CUBE;
 const int signed_uv = r->kind == PSYCH_D9_V8U8;
 const U size = block ? ((width + 3u) / 4u) * ((height + 3u) / 4u) * (dxt1 ? 8u : 16u)
                      : width * height * (luminance ? 1u : signed_uv ? 2u : 4u);
 if (bytes != size || bytes > (cube ? 262144u : 16777216u)) return fail(s, "invalid bounded upload size");
 if(s->null){s->error=NULL;return 0;}
 const U names[]={cube?0x8514:0x8069,0x88ef,0x88ed,0xcf5,0xcf2,0xcf3,0xcf4,0xd05,0xd02,0xd03,0xd04};
 U target=cube?0x8513:0xde1,image=cube?0x8515+level:target;I mip=cube?0:(I)level;
 const U format = luminance ? 0x1903u : signed_uv ? 0x8227u : 0x80e1u; /* RED, RG, BGRA */
 const U type = signed_uv ? 0x1400u : 0x1401u; /* BYTE, UNSIGNED_BYTE */
 if(upload_can_reuse_state(s,r,verify)){
  /* A re-upload of a resource whose first upload passed the checks: no readback and
   * no state queries, which make the driver wait for the GPU. Bindings and unpack state are
   * left at their defaults, which the graphics host relies on and never changes. GL errors
   * are caught at the host's next check. */
  s->glBindTexture(target,r->texture);s->glBindBuffer(0x88ec,0);
  for(unsigned i=3;i<11;i++)s->glPixelStorei(names[i],names[i]==0xcf5||names[i]==0xd05?1:0);
  if(block)s->glCompressedTexSubImage2D(image,mip,0,0,(I)width,(I)height,dxt1?0x83f1:dxt3?0x83f2:0x83f3,(I)bytes,data);
  else s->glTexSubImage2D(image,mip,0,0,(I)width,(I)height,format,type,data);
  for(unsigned i=3;i<11;i++)s->glPixelStorei(names[i],names[i]==0xcf5||names[i]==0xd05?4:0);
  s->glBindTexture(target,0);
  s->error=NULL;return 0;
 }
 verify=upload_needs_readback(s,r,verify);
 if(s->glGetError())return fail(s,"pending GL error");
 unsigned char *result=verify?malloc(bytes):NULL;if(verify&&!result)return fail(s,"readback allocation failed");
 I state[11];
 for(unsigned i=0;i<11;i++)s->glGetIntegerv(names[i],&state[i]);
 s->glBindTexture(target,r->texture);s->glBindBuffer(0x88ec,0);s->glBindBuffer(0x88eb,0);
 for(unsigned i=3;i<11;i++)s->glPixelStorei(names[i],names[i]==0xcf5||names[i]==0xd05?1:0);
 if(block)s->glCompressedTexSubImage2D(image,mip,0,0,(I)width,(I)height,dxt1?0x83f1:dxt3?0x83f2:0x83f3,(I)bytes,data);
 else s->glTexSubImage2D(image,mip,0,0,(I)width,(I)height,format,type,data);
 int error=0;if(verify){if(block)s->glGetCompressedTexImage(image,mip,result);else s->glGetTexImage(image,mip,format,type,result);if(memcmp(result,data,bytes))error=1;}
 if(s->glGetError())error=1;
 free(result);
 for(unsigned i=3;i<11;i++)s->glPixelStorei(names[i],state[i]);
 s->glBindBuffer(0x88ec,(U)state[1]);s->glBindBuffer(0x88eb,(U)state[2]);s->glBindTexture(target,(U)state[0]);
 for(unsigned i=0;i<11;i++){I value=0;s->glGetIntegerv(names[i],&value);if(value!=state[i])error=1;}
 if(s->glGetError())error=1;
 if(error)return fail(s,"GL upload/readback/state restoration failure");
 upload_checked(s,r,verify);
 s->error=NULL;return 0;
}
int psych_d9_resource_upload_level(PsychD9Resources*s,U h,U n,const void*d,size_t size,int verify){return upload(s,h,n,d,size,verify,0);}
int psych_d9_resource_upload_cube(PsychD9Resources*s,U h,U face,const void*d,size_t size,int verify){return upload(s,h,face,d,size,verify,1);}
int psych_d9_resource_upload(PsychD9Resources*s,U handle,const void*data,size_t bytes,int verify){return psych_d9_resource_upload_level(s,handle,0,data,bytes,verify);}
static int create_buffer(PsychD9Resources*s,U bytes,U*out,int index,int dynamic){
 if(!ready(s))return fail(s,"buffer owner mismatch");
 if(!out||((index&&dynamic!=2)?bytes!=26208:dynamic?(!bytes||bytes>(dynamic==1?(1u<<20):393216u)):(bytes!=72&&bytes!=144&&bytes!=864&&bytes!=196608&&bytes!=65536&&bytes!=56000)))return fail(s,"unsupported buffer layout");
 if(!resource_has_room(s))return fail(s,"resource handle budget");
 if(s->null){resource_add(s,(struct Resource){0,0,0,index?PSYCH_D9_INDEX_BUFFER:PSYCH_D9_VERTEX_BUFFER,bytes,1,1,0},out);return 0;}
 if(s->glGetError())return fail(s,"pending GL error");
 /* COPY_WRITE allocates index storage without mutating any VAO's element binding. */
 U target=index?0x8f37:0x8892,binding=index?0x8f37:0x8894;
 I old=0,size=0;s->glGetIntegerv(binding,&old);U buffer=0;s->glGenBuffers(1,&buffer);s->glBindBuffer(target,buffer);s->glBufferData(target,bytes,NULL,dynamic==1?0x88e8:0x88e4);s->glGetBufferParameteriv(target,0x8764,&size);
 int error=!buffer||size!=(I)bytes||s->glGetError();s->glBindBuffer(target,(U)old);I check=0;s->glGetIntegerv(binding,&check);if(check!=old||s->glGetError())error=1;
 if(error){if(buffer)s->glDeleteBuffers(1,&buffer);return fail(s,"GL buffer storage failure");}
 resource_add(s,(struct Resource){0,buffer,0,index?PSYCH_D9_INDEX_BUFFER:PSYCH_D9_VERTEX_BUFFER,bytes,1,1,0},out);return 0;
}
int psych_d9_resource_create_buffer(PsychD9Resources*s,U bytes,U*out){return create_buffer(s,bytes,out,0,0);}
int psych_d9_resource_create_dynamic_buffer(PsychD9Resources*s,U bytes,U*out){return create_buffer(s,bytes,out,0,1);}
int psych_d9_resource_create_index_buffer(PsychD9Resources*s,U bytes,U*out){return create_buffer(s,bytes,out,1,0);}
int psych_d9_resource_create_managed_buffer(PsychD9Resources*s,U bytes,U*out){return create_buffer(s,bytes,out,0,2);}
int psych_d9_resource_create_managed_index_buffer(PsychD9Resources*s,U bytes,U*out){if(bytes&1u)return fail(s,"unsupported buffer layout");return create_buffer(s,bytes,out,1,2);}
int psych_d9_resource_upload_buffer(PsychD9Resources*s,U handle,U offset,const void*data,size_t bytes,int verify){
 if(!ready(s))return fail(s,"buffer owner mismatch");
 struct Resource*r=find(s,handle);if(!r||(r->kind!=PSYCH_D9_VERTEX_BUFFER&&r->kind!=PSYCH_D9_INDEX_BUFFER)||offset||bytes!=r->width||!data||verify<0||verify>PSYCH_D9_VERIFY_UPLOAD_KIND)return fail(s,"invalid buffer upload");
 if(s->null)return 0;
 if(upload_can_reuse_state(s,r,verify)){
  /* Trusted re-upload, as for textures above: no readback or state queries. */
  U target=r->kind==PSYCH_D9_INDEX_BUFFER?0x8f37:0x8892;
  s->glBindBuffer(target,r->texture);s->glBufferSubData(target,0,(intptr_t)bytes,data);s->glBindBuffer(target,0);
  return 0;
 }
 verify=upload_needs_readback(s,r,verify);
 if(s->glGetError())return fail(s,"pending GL error");
 unsigned char*result=verify?malloc(bytes):NULL;if(verify&&!result)return fail(s,"buffer readback allocation failure");
 int index=r->kind==PSYCH_D9_INDEX_BUFFER;U target=index?0x8f37:0x8892,binding=index?0x8f37:0x8894;
 I old=0;s->glGetIntegerv(binding,&old);s->glBindBuffer(target,r->texture);s->glBufferSubData(target,0,(intptr_t)bytes,data);
 int error=0;if(verify){s->glGetBufferSubData(target,0,(intptr_t)bytes,result);if(memcmp(data,result,bytes))error=1;}
 if(s->glGetError())error=1;
 s->glBindBuffer(target,(U)old);I check=0;s->glGetIntegerv(binding,&check);if(check!=old||s->glGetError())error=1;
 free(result);if(error)return fail(s,"GL buffer upload/readback/state failure");
 upload_checked(s,r,verify);
 return 0;
}
int psych_d9_resource_describe(PsychD9Resources*s,U handle,U*kind,U*width,U*height,U*detail,U*name){
 if(!ready(s))return fail(s,"resource owner mismatch");
 struct Resource*r=find(s,handle);
 if(!r||!kind||!width||!height||!detail||!name)return fail(s,"stale resource");
 *kind=r->kind;
 *width=r->width;
 *height=r->height;
 *detail=r->levels;
 *name=r->texture;
 return 0;
}
int psych_d9_resource_release(PsychD9Resources *s, U handle) {
    if (!ready(s)) return fail(s, "resource owner mismatch");
    uint16_t *link = resource_link(s, handle);
    if (!*link) return fail(s, "stale resource");
    const uint16_t row = *link;
    struct Resource *r = &s->rows[row - 1u];
    int error = 0;
    if (!s->null) {
        if (r->framebuffer) s->glDeleteFramebuffers(1, &r->framebuffer);
        if (r->kind == PSYCH_D9_DEPTH_STENCIL)
            s->glDeleteRenderbuffers(1, &r->texture);
        else if (r->kind == PSYCH_D9_VERTEX_BUFFER || r->kind == PSYCH_D9_INDEX_BUFFER)
            s->glDeleteBuffers(1, &r->texture);
        else
            s->glDeleteTextures(1, &r->texture);
        error = s->glGetError() != 0;
    }
    *link = s->links[row - 1u];
    s->links[row - 1u] = s->free_row;
    s->free_row = row;
    memset(r, 0, sizeof *r);
    return error ? fail(s, "GL resource release failure") : 0;
}

int psych_d9_resources_close(PsychD9Resources *s) {
    if (!ready(s)) {
        fail(s, "resource owner mismatch");
        return 2;
    }
    int error = 0;
    for (unsigned i = 0; i < s->rows_used; i++)
        if (s->rows[i].id && psych_d9_resource_release(s, s->rows[i].id)) error = 1;
    free(s);
    return error;
}
