#ifndef RECORD_FIXTURE_H
#include "record_stubs.h"
#endif
#ifndef CPP_SERVICE_ROW
#define CPP_SERVICE_FULL() (cpp_service_count==CPP_SERVICE_CAPACITY)
#define CPP_SERVICE_ROW() (cpp_services[cpp_service_count++])
#endif
#ifndef CPP_DI_LIMIT
#define CPP_DI_LIMIT 16
#endif
/* Only factory-issued 32-bit guest objects. All methods remain guarded until
 * their actual original call sites and contracts have been admitted. */
static struct {uint32_t object,vtable,unknown,unknown_vtable,references,kind,formatted,window,buffer_size,events[16][5];} cpp_di_issued[CPP_DI_LIMIT];
static unsigned cpp_di_count;
static const unsigned char cpp_di_iid[16]={0x30,0x80,0x79,0xbf,0x3a,0x48,0xa2,0x4d,0xaa,0x99,0x5d,0x64,0xed,0x36,0x97,0x00};
static const unsigned char cpp_di_unknown_iid[16]={0,0,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};
static const unsigned char cpp_di_device_iid[16]={0x80,0x10,0xd4,0x54,0x15,0xdc,0x33,0x48,0xa4,0x1b,0x74,0x8f,0x73,0xa3,0x81,0x79};
static const unsigned char cpp_dxdiag_iid[16]={0xb0,0x4c,0x6b,0x9c,0xf8,0x23,0xcc,0x49,0xa3,0xed,0x45,0xa5,0x50,0,0xa6,0xd2};
static const unsigned char cpp_dxdiag_container_iid[16]={0x2f,0x46,0x0f,0x7d,0x64,0x40,0x62,0x48,0xbc,0x7f,0x93,0x3e,0x50,0x58,0xc1,0x0f};
static const unsigned char cpp_d3d9_index_iid[16]={0x5e,0xd6,0x9d,0x7c,0xf7,0xd3,0x29,0x45,0xac,0xee,0x78,0x58,0x30,0xac,0xde,0x35};
static const unsigned char cpp_d3d9_buffer_iid[16]={0xb5,0xb1,0x4b,0xb6,0x70,0xfd,0xf6,0x4d,0xbf,0x91,0x19,0xd0,0xa1,0x24,0x55,0xe3};
static const unsigned char cpp_d3d9_surface_iid[16]={0x3a,0xaf,0xfb,0x0c,0xf6,0x9f,0x9a,0x42,0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b};
static const unsigned char cpp_d3d9_cube_iid[16]={0x81,0x2f,0xf3,0xff,0x53,0xd9,0x3a,0x47,0x92,0x23,0x93,0xd6,0x52,0xab,0xa9,0x3f};
static const unsigned char cpp_d3d9_texture_iid[16]={0x27,0x12,0xc3,0x85,0xe5,0x3d,0x00,0x4f,0x9b,0x3a,0xf1,0x1a,0xc3,0x8c,0x18,0xb5};
static const unsigned char cpp_d3d9_query_iid[16]={0x60,0x14,0x77,0xd9,0x95,0xa6,0x26,0x4f,0xbb,0xd3,0x27,0xb8,0x40,0xb5,0x41,0xcc};
static const unsigned char cpp_d3d9_device_iid[16]={0x96,0x3b,0x22,0xd0,0x7a,0xbf,0xfd,0x43,0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb};
static const unsigned char cpp_d3d9_iid[16]={0xca,0xcb,0xbd,0x81,0xd4,0x64,0x6d,0x42,0xae,0x8d,0xad,0x01,0x47,0xf4,0x27,0x5c};
/* The row that issued `obj`. Object memory is never given back, so an address names at most one
 * row; a row remembered by address and checked to hold it is the one the scan would find. */
/* Which row holds guest object `obj` (as its object or its IUnknown): an index from address to
 * row. Rows get their two addresses only in cpp_di_issue, each from a fresh galloc that is never
 * freed, so an address belongs to at most one row, ever: the index gives the row the full scan
 * of the rows would (it was the scan, with a small cache, and 5% of the game thread's time in the
 * desktop camp, 2026-11-22). A reused row's old addresses stay in the index and are told apart by
 * checking the row; when the index fills, it is rebuilt from the rows. */
#define CPP_DI_INDEX (4u * CPP_DI_LIMIT) /* a power of two, twice the live addresses at most */
_Static_assert((CPP_DI_INDEX & (CPP_DI_INDEX - 1u)) == 0, "CPP_DI_LIMIT must be a power of two");
static uint32_t cpp_di_index_address[CPP_DI_INDEX], cpp_di_index_row[CPP_DI_INDEX], cpp_di_index_used;
static unsigned cpp_di_index_slot(uint32_t obj) { return (uint32_t)(obj * 0x9E3779B1u) >> 16 & (CPP_DI_INDEX - 1u); }
static void cpp_di_index_put(uint32_t obj, unsigned row) {
    unsigned h = cpp_di_index_slot(obj);
    while (cpp_di_index_address[h] && cpp_di_index_address[h] != obj) h = (h + 1u) & (CPP_DI_INDEX - 1u);
    if (!cpp_di_index_address[h]) cpp_di_index_used++;
    cpp_di_index_address[h] = obj;
    cpp_di_index_row[h] = row;
}
static void cpp_di_index_add(unsigned row) {
    if (cpp_di_index_used + 2u > CPP_DI_INDEX / 4u * 3u) { /* rebuild from the rows */
        memset(cpp_di_index_address, 0, sizeof cpp_di_index_address);
        cpp_di_index_used = 0;
        for (unsigned i = 0; i < cpp_di_count; i++) {
            if (i == row) continue;
            cpp_di_index_put(cpp_di_issued[i].object, i);
            if (cpp_di_issued[i].unknown != cpp_di_issued[i].object) cpp_di_index_put(cpp_di_issued[i].unknown, i);
        }
    }
    cpp_di_index_put(cpp_di_issued[row].object, row);
    if (cpp_di_issued[row].unknown != cpp_di_issued[row].object) cpp_di_index_put(cpp_di_issued[row].unknown, row);
}
static int cpp_di_owner(uint32_t obj) {
    if (!obj) return -1;
    /* The object asked for last (mostly the device), then the index; the row is checked either way. */
    static uint32_t last_obj;
    static unsigned last_row;
    unsigned i;
    if (obj == last_obj) {
        i = last_row;
    } else {
        unsigned h = cpp_di_index_slot(obj);
        while (cpp_di_index_address[h] && cpp_di_index_address[h] != obj) h = (h + 1u) & (CPP_DI_INDEX - 1u);
        if (!cpp_di_index_address[h]) return -1;
        i = cpp_di_index_row[h];
        last_obj = obj;
        last_row = i;
    }
    if (i >= cpp_di_count || (cpp_di_issued[i].object != obj && cpp_di_issued[i].unknown != obj)) return -1;
    const uint32_t vt = obj == cpp_di_issued[i].object ? cpp_di_issued[i].vtable : cpp_di_issued[i].unknown_vtable;
    if (!cpp_di_issued[i].references || !process_access(obj, 4, 1) || MEM32(obj) != vt) return -1;
    return (int)i;
}
/* Final release of a Direct3D resource (below, after the fixtures that own the resources). */
static void cpp_di_final_release(unsigned n);
/* Rows freed on a resource's last Release (cpp_resource_free below): a new texture, cube texture,
 * vertex or index buffer takes one of them before a new row. cpp_di_last_row is the row the last
 * cpp_di_issue used. */
static uint32_t cpp_di_free_rows[CPP_DI_LIMIT];
static unsigned cpp_di_free_count, cpp_di_last_row;
static int cpp_di_reusable(unsigned kind){return kind==10||kind==11||kind==13||kind==14;}
static int cpp_di_full(unsigned kind){return cpp_di_count>=CPP_DI_LIMIT&&!(cpp_di_reusable(kind)&&cpp_di_free_count);}
static uint32_t cpp_di_issue(unsigned kind) {
    if(cpp_di_full(kind))lock_stop_at(8,process_crt_target);
    if(kind>21 || kind==3)lock_stop_at(8,process_crt_target);
    unsigned slots=kind>=20?17:kind==19?27:kind>=15?5:kind>=13?14:kind==12?17:kind>=10?22:kind==9?8:kind==8?119:kind==7?17:kind>=5?9:kind==4?5:kind?32:11;uint32_t vt=galloc(4*slots),object=galloc(4),uvt=kind>=4?vt:galloc(12),unknown=kind>=4?object:galloc(4);
    if(!vt||!object||!uvt||!unknown)exit(91);
    for(unsigned i=0;i<slots;i++)MEM32(vt+4*i)=0xfd100000u+kind*0x10000u+4*i;
    if(kind<4)for(unsigned i=0;i<3;i++)MEM32(uvt+4*i)=0xfd130000u+4*i;
    MEM32(object)=vt;MEM32(unknown)=uvt;
    const unsigned row=cpp_di_reusable(kind)&&cpp_di_free_count?cpp_di_free_rows[--cpp_di_free_count]:cpp_di_count++;
    memset(&cpp_di_issued[row],0,sizeof cpp_di_issued[row]);
    cpp_di_issued[row].object=object;cpp_di_issued[row].vtable=vt;
    cpp_di_issued[row].unknown=unknown;cpp_di_issued[row].unknown_vtable=uvt;
    cpp_di_issued[row].references=1;cpp_di_issued[row].kind=kind;
    cpp_di_last_row=row;
    cpp_di_index_add(row);
    /* PSYNX_HEAP_TRACE: how fast the rows go */
    if(row==cpp_di_count-1u&&!(cpp_di_count%1000u)){const char *t=getenv("PSYNX_HEAP_TRACE");if(t&&*t)fprintf(stderr,"objects: %u rows of %u, %u free\n",cpp_di_count,(unsigned)CPP_DI_LIMIT,cpp_di_free_count);}
    return object;
}
static void cpp_di_return(uint32_t ret,uint32_t token,unsigned arity,uint32_t result) {
    uint32_t sp=g_esp;if(!process_access(sp-4,4,3))exit(91);
    MEM32(sp-4)=ret;g_eax=result;g_esp=sp+4*arity;
    if(CPP_SERVICE_FULL())exit(91);
    uint32_t *row=CPP_SERVICE_ROW();row[0]=token;row[1]=sp-4;row[2]=ret;
    row[3]=MEM32(sp);row[4]=arity>=2?MEM32(sp+4):0;row[5]=arity>=3?MEM32(sp+8):0;row[6]=result;row[7]=g_esp;
}
static void cpp_di_iunknown(uint32_t site,uint32_t ret,uint32_t token) {
    unsigned family=(token-0xfd100000u)>>16,slot=(token&0xffffu)/4;
    if(family>20 || (token&0xffffu)!=slot*4 || slot>2 || ret!=site+2 || !process_access(g_esp,4,1))lock_stop_at(9,site);
    uint32_t obj=MEM32(g_esp);int n=cpp_di_owner(obj);if(n<0)lock_stop_at(9,site);
    unsigned expected=cpp_di_issued[n].object==obj?cpp_di_issued[n].kind:3;
    uint32_t vt=expected==3?cpp_di_issued[n].unknown_vtable:cpp_di_issued[n].vtable;
    unsigned arity=slot?1:3;uint32_t result=0;
    if(family!=expected || !process_access(vt+4*slot,4,1) || MEM32(vt+4*slot)!=token ||
       !process_access(g_esp,4*arity,1) || !process_access(g_esp-4,4,3))lock_stop_at(9,site);
    if(slot==2){result=--cpp_di_issued[n].references;if(cpp_di_issued[n].kind==12)++result;if(!cpp_di_issued[n].references){cpp_di_issued[n].window=0;cpp_di_issued[n].buffer_size=0;memset(cpp_di_issued[n].events,0,sizeof cpp_di_issued[n].events);cpp_di_final_release((unsigned)n);}}
    else {
        if(cpp_di_issued[n].references>=UINT32_MAX-(cpp_di_issued[n].kind==12))lock_stop_at(9,site);
        if(slot==1){result=++cpp_di_issued[n].references;if(cpp_di_issued[n].kind==12)++result;}
        else {
            uint32_t guid=MEM32(g_esp+4),out=MEM32(g_esp+8),value=0;
            if(!process_access(guid,16,1)||!process_access(out,4,3))lock_stop_at(9,site);
            const void *g=(const void *)XBOX_PTR(guid);static const unsigned char zero[16]={0};
            if(!memcmp(g,cpp_di_unknown_iid,16))value=cpp_di_issued[n].unknown;
            else if(!memcmp(g,cpp_di_issued[n].kind==14?cpp_d3d9_index_iid:cpp_di_issued[n].kind==13?cpp_d3d9_buffer_iid:(cpp_di_issued[n].kind==12||cpp_di_issued[n].kind==20)?cpp_d3d9_surface_iid:cpp_di_issued[n].kind==11?cpp_d3d9_cube_iid:cpp_di_issued[n].kind==10?cpp_d3d9_texture_iid:cpp_di_issued[n].kind==9?cpp_d3d9_query_iid:cpp_di_issued[n].kind==8?cpp_d3d9_device_iid:cpp_di_issued[n].kind==7?cpp_d3d9_iid:cpp_di_issued[n].kind>=5?cpp_dxdiag_container_iid:cpp_di_issued[n].kind==4?cpp_dxdiag_iid:cpp_di_issued[n].kind?cpp_di_device_iid:cpp_di_iid,16))value=cpp_di_issued[n].object;
            else if(!memcmp(g,zero,16))result=0x80004002u;
            else lock_stop_at(9,site);
            if(value)++cpp_di_issued[n].references;MEM32(out)=value;
        }
    }
    cpp_di_return(ret,token,arity,result);
}
static uint32_t cpp_dinput_factory(uint32_t sp) {
    uint32_t module=MEM32(sp+4),version=MEM32(sp+8),guid=MEM32(sp+12),out=MEM32(sp+16),outer=MEM32(sp+20);
    if(outer && (cpp_di_owner(outer)<0 || !out || version!=0x800))lock_stop_at(8,process_crt_target);
    if(!out)return 0x80004003u;
    if(!process_access(out,4,3)||!process_access(guid,16,1)||module!=PROCESS_IMAGE_BASE||
       (version!=0x700 && version!=0x800))lock_stop_at(8,process_crt_target);
    uint32_t result=version==0x700?0x80070481u:memcmp((const void *)XBOX_PTR(guid),cpp_di_iid,16)?0x80004002u:0;
    static const unsigned char zero[16]={0};
    if(memcmp((const void *)XBOX_PTR(guid),cpp_di_iid,16) && memcmp((const void *)XBOX_PTR(guid),zero,16))lock_stop_at(8,process_crt_target);
    if(outer && memcmp((const void *)XBOX_PTR(guid),cpp_di_iid,16))lock_stop_at(8,process_crt_target);
    if(result || outer){MEM32(out)=0;return result;}
    MEM32(out)=cpp_di_issue(0);return 0;
}

#ifdef SH2_DXDIAG_PROFILE
#include "ole_fixture.h"
#include "dxdiag_fixture.h"
#endif
#ifdef SH2_D3D9_IDENTITY
#include "d3d9_identifier_fixture.h"
#endif
#ifdef SH2_D3D9_CAPS
#include "d3d9_caps_fixture.h"
#endif
#ifdef SH2_D3D9_DEVICE
#include "d3d9_device_fixture.h"
#endif
#ifdef SH2_D3D9_TEXTURES
#include "d3d9_texture_fixture.h"
#endif
#ifdef SH2_D3D9_CUBES
#include "d3d9_cube_fixture.h"
#endif
#ifdef SH2_D3D9_BUFFERS
#include "d3d9_buffer_fixture.h"
#endif
#ifdef SH2_D3DX_BUFFER
#include "d3dx_buffer_fixture.h"
#include "d3d9_decl_fixture.h"
#include "d3d9_shader_fixture.h"
#include "d3dx_constant_table_fixture.h"
#include "openal_fixture.h"
#endif
#ifdef SH2_WHOLE_GAME
#include "dinput_device_fixture.h"
#endif
#if defined(SH2_D3D9_TEXTURES) && defined(SH2_WHOLE_GAME)
static void cpp_resource_sweep(void);
#include "d3d9_surface_fixture.h"
#include "d3d9_state_fixture.h"
#include "d3d9_frame_fixture.h"
#endif
#if defined(SH2_D3D9_TEXTURES) && defined(SH2_WHOLE_GAME) && defined(SH2_D3D9_CUBES) && defined(SH2_D3D9_BUFFERS)
/* The last Release of a texture, cube texture, vertex or index buffer frees its guest storage and
 * its host resource and releases its device reference, as Direct3D 9 does; before, every one the
 * game ever made stayed, and walking round the camp ran the guest heap out (build/project/notes/m7.md).
 * The device keeps its own reference to what is bound to a sampler stage, a stream or the
 * indices, so an object released while bound is freed when the last of those bindings goes
 * (cpp_resource_sweep, after each SetTexture, SetStreamSource and SetIndices). The row is then
 * reused (cpp_di_issue); the object's own small COM block stays, so its address never comes back
 * as another object's, and a late call through it finds no row and stops. */
#define CPP_RELEASED_BOUND 256u
static uint32_t cpp_released_bound[CPP_RELEASED_BOUND];
static unsigned cpp_released_bound_count;
static int cpp_resource_bound(unsigned n) {
    for (unsigned i = 0; i < CPP_SAMPLERS; i++) if (cpp_bound_texture[i] == (int)n) return 1;
    for (unsigned i = 0; i < CPP_STREAMS; i++) if (cpp_stream[i].buffer == (int)n) return 1;
    return cpp_bound_indices == (int)n;
}
static void cpp_resource_free(unsigned n) {
    const uint32_t kind = cpp_di_issued[n].kind;
    uint32_t handle = 0; int parent = -1;
    if (kind == 10) {
        for (unsigned level = 0; level < 12u; level++) { gfree(cpp_texture_buffers[n][level]); cpp_texture_buffers[n][level] = 0; }
        cpp_texture_storage[n] = 0; handle = cpp_texture_host[n]; cpp_texture_host[n] = 0; parent = cpp_texture_parent[n];
    } else if (kind == 11) {
        for (unsigned face = 0; face < 6u; face++) { gfree(cpp_cube_storage[n][face]); cpp_cube_storage[n][face] = 0; }
        handle = cpp_cube_host[n]; cpp_cube_host[n] = 0; parent = cpp_cube_parent[n];
    } else {
        gfree(cpp_buffer_storage[n]); cpp_buffer_storage[n] = 0;
        handle = cpp_buffer_host[n]; cpp_buffer_host[n] = 0; parent = cpp_buffer_parent[n];
    }
    if (handle && !window_host_request(12, handle, 0, NULL)) lock_stop_at(9, cpp_di_issued[n].object);
    /* The device's reference goes with the host resource. Each fixture's last Release (and the
     * texture surface path) releases the host resource and the device reference together and
     * leaves the handle at 0; only a resource still holding its handle gives the reference back
     * here. Doing it again here took two references per freed resource, so after enough of them
     * the device itself looked released (hardware v22, 2026-11-21: a refused Release of an index
     * buffer after a few minutes of play). */
    if (handle && parent >= 0 && cpp_di_issued[parent].references > 1u) --cpp_di_issued[parent].references;
    /* The row's state goes with it, and the row is used again for the next one of these kinds. */
    if (kind == 10) {
        cpp_texture_parent[n] = -1; cpp_texture_managed[n] = cpp_texture_locked[n] = cpp_texture_bulk[n] = 0;
        cpp_texture_usage[n] = cpp_texture_pool[n] = cpp_texture_levels[n] = cpp_texture_width[n] = cpp_texture_height[n] = 0;
        memset(cpp_texture_pitches[n], 0, sizeof cpp_texture_pitches[n]);
        memset(cpp_level_surface_object[n], 0, sizeof cpp_level_surface_object[n]);
    } else if (kind == 11) {
        cpp_cube_parent[n] = -1; cpp_cube_locks[n] = 0;
        memset(cpp_cube_surfaces[n], 0, sizeof cpp_cube_surfaces[n]);
        cpp_cube_size[n] = cpp_cube_format[n] = cpp_cube_pitch[n] = cpp_cube_bytes[n] = 0;
    } else {
        cpp_buffer_parent[n] = -1; cpp_buffer_locked[n] = 0; cpp_buffer_readonly[n] = 0;
        cpp_buffer_size[n] = cpp_buffer_fvf[n] = cpp_buffer_index[n] = cpp_buffer_usage[n] = cpp_buffer_pool[n] = 0;
    }
    cpp_di_free_rows[cpp_di_free_count++] = n;
}
static void cpp_di_final_release(unsigned n) {
    const uint32_t kind = cpp_di_issued[n].kind;
    if (kind != 10 && kind != 11 && kind != 13 && kind != 14) return;
    if (!cpp_resource_bound(n)) { cpp_resource_free(n); return; }
    if (cpp_released_bound_count == CPP_RELEASED_BOUND) lock_stop_at(9, cpp_di_issued[n].object);
    cpp_released_bound[cpp_released_bound_count++] = n;
}
static void cpp_resource_sweep(void) {
    for (unsigned i = 0; i < cpp_released_bound_count;) {
        const unsigned n = cpp_released_bound[i];
        if (cpp_di_issued[n].references || cpp_resource_bound(n)) { i++; continue; } /* taken again, or still bound */
        cpp_resource_free(n);
        cpp_released_bound[i] = cpp_released_bound[--cpp_released_bound_count];
    }
}
#elif defined(SH2_D3D9_TEXTURES) && defined(SH2_WHOLE_GAME)
static void cpp_di_final_release(unsigned n) { (void)n; }
static void cpp_resource_sweep(void) {}
#else
static void cpp_di_final_release(unsigned n) { (void)n; }
#endif
#ifndef CPP_DEVICE_TOKEN
#define CPP_DEVICE_TOKEN 1
static uint32_t cpp_device_token;
#endif
static void psychonauts_dinput_call_host(uint32_t site,uint32_t ret,uint32_t token) {
    cpp_device_token=token;
#ifdef SH2_D3D9_TEXTURES
#ifdef SH2_WHOLE_GAME
    if(cpp_d3d9_surface_call(site,ret,token))return;
    if(cpp_d3d9_level_surface_call(site,ret,token))return;
    if(cpp_d3d9_target_call(site,ret,token))return;
    if(cpp_d3d9_frame_call(site,ret,token))return;
    if(cpp_d3d9_state_call(site,ret,token))return;
#endif
    if(cpp_d3d9_texture_call(site,ret,token))return;
#ifdef SH2_D3D9_BUFFERS
    if(cpp_d3d9_buffer_call(site,ret,token))return;
#endif
#ifdef SH2_D3DX_BUFFER
    if(cpp_d3dx_buffer_call(site,ret,token))return;
    if(cpp_d3d9_decl_call(site,ret,token))return;
    if(cpp_d3d9_shader_call(site,ret,token))return;
    if(cpp_d3dx_constant_call(site,ret,token))return;
    if(cpp_openal_call(site,ret,token))return;
#endif
#ifdef SH2_D3D9_CUBES
    if(cpp_d3d9_cube_call(site,ret,token))return;
#endif
#endif
#ifdef SH2_D3D9_DEVICE
    if(cpp_d3d9_device_call(site,ret,token))return;
#endif
#ifdef SH2_D3D9_CAPS
    if(cpp_d3d9_caps_call(site,ret,token))return;
#endif
#ifdef SH2_D3D9_IDENTITY
    if(cpp_d3d9_identifier_call(site,ret,token))return;
#endif
#ifdef SH2_DXDIAG_PROFILE
    if(cpp_dxdiag_call(site,ret,token))return;
#endif
#ifdef SH2_WHOLE_GAME
    if(cpp_input_device_call(site,ret,token))return;
#endif
    uint32_t sp=g_esp;
    static const uint32_t calls[][4]={CPP_DINPUT_CALLS};const uint32_t *call=NULL;
    for(unsigned i=0;i<sizeof calls/sizeof *calls;i++)if(calls[i][0]==site){call=calls[i];break;}
    if(!call){cpp_di_iunknown(site,ret,token);return;}
    if(ret!=site+2 || !process_access(sp,4*call[1],1))lock_stop_at(9,site);
    unsigned arity=call[1],slot=call[2],kind=call[3],n;uint32_t result=0;uint32_t obj=MEM32(sp),vt=0;
    for(n=0;n<cpp_di_count;n++)if(cpp_di_issued[n].object==obj && cpp_di_issued[n].references && cpp_di_issued[n].kind==kind){vt=cpp_di_issued[n].vtable;break;}
    if(!vt || !process_access(obj,4,1) || MEM32(obj)!=vt || !process_access(vt+4*slot,4,1) ||
       MEM32(vt+4*slot)!=(0xfd100000u+kind*0x10000u)+4*slot || token!=(0xfd100000u+kind*0x10000u)+4*slot || !process_access(sp-4,4,3))lock_stop_at(9,site);
    if(slot==4){
        if(MEM32(sp+4)!=4 || MEM32(sp+8)!=0x402b00 || MEM32(sp+12)!=0 || MEM32(sp+16)!=1 ||
           window_host_request(4,0,0,NULL)!=1)lock_stop_at(9,site);
    } else if(slot==7){
        if(!cpp_di_issued[n].window || !cpp_di_issued[n].formatted || window_host_request(5,0,0,NULL)!=1)lock_stop_at(9,site);
        result=0x80070005u; /* actual owned SDL window lacks focus; captured Windows foreground denial */
    } else if(slot==6){
        uint32_t value=MEM32(sp+8);
        if(MEM32(sp+4)!=1 || !cpp_di_issued[n].window || !process_access(value,20,1) || MEM32(value)!=20 ||
           MEM32(value+4)!=16 || MEM32(value+8) || MEM32(value+12) || MEM32(value+16)!=16)lock_stop_at(9,site);
        cpp_di_issued[n].buffer_size=16;memset(cpp_di_issued[n].events,0,sizeof cpp_di_issued[n].events);
    } else if(slot==13){
        if(!cpp_di_issued[n].formatted || !cpp_window_wire[0] || MEM32(sp+4)!=cpp_window_wire[4] ||
           MEM32(sp+8)!=(kind==2?5:6) || MEM32(g_fs_base+0x24)!=cpp_window_wire[6] || !window_host_request(2,0,0,NULL))lock_stop_at(9,site);
        cpp_di_issued[n].window=MEM32(sp+4);
    } else if(slot==11){
        static const unsigned char key[16]={0x20,0x82,0x72,0x55,0x3c,0xd3,0xcf,0x11,0xbf,0xc7,0x44,0x45,0x53,0x54,0,0};
        uint32_t fmt=MEM32(sp+4);unsigned mouse=kind==2,count=mouse?7:256;
        if(!process_access(fmt,24,1) || MEM32(fmt)!=24 || MEM32(fmt+4)!=16 || MEM32(fmt+8)!=2 ||
           MEM32(fmt+12)!=(mouse?16:256) || MEM32(fmt+16)!=count)lock_stop_at(9,site);
        uint32_t objects=MEM32(fmt+20);if(!process_access(objects,16*count,1))lock_stop_at(9,site);
        for(unsigned i=0;i<count;i++){
            uint32_t row=objects+16*i,guid=MEM32(row),offset=i,type=0x8000000cu+(i<<8);
            unsigned char expected[16];memcpy(expected,key,16);
            if(mouse){offset=i<3?4*i:i+9;type=(i<3?0x00ffff03u:0x00ffff0cu)|((i==2||i>=5)?0x80000000u:0);
                static const unsigned char axis[16]={0xe0,0x02,0x6d,0xa3,0xf3,0xc9,0xcf,0x11,0xbf,0xc7,0x44,0x45,0x53,0x54,0,0};
                memcpy(expected,axis,16);expected[0]+=(unsigned char)i;
            }
            if(MEM32(row+4)!=offset || MEM32(row+8)!=type || MEM32(row+12)!=0)lock_stop_at(9,site);
            if(mouse&&i>=3){if(guid)lock_stop_at(9,site);}
            else if(!process_access(guid,16,1) || memcmp((const void *)XBOX_PTR(guid),expected,16))lock_stop_at(9,site);
        }
        cpp_di_issued[n].formatted=1;
    } else {
        static const unsigned char keyboard[16]={0x61,0x2b,0x1d,0x6f,0xa0,0xd5,0xcf,0x11,0xbf,0xc7,0x44,0x45,0x53,0x54,0,0};
        uint32_t guid=MEM32(sp+4),out=MEM32(sp+8);
        if(MEM32(sp+12) || !process_access(guid,16,1) || !process_access(out,4,3) ||
           (MEM8(guid)!=(site==0x402896?0x60:0x61) || memcmp((const void *)XBOX_PTR(guid+1),keyboard+1,15)) || cpp_di_count>=CPP_DI_LIMIT || !window_host_request(2,0,0,NULL))lock_stop_at(9,site);
        unsigned device_kind=site==0x402896?2:1;MEM32(out)=cpp_di_issue(device_kind);
    }
    cpp_di_return(ret,token,arity,result);
}
/* Called by generated code in place of an indirect CALL through a COM table. */
void psychonauts_dinput_call(uint32_t site,uint32_t ret,uint32_t token) {
#ifdef SH2_WHOLE_GAME
    /* With the whole game linked, a register call whose target is a proven function entry is an
     * ordinary call into original code: push the return address and run it. Only host tokens
     * (COM methods) go on to the host handlers below. */
    {
        recomp_func_t guest=recomp_lookup(token);
        if(!guest)guest=bulk_lookup(token);
        if(guest) {
            if(!process_access(g_esp-4u,4,3))lock_stop_at(9,site);
            PUSH32(g_esp,ret);
            RECOMP_ABI_CALL(token,guest);
            return;
        }
    }
#endif
    rec_call_begin(token,ret);
    psychonauts_dinput_call_host(site,ret,token);
    rec_call_end(ret);
}
