/* The game's sound DLLs in the game program (roadmap M6 step 2): isactwin.dll (the ISACT sound
 * engine) and AudioDrv.dll (its OpenAL output), translated with the game by tools/sound/build_dlls.py
 * and linked with their own dispatch table (sound_lookup, consulted after the whole-game table).
 *
 * Mapping (game_create_process, game_loader.h): each DLL's image, relocated by that build to the base it was
 * translated for (isactwin 0x30000000, AudioDrv 0x30100000), is read from
 * $PSYCHONAUTS_SOUND_DLLS/<name>/Psychonauts.dll (the prepared file) and copied into guest memory
 * like the executable: headers, then each section's raw data, the rest zero. Sections keep their
 * permissions (process_dll_regions; process_access consults them).
 *
 * Imports: every DLL import gets a token of its own in 0xFC000000 + 16 n. A call runs the sound
 * service for that name when there is one (below: what the DLLs' statically linked C runtime and
 * their audio need); otherwise, when the game imports the same function (same DLL and name or
 * ordinal, DLL names without case), the game's host answer for it (its token from the game's own
 * import address table); otherwise the run stops with the import's name. What the DLLs need
 * beyond the game is found that way.
 *
 * Start: Windows runs each DLL's entry point (DLL_PROCESS_ATTACH) before the executable's; here
 * they run when the game first calls into a DLL (AudioDrv's RetrieveISACTRenderInterface, 0x68B23C),
 * AudioDrv first, as Windows orders them by dependency. That is later in time than on Windows; the
 * DLLs' start-up touches only their own state and the process services both share.
 *
 * Exports: the game's import slots keep their tokens. AudioDrv #3 (RetrieveISACTRenderInterface)
 * and isactwin #2 (RetrieveISACTInterface), both cdecl, call the DLL's export and return its
 * result.
 *
 * Included only in whole-game game-program builds with SH2_SOUND_DLLS, after the qsort callback
 * helper's includes (it uses rec_callback and the lookups).
 */
#ifndef SOUND_DLL_FIXTURE_H
#define SOUND_DLL_FIXTURE_H
#include "sha256.h"

#define SOUND_DLLS 2u
#define SOUND_UNBOUND_TOKEN 0xfc000000u
#define SOUND_UNBOUND_LIMIT 512u
/* file: the DLL in the game folder; original: its SHA-256 (the Steam release); prepared: the
 * SHA-256 of the image relocated to `base`, as tools/pipeline/prepare_dll.py makes it and the
 * translation was made from. */
static const struct {const char *name;uint32_t base;uint32_t export_ordinal;const char *file,*original,*prepared;} sound_dlls[SOUND_DLLS]={
    {"AudioDrv",0x30100000u,3u,"AudioDrv.dll", /* RetrieveISACTRenderInterface; AudioDrv starts first */
     "88e8ee8f56522f9e1486a55940c6b266d2a89d0f9fd5a3cb3f9d67f91060b0ba",
     "6185dd3c16677b464a3a9713fd30e18516c200e7c3892fb7c1c73f74746bfcfe"},
    {"isactwin",0x30000000u,2u,"isactwin.dll", /* RetrieveISACTInterface */
     "e8d07198cf337354eaa4d8fc3760d9d4f69bf3ab00ea9a04b335b3d46d82d17c",
     "cdaf36f1f3495b46a96bdcbd15a827f6d7403206f328fe49c655b95c79a61e40"},
};
static uint32_t sound_dll_entry[SOUND_DLLS],sound_dll_export[SOUND_DLLS];
static int sound_dlls_attached;
static char sound_unbound[SOUND_UNBOUND_LIMIT][80];   /* "DLL!name" of import n */
static uint32_t sound_import_game[SOUND_UNBOUND_LIMIT]; /* the game's token for it, or 0 */
static unsigned sound_unbound_count;
static uint32_t sound_unbound_called;
static recomp_func_t process_lookup_host(uint32_t va); /* crt_lock_fixture.h: the game's tokens */

static void sound_fail(const char *what,const char *dll) {
    fprintf(stderr,"sound DLLs: %s%s%s\n",what,dll?": ":"",dll?dll:"");
    exit(91);
}
static uint16_t sound_le16(const uint8_t *p){return (uint16_t)(p[0]|p[1]<<8);}
static uint32_t sound_le32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}

/* A guest string inside an image at `va`, bounded. */
static const char *sound_image_string(uint32_t va,uint32_t limit) {
    for(uint32_t i=0;i<limit;i++){if(!process_access(va+i,1,1))return NULL;if(!MEM8(va+i))return (const char *)XBOX_PTR(va);}
    return NULL;
}

/* The import directory of the image at `base`: calls `each` for every entry with its slot. */
typedef void (*sound_import_visit)(const char *dll,const char *name,uint32_t ordinal,uint32_t slot,void *context);
static void sound_walk_imports(uint32_t base,sound_import_visit each,void *context,const char *label) {
    if(!process_access(base,0x40,1))sound_fail("no image headers",label);
    const uint32_t pe=base+MEM32(base+0x3c);
    if(!process_access(pe,0xf8,1)||MEM32(pe)!=0x00004550u)sound_fail("bad PE header",label);
    const uint32_t directory=MEM32(pe+0x80);
    if(!directory)return;
    for(uint32_t d=base+directory;;d+=20){
        if(!process_access(d,20,1))sound_fail("import directory outside the image",label);
        const uint32_t names=MEM32(d),dll_name=MEM32(d+12),slots=MEM32(d+16);
        if(!dll_name&&!slots)return;
        const char *dll=sound_image_string(base+dll_name,64);if(!dll)sound_fail("bad import DLL name",label);
        const uint32_t lookup=base+(names?names:slots);
        for(uint32_t i=0;;i++){
            if(!process_access(lookup+4*i,4,1)||!process_access(base+slots+4*i,4,1))sound_fail("import table outside the image",label);
            const uint32_t entry=MEM32(lookup+4*i);
            if(!entry)break;
            if(entry&0x80000000u)each(dll,NULL,entry&0xffffu,base+slots+4*i,context);
            else{const char *name=sound_image_string(base+entry+2,128);if(!name)sound_fail("bad import name",label);each(dll,name,0,base+slots+4*i,context);}
        }
    }
}

struct sound_bind {const char *dll,*name;uint32_t ordinal,token;};
static void sound_find_game_token(const char *dll,const char *name,uint32_t ordinal,uint32_t slot,void *context) {
    struct sound_bind *want=context;
    if(want->token||strcasecmp(dll,want->dll))return;
    if(name?(want->name&&!strcmp(name,want->name)):(!want->name&&ordinal==want->ordinal))want->token=MEM32(slot);
}
static unsigned sound_game_shared;
static void sound_bind_import(const char *dll,const char *name,uint32_t ordinal,uint32_t slot,void *context) {
    (void)context;
    struct sound_bind want={dll,name,ordinal,0};
    sound_walk_imports(0x400000u,sound_find_game_token,&want,"Psychonauts.exe");
    if(sound_unbound_count==SOUND_UNBOUND_LIMIT)sound_fail("too many imports",dll);
    if(name)snprintf(sound_unbound[sound_unbound_count],sizeof *sound_unbound,"%s!%s",dll,name);
    else snprintf(sound_unbound[sound_unbound_count],sizeof *sound_unbound,"%s!#%u",dll,ordinal);
    sound_import_game[sound_unbound_count]=want.token;
    sound_game_shared+=want.token!=0;
    MEM32(slot)=SOUND_UNBOUND_TOKEN+16u*sound_unbound_count++;
}

/* The export with `ordinal` of the image at `base`. */
static uint32_t sound_export(uint32_t base,uint32_t ordinal,const char *label) {
    const uint32_t pe=base+MEM32(base+0x3c),directory=MEM32(pe+0x78);
    if(!directory||!process_access(base+directory,40,1))sound_fail("no export directory",label);
    const uint32_t first=MEM32(base+directory+16),count=MEM32(base+directory+20),functions=MEM32(base+directory+28);
    if(ordinal<first||ordinal-first>=count||!process_access(base+functions+4*(ordinal-first),4,1))sound_fail("no such export",label);
    const uint32_t rva=MEM32(base+functions+4*(ordinal-first));
    if(!rva)sound_fail("empty export",label);
    return base+rva;
}

static int sound_hash_is(const uint8_t *data,size_t size,const char *hex){
    uint8_t hash[32];sha256(data,size,hash);
    for(unsigned i=0;i<32;i++){unsigned byte;if(sscanf(hex+2*i,"%2x",&byte)!=1||byte!=hash[i])return 0;}
    return 1;
}
/* The game's own DLL, relocated to `base` here, the same steps as tools/pipeline/prepare_dll.py:
 * every HIGHLOW base relocation moves by the delta, then the header's ImageBase. The result
 * must be byte for byte the image the translation was made from (its SHA-256). */
static void sound_dll_relocate(uint8_t *data,long length,unsigned k,const char *path){
    if(!sound_hash_is(data,(size_t)length,sound_dlls[k].original))sound_fail("not the supported (Steam) version of this DLL",path);
    const uint32_t pe=sound_le32(data+0x3c);
    if((uint64_t)pe+0xf8>(uint64_t)length||sound_le32(data+pe)!=0x00004550u)sound_fail("not a PE image",path);
    const unsigned sections=sound_le16(data+pe+6),optional=sound_le16(data+pe+20);
    const uint8_t *table=data+pe+24+optional;
    if(optional<96+6*8||(uint64_t)(table-data)+40ull*sections>(uint64_t)length)sound_fail("bad headers",path);
    const uint32_t old_base=sound_le32(data+pe+24+28),delta=sound_dlls[k].base-old_base;
    const uint32_t reloc_rva=sound_le32(data+pe+24+96+5*8),reloc_size=sound_le32(data+pe+24+96+5*8+4);
    long offset_of_rva_result=-1;
    #define SOUND_RVA_OFFSET(rva) do{offset_of_rva_result=-1;for(unsigned s_=0;s_<sections;s_++){const uint8_t *r_=table+40*s_; \
        const uint32_t va_=sound_le32(r_+12),raw_=sound_le32(r_+16),ptr_=sound_le32(r_+20); \
        if((rva)>=va_&&(rva)-va_<raw_){offset_of_rva_result=(long)(ptr_+((rva)-va_));break;}}}while(0)
    SOUND_RVA_OFFSET(reloc_rva);
    if(offset_of_rva_result<0||(uint64_t)offset_of_rva_result+reloc_size>(uint64_t)length)sound_fail("relocations outside the file",path);
    const uint8_t *block=data+offset_of_rva_result,*end=block+reloc_size;
    while(block+8<=end){
        const uint32_t page=sound_le32(block),size=sound_le32(block+4);
        if(size<8||block+size>end)sound_fail("bad relocation block",path);
        for(const uint8_t *e=block+8;e+2<=block+size;e+=2){
            const unsigned entry=sound_le16(e),type=entry>>12;
            if(type==0)continue;
            if(type!=3)sound_fail("relocation type not implemented",path);
            SOUND_RVA_OFFSET(page+(entry&0xfffu));
            if(offset_of_rva_result<0||offset_of_rva_result+4>length)sound_fail("relocation outside the file",path);
            uint8_t *word=data+offset_of_rva_result;
            const uint32_t value=sound_le32(word)+delta;
            word[0]=(uint8_t)value;word[1]=(uint8_t)(value>>8);word[2]=(uint8_t)(value>>16);word[3]=(uint8_t)(value>>24);
        }
        block+=size;
    }
    #undef SOUND_RVA_OFFSET
    uint8_t *image_base=data+pe+24+28;const uint32_t base=sound_dlls[k].base;
    image_base[0]=(uint8_t)base;image_base[1]=(uint8_t)(base>>8);image_base[2]=(uint8_t)(base>>16);image_base[3]=(uint8_t)(base>>24);
    if(!sound_hash_is(data,(size_t)length,sound_dlls[k].prepared))sound_fail("the relocated DLL differs from the translated one",path);
}
/* Copies each DLL's image into guest memory and binds its imports (game_loader.h). The image is
 * the prepared file in $PSYCHONAUTS_SOUND_DLLS/<name>/Psychonauts.dll when that folder is given
 * (desktop builds and replay checks), otherwise the game folder's own DLL relocated here (the
 * Switch: a released program carries no copy of the game's files). */
static void sound_dll_map(uint8_t *arena) {
    const char *folder=getenv("PSYCHONAUTS_SOUND_DLLS");
    const char *game=getenv("PSYCHONAUTS_GAME_ROOT");
    if(!game||!*game)game="game";
    for(unsigned k=0;k<SOUND_DLLS;k++){
        char path[4096];
        const int prepared=folder&&*folder;
        if(prepared?snprintf(path,sizeof path,"%s/%s/Psychonauts.dll",folder,sound_dlls[k].name)>=(int)sizeof path:
                    snprintf(path,sizeof path,"%s/%s",game,sound_dlls[k].file)>=(int)sizeof path)sound_fail("path too long",sound_dlls[k].name);
        FILE *file=fopen(path,"rb");if(!file)sound_fail(prepared?"cannot open the prepared image":"cannot open the game's DLL",path);
        if(fseek(file,0,SEEK_END))sound_fail("cannot read",path);
        const long length=ftell(file);if(length<0x200||length>0x1000000||fseek(file,0,SEEK_SET))sound_fail("bad size",path);
        uint8_t *data=malloc((size_t)length);
        if(!data||fread(data,1,(size_t)length,file)!=(size_t)length)sound_fail("cannot read",path);
        fclose(file);
        if(!prepared){
            sound_dll_relocate(data,length,k,path);
            fprintf(stderr,"sound DLLs: %s relocated from the game folder, identical to the translated image\n",sound_dlls[k].file);
        }
        if(data[0]!='M'||data[1]!='Z')sound_fail("not an executable image",path);
        const uint32_t pe=sound_le32(data+0x3c);
        if((uint64_t)pe+0xf8>(uint64_t)length||sound_le32(data+pe)!=0x00004550u||sound_le16(data+pe+4)!=0x14cu)sound_fail("not a 32-bit PE image",path);
        const unsigned sections=sound_le16(data+pe+6),optional=sound_le16(data+pe+20);
        const uint32_t base=sound_le32(data+pe+24+28),size=sound_le32(data+pe+24+56),headers=sound_le32(data+pe+24+60);
        if(base!=sound_dlls[k].base||!size||size>0x100000u||headers>size||headers>(uint32_t)length)sound_fail("image is not prepared for its base",path);
        const uint32_t rounded=(size+0xfffu)&~0xfffu;
        if(guest_memory_protect(arena,base,rounded,PROT_READ|PROT_WRITE))sound_fail("cannot commit the image",path);
        memcpy(arena+base,data,headers);
        const uint8_t *table=data+pe+24+optional;
        if((uint64_t)(table-data)+40ull*sections>(uint64_t)length)sound_fail("section table outside the file",path);
        if(process_dll_region_count+sections+1>sizeof process_dll_regions/sizeof *process_dll_regions)sound_fail("too many sections",path);
        process_dll_regions[process_dll_region_count].va=base;process_dll_regions[process_dll_region_count].size=(headers+0xfffu)&~0xfffu;
        process_dll_regions[process_dll_region_count++].permissions=1u;
        for(unsigned s=0;s<sections;s++){
            const uint8_t *row=table+40*s;
            const uint32_t virtual_size=sound_le32(row+8),rva=sound_le32(row+12),raw_size=sound_le32(row+16),raw=sound_le32(row+20),flags=sound_le32(row+36);
            const uint32_t span=virtual_size?virtual_size:raw_size,copy=raw_size<span?raw_size:span;
            if((uint64_t)rva+span>size||(uint64_t)raw+copy>(uint64_t)length)sound_fail("section outside the image",path);
            memcpy(arena+base+rva,data+raw,copy);
            process_dll_regions[process_dll_region_count].va=base+rva;
            process_dll_regions[process_dll_region_count].size=(span+0xfffu)&~0xfffu;
            process_dll_regions[process_dll_region_count++].permissions=
                ((flags&0x40000000u)?1u:0u)|((flags&0x80000000u)?2u:0u)|((flags&0x20000000u)?4u:0u);
        }
        free(data);
        sound_dll_entry[k]=base+sound_le32(arena+base+pe+24+16);
    }
}

/* Bind imports and exports after mapping, before the recorder makes the IAT read-only. */
static void sound_dlls_bind(void) {
    for(unsigned k=0;k<SOUND_DLLS;k++){
        sound_walk_imports(sound_dlls[k].base,sound_bind_import,NULL,sound_dlls[k].name);
        sound_dll_export[k]=sound_export(sound_dlls[k].base,sound_dlls[k].export_ordinal,sound_dlls[k].name);
        fprintf(stderr,"sound DLLs: %s at %08X, entry %08X, export #%u %08X\n",sound_dlls[k].name,sound_dlls[k].base,sound_dll_entry[k],
                sound_dlls[k].export_ordinal,sound_dll_export[k]);
    }
    fprintf(stderr,"sound DLLs: %u imports, %u of them also the game's\n",sound_unbound_count,sound_game_shared);
}

/* An import with neither a sound service nor a game answer: stops with its name. */
static void sound_unbound_stop(void) {
    const uint32_t index=(sound_unbound_called-SOUND_UNBOUND_TOKEN)/16u;
    fprintf(stderr,"sound DLL import not answered: %s (return %08X)\n",index<sound_unbound_count?sound_unbound[index]:"?",MEM32(g_esp));
    lock_stop_at(8,sound_unbound_called);
}

/* Sound services: stdcall functions, `arguments` stack words after the return address. Each
 * returns EAX; the caller's stack is popped by the service table's argument count. */
typedef uint32_t (*sound_service_fn)(uint32_t sp);
#define SOUND_FIXED_DATE 134116992000000000ull /* 2026-01-01 00:00 UTC as a FILETIME */
/* GetSystemTimeAsFileTime(out): a fixed date plus the shared virtual clock at the latest consumed
 * sample (as GetTickCount; reading it consumes none), so runs stay repeatable. The DLLs' C runtime
 * reads it once, for its security cookie. */
static uint32_t sound_get_system_time(uint32_t sp) {
    const uint32_t out=MEM32(sp+4);
    if(!process_access(out,8,3)||!timing_valid())lock_stop_at(8,sound_unbound_called);
    int ok=1;const uint64_t t=timing_sample(timing_index?timing_index-1u:0u,&ok);
    if(!ok)lock_stop_at(8,sound_unbound_called);
    const uint64_t when=SOUND_FIXED_DATE+t/100u;
    MEM32(out)=(uint32_t)when;MEM32(out+4)=(uint32_t)(when>>32);
    return g_eax;
}
static _Noreturn void sound_refused(void) {
    const uint32_t index=(sound_unbound_called-SOUND_UNBOUND_TOKEN)/16u;
    fprintf(stderr,"sound DLL import refused: %s (return %08X, arguments %08X %08X %08X %08X)\n",
            index<sound_unbound_count?sound_unbound[index]:"?",MEM32(g_esp),MEM32(g_esp+4),MEM32(g_esp+8),MEM32(g_esp+12),MEM32(g_esp+16));
    lock_stop_at(8,sound_unbound_called);
}
#define SOUND_STOP() sound_refused()
#define SOUND_ARG(i) MEM32(sp+4u+4u*(i))
static uint32_t sound_set_error(uint32_t code,uint32_t value){MEM32(g_fs_base+0x34)=code;return value;}
/* The thread block's client id, as Windows answers them. */
static uint32_t sound_process_id(uint32_t sp){(void)sp;return MEM32(g_fs_base+0x20);}
static uint32_t sound_thread_id(uint32_t sp){(void)sp;return MEM32(g_fs_base+0x24);}

/* Heaps over the guest heap (galloc: zeroed, 16-byte aligned blocks that know their size).
 * HeapCreate gives a handle, HeapAlloc/HeapReAlloc/HeapFree/HeapSize work on any of them; flags
 * other than HEAP_NO_SERIALIZE (1), HEAP_ZERO_MEMORY (8; blocks are zeroed anyway) stop, as
 * does HEAP_REALLOC_IN_PLACE_ONLY. HeapReAlloc always moves. HeapDestroy releases the handle, not
 * the blocks (only the DLLs' detach would call it). */
#define SOUND_HEAPS 8u
#define SOUND_HEAP_HANDLE 0x0f0c0100u
#define SOUND_PROCESS_HEAP 0x0f0c0000u
static uint8_t sound_heap_live[SOUND_HEAPS];
static int sound_heap_valid(uint32_t heap){
    if(heap==SOUND_PROCESS_HEAP)return 1;
    const uint32_t n=(heap-SOUND_HEAP_HANDLE)/16u;
    return heap>=SOUND_HEAP_HANDLE&&!((heap-SOUND_HEAP_HANDLE)%16u)&&n<SOUND_HEAPS&&sound_heap_live[n];
}
static uint32_t sound_heap_create(uint32_t sp){
    if(SOUND_ARG(0)&~1u)SOUND_STOP();
    for(unsigned n=0;n<SOUND_HEAPS;n++)if(!sound_heap_live[n]){sound_heap_live[n]=1;return SOUND_HEAP_HANDLE+16u*n;}
    SOUND_STOP();return 0;
}
static uint32_t sound_heap_destroy(uint32_t sp){
    const uint32_t heap=SOUND_ARG(0);
    if(heap==SOUND_PROCESS_HEAP||!sound_heap_valid(heap))SOUND_STOP();
    sound_heap_live[(heap-SOUND_HEAP_HANDLE)/16u]=0;return 1;
}
static uint32_t sound_process_heap(uint32_t sp){(void)sp;return SOUND_PROCESS_HEAP;}
static uint32_t sound_heap_alloc(uint32_t sp){
    if(!sound_heap_valid(SOUND_ARG(0))||(SOUND_ARG(1)&~9u)||SOUND_ARG(2)>0x4000000u)SOUND_STOP();
    return galloc(SOUND_ARG(2));
}
static uint32_t sound_heap_free(uint32_t sp){
    if(!sound_heap_valid(SOUND_ARG(0))||(SOUND_ARG(1)&~1u))SOUND_STOP();
    if(SOUND_ARG(2))gfree(SOUND_ARG(2));
    return 1;
}
static uint32_t sound_heap_realloc(uint32_t sp){
    const uint32_t pointer=SOUND_ARG(2),size=SOUND_ARG(3);
    if(!sound_heap_valid(SOUND_ARG(0))||(SOUND_ARG(1)&~9u)||!pointer||size>0x4000000u)SOUND_STOP();
    const uint32_t moved=galloc(size),old=gsize(pointer);
    memcpy((void *)XBOX_PTR(moved),(const void *)XBOX_PTR(pointer),old<size?old:size);
    gfree(pointer);
    return moved;
}
static uint32_t sound_heap_size(uint32_t sp){
    if(!sound_heap_valid(SOUND_ARG(0))||(SOUND_ARG(1)&~1u)||!SOUND_ARG(2))SOUND_STOP();
    return gsize(SOUND_ARG(2));
}

/* Modules: GetModuleHandleW/A(NULL) is the executable, the sound DLLs their bases; "KERNEL32.DLL" (any case) a handle whose
 * GetProcAddress finds nothing (ERROR_PROC_NOT_FOUND). The DLLs' C runtime asks KERNEL32 for
 * FlsAlloc and friends and for EncodePointer; without them it uses its own documented fallback
 * (TLS, unencoded pointers), as on the Windows versions before those existed. */
#define SOUND_KERNEL32 0x0f0c1000u
static uint32_t sound_module_w(uint32_t sp){
    const uint32_t name=SOUND_ARG(0);
    if(!name)return 0x400000u;
    char text[32];unsigned i=0;
    for(;i+1<sizeof text;i++){if(!process_access(name+2u*i,2,1))SOUND_STOP();const uint16_t c=MEM16(name+2u*i);if(!c)break;if(c>127u)SOUND_STOP();text[i]=(char)c;}
    text[i]=0;
    if(!strcasecmp(text,"KERNEL32.DLL")||!strcasecmp(text,"KERNEL32"))return SOUND_KERNEL32;
    fprintf(stderr,"sound DLLs: GetModuleHandleW(\"%s\") is not modelled\n",text);SOUND_STOP();return 0;
}
static uint32_t sound_module_a(uint32_t sp){
    const uint32_t name=SOUND_ARG(0);
    if(!name)return 0x400000u;
    const char *text=cpp_checked_string(name,260);
    if(!strcasecmp(text,"KERNEL32.DLL")||!strcasecmp(text,"KERNEL32"))return SOUND_KERNEL32;
    if(!strcasecmp(text,"AudioDrv.dll")||!strcasecmp(text,"AudioDrv"))return 0x30100000u;
    if(!strcasecmp(text,"isactwin.dll")||!strcasecmp(text,"isactwin"))return 0x30000000u;
    fprintf(stderr,"sound DLLs: GetModuleHandleA(\"%s\") is not modelled\n",text);SOUND_STOP();return 0;
}
/* An export of a mapped sound DLL by name or ordinal, 0 when it has none. */
static uint32_t sound_export_named(uint32_t base,uint32_t name){
    const uint32_t pe=base+MEM32(base+0x3c),directory=MEM32(pe+0x78);
    if(!directory||!process_access(base+directory,40,1))return 0;
    const uint32_t first=MEM32(base+directory+16),count=MEM32(base+directory+20),named=MEM32(base+directory+24);
    const uint32_t functions=base+MEM32(base+directory+28),names=base+MEM32(base+directory+32),ordinals=base+MEM32(base+directory+36);
    uint32_t index=UINT32_MAX;
    if(name<0x10000u){if(name>=first&&name-first<count)index=name-first;}
    else{
        const char *wanted=cpp_checked_string(name,256);
        for(uint32_t i=0;i<named;i++){
            if(!process_access(names+4*i,4,1)||!process_access(ordinals+2*i,2,1))return 0;
            const char *candidate=sound_image_string(base+MEM32(names+4*i),256);
            if(candidate&&!strcmp(candidate,wanted)){index=MEM16(ordinals+2*i);break;}
        }
    }
    if(index>=count||!process_access(functions+4*index,4,1)||!MEM32(functions+4*index))return 0;
    return base+MEM32(functions+4*index);
}
#include "host_thread.h"
#include "vorbis_bridge.h"
/* vorbisfile.dll (vorbis_bridge.h): a stand-in handle, and its six functions as tokens. */
#define SOUND_VORBISFILE 0x0f0c2000u
#define SOUND_VORBIS_TOKEN 0xfc800000u
static const struct {const char *name;sound_service_fn run;} sound_vorbis[]={
    {"ov_open_callbacks",vorbis_open},{"ov_comment",vorbis_comment_call},{"ov_info",vorbis_info_call},
    {"ov_pcm_total",vorbis_pcm_total},{"ov_read",vorbis_read},{"ov_clear",vorbis_clear},
};
static unsigned sound_vorbis_index;
static void sound_vorbis_service(void){
    const uint32_t sp=g_esp;
    if(!process_access(sp,40,1))sound_refused();
    g_edx=0;
    const uint32_t result=sound_vorbis[sound_vorbis_index].run(sp);
    g_eax=result;g_esp=sp+4u; /* cdecl */
}
static uint32_t sound_proc_address(uint32_t sp){
    const uint32_t module=SOUND_ARG(0),name=SOUND_ARG(1);
    if(module==SOUND_VORBISFILE){
        const char *wanted=name>=0x10000u?cpp_checked_string(name,64):"";
        for(unsigned k=0;k<sizeof sound_vorbis/sizeof *sound_vorbis;k++)if(!strcmp(wanted,sound_vorbis[k].name))return SOUND_VORBIS_TOKEN+16u*k;
        lock_stop_note=wanted;SOUND_STOP();
    }
    if(module==0x30000000u||module==0x30100000u){
        const uint32_t found=sound_export_named(module,name);
        return found?found:sound_set_error(127u,0);
    }
    if(module!=SOUND_KERNEL32||name<0x10000u)SOUND_STOP();
    (void)cpp_checked_string(name,128);
    return sound_set_error(127u,0);
}
/* LoadLibraryA: the sound DLLs are already mapped and started (sound_dlls_attach), so loading one
 * gives its base; KERNEL32 its stand-in handle. Other names stop, naming the DLL. */
static uint32_t sound_load_library(uint32_t sp){
    const char *name=cpp_checked_string(SOUND_ARG(0),260);
    const char *leaf=strrchr(name,'\\');leaf=leaf?leaf+1:name;
    if(!strcasecmp(leaf,"AudioDrv.dll")||!strcasecmp(leaf,"AudioDrv"))return 0x30100000u;
    if(!strcasecmp(leaf,"isactwin.dll")||!strcasecmp(leaf,"isactwin"))return 0x30000000u;
    if(!strcasecmp(leaf,"KERNEL32.DLL")||!strcasecmp(leaf,"KERNEL32"))return SOUND_KERNEL32;
    if(!strcasecmp(leaf,"vorbisfile.dll"))return SOUND_VORBISFILE; /* the host's library, vorbis_bridge.h */
    lock_stop_note=name;SOUND_STOP();return 0;
}
static uint32_t sound_free_library(uint32_t sp){
    const uint32_t module=SOUND_ARG(0);
    if(module!=SOUND_VORBISFILE&&module!=0x30000000u&&module!=0x30100000u&&module!=SOUND_KERNEL32)SOUND_STOP();
    return 1;
}
/* The critical section's spin count lives at +0x14; the lock itself is the game's model. */
static uint32_t sound_cs_spin(uint32_t sp){
    cpp_d3d9_initialize_cs(SOUND_ARG(0));
    MEM32(SOUND_ARG(0)+20u)=SOUND_ARG(1)&0x00ffffffu;
    return 1;
}
static uint32_t sound_interlocked(uint32_t sp,int step){
    const uint32_t address=SOUND_ARG(0);
    if(!process_access(address,4,3))SOUND_STOP();
    MEM32(address)+=(uint32_t)step;return MEM32(address);
}
static uint32_t sound_increment(uint32_t sp){return sound_interlocked(sp,1);}
static uint32_t sound_decrement(uint32_t sp){return sound_interlocked(sp,-1);}
static uint32_t sound_set_last_error(uint32_t sp){MEM32(g_fs_base+0x34)=SOUND_ARG(0);return g_eax;}
/* A GUI process started without a console has no standard handles: NULL. */
static uint32_t sound_std_handle(uint32_t sp){
    const uint32_t which=SOUND_ARG(0);
    if(which!=0xfffffff6u&&which!=0xfffffff5u&&which!=0xfffffff4u)SOUND_STOP();
    return 0;
}
static uint32_t sound_handle_count(uint32_t sp){return SOUND_ARG(0);}
/* The game's command line (the C runtime's _acmdln string, PROCESS_CRT+0x900). */
static uint32_t sound_command_line(uint32_t sp){(void)sp;return PROCESS_CRT+0x900u;}
/* The process environment is empty (the game's launch profile): a block of one terminator. */
static uint32_t sound_environment(uint32_t sp,unsigned unit){(void)sp;const uint32_t block=galloc(2u*unit);if(!block)SOUND_STOP();return block;}
static uint32_t sound_environment_a(uint32_t sp){return sound_environment(sp,1);}
static uint32_t sound_environment_w(uint32_t sp){return sound_environment(sp,2);}
static uint32_t sound_free_environment(uint32_t sp){if(!SOUND_ARG(0))SOUND_STOP();gfree(SOUND_ARG(0));return 1;}
/* GetModuleFileNameA(module, buffer, size): the game's folder (current directory) and the
 * module's file name; Windows truncates to size-1 characters and returns size then. */
static uint32_t sound_module_file(uint32_t sp){
    const uint32_t module=SOUND_ARG(0),buffer=SOUND_ARG(1),size=SOUND_ARG(2);
    const char *leaf=!module||module==0x400000u?"Psychonauts.exe":module==0x30100000u?"AudioDrv.dll":module==0x30000000u?"isactwin.dll":NULL;
    if(!leaf||!size||!process_access(buffer,size,3))SOUND_STOP();
    char path[520];snprintf(path,sizeof path,"%s\\%s",cpp_checked_string(PROCESS_CRT+0x600,260),leaf);
    const uint32_t length=(uint32_t)strlen(path);
    if(length<size){memcpy((void *)XBOX_PTR(buffer),path,length+1u);return length;}
    memcpy((void *)XBOX_PTR(buffer),path,size-1u);MEM8(buffer+size-1u)=0;return sound_set_error(122u,size);
}
/* Code pages of a US English Windows: ANSI 1252, OEM 437. */
static uint32_t sound_acp(uint32_t sp){(void)sp;return 1252u;}
static uint32_t sound_oemcp(uint32_t sp){(void)sp;return 437u;}
static uint32_t sound_valid_code_page(uint32_t sp){const uint32_t cp=SOUND_ARG(0);return cp==1252u||cp==437u;}
/* GetCPInfo(code page, info): single-byte code pages, default character '?', no lead bytes. */
static uint32_t sound_cp_info(uint32_t sp){
    const uint32_t cp=SOUND_ARG(0),info=SOUND_ARG(1);
    if((cp!=1252u&&cp!=437u&&cp!=0u&&cp!=1u)||!process_access(info,20,3))SOUND_STOP();
    memset((void *)XBOX_PTR(info),0,20);MEM32(info)=1u;MEM8(info+4)='?';
    return 1;
}
/* Code page 1252 (the ANSI and the one code page answered) as kernel32 answered it
 * (cp1252_table.h, measured): conversions to and from UTF-16, character types and case mapping
 * of those 256 characters, which the DLLs' C runtime builds its tables from. A UTF-16 code that
 * is not one of them stops rather than be answered wrongly (best-fit mapping is not modelled). */
#include "cp1252_table.h"
static int sound_cp1252_byte(uint32_t code){for(unsigned b=0;b<256;b++)if(cp1252_wide[b]==code)return (int)b;return -1;}
/* A code outside the code page that is the lower or upper case of one of its characters: the
 * byte Windows' best fit gave it in the measurement, or -1. */
static int sound_cp1252_best_fit(uint32_t code){
    for(unsigned b=0;b<256;b++){if(cp1252_lower[b]==code)return cp1252_lower_bytes[b];if(cp1252_upper[b]==code)return cp1252_upper_bytes[b];}
    return -1;
}
static int32_t sound_count(uint32_t source,int32_t count,unsigned unit){
    if(count>=0)return count;
    for(count=0;;count++){
        if(!process_access(source+unit*(uint32_t)count,unit,1)||count>0x100000)SOUND_STOP();
        if(!(unit==2?MEM16(source+2u*(uint32_t)count):MEM8(source+(uint32_t)count)))return count+1;
    }
}
static uint32_t sound_wide_to_multi(uint32_t sp){
    const uint32_t cp=SOUND_ARG(0),flags=SOUND_ARG(1),source=SOUND_ARG(2),out=SOUND_ARG(4),size=SOUND_ARG(5);
    if((cp!=0u&&cp!=1252u)||flags||SOUND_ARG(6)||SOUND_ARG(7)||!SOUND_ARG(3))SOUND_STOP();
    const int32_t count=sound_count(source,(int32_t)SOUND_ARG(3),2);
    if(!process_access(source,2u*(uint32_t)count,1)||(size&&!process_access(out,size,3)))SOUND_STOP();
    if(size&&(uint32_t)count>size)SOUND_STOP();
    for(int32_t i=0;i<count;i++){
        int b=sound_cp1252_byte(MEM16(source+2u*(uint32_t)i));if(b<0)b=sound_cp1252_best_fit(MEM16(source+2u*(uint32_t)i));if(b<0)SOUND_STOP();
        if(size)MEM8(out+(uint32_t)i)=(uint8_t)b;
    }
    return (uint32_t)count;
}
static uint32_t sound_multi_to_wide(uint32_t sp){
    const uint32_t cp=SOUND_ARG(0),flags=SOUND_ARG(1),source=SOUND_ARG(2),out=SOUND_ARG(4),size=SOUND_ARG(5);
    if((cp!=0u&&cp!=1252u)||(flags&~1u)||!SOUND_ARG(3))SOUND_STOP();
    const int32_t count=sound_count(source,(int32_t)SOUND_ARG(3),1);
    if(!process_access(source,(uint32_t)count,1)||(size&&!process_access(out,2u*size,3)))SOUND_STOP();
    if(size&&(uint32_t)count>size)SOUND_STOP();
    if(size)for(int32_t i=0;i<count;i++)MEM16(out+2u*(uint32_t)i)=cp1252_wide[MEM8(source+(uint32_t)i)];
    return (uint32_t)count;
}
/* GetStringTypeW(CT_CTYPE1, 2 or 3, source, count, out). */
static uint32_t sound_string_type_w(uint32_t sp){
    const uint32_t type=SOUND_ARG(0),source=SOUND_ARG(1),out=SOUND_ARG(3);
    if((type!=1u&&type!=2u&&type!=4u)||!SOUND_ARG(2))SOUND_STOP();
    const int32_t count=sound_count(source,(int32_t)SOUND_ARG(2),2);
    if(!process_access(source,2u*(uint32_t)count,1)||!process_access(out,2u*(uint32_t)count,3))SOUND_STOP();
    for(int32_t i=0;i<count;i++){
        const uint32_t code=MEM16(source+2u*(uint32_t)i);const int b=sound_cp1252_byte(code);if(b<0)SOUND_STOP();
        MEM16(out+2u*(uint32_t)i)=type==1u?(code?cp1252_ctype1[b]:cp1252_nul_ctype1):type==2u?cp1252_ctype2[b]:cp1252_ctype3[b];
    }
    return 1;
}
/* LCMapStringW(locale 0, LCMAP_LOWERCASE or LCMAP_UPPERCASE, source, count, out, size). */
static uint32_t sound_lcmap_w(uint32_t sp){
    const uint32_t locale=SOUND_ARG(0),flags=SOUND_ARG(1),source=SOUND_ARG(2),out=SOUND_ARG(4),size=SOUND_ARG(5);
    if(locale||(flags!=0x100u&&flags!=0x200u)||!SOUND_ARG(3))SOUND_STOP();
    const int32_t count=sound_count(source,(int32_t)SOUND_ARG(3),2);
    if(!process_access(source,2u*(uint32_t)count,1)||(size&&(!process_access(out,2u*size,3)||(uint32_t)count>size)))SOUND_STOP();
    for(int32_t i=0;i<count;i++){
        const int b=sound_cp1252_byte(MEM16(source+2u*(uint32_t)i));if(b<0)SOUND_STOP();
        if(size)MEM16(out+2u*(uint32_t)i)=flags==0x100u?cp1252_lower[b]:cp1252_upper[b];
    }
    return (uint32_t)count;
}
/* TLS: the game's model (tls_fixture.h), so the DLLs' indices and the game's never meet. */
static uint32_t sound_tls_alloc(uint32_t sp){(void)sp;return cpp_tls_call(0,0,0);}
static uint32_t sound_tls_free(uint32_t sp){return cpp_tls_call(1,SOUND_ARG(0),0);}
static uint32_t sound_tls_get(uint32_t sp){return cpp_tls_call(2,SOUND_ARG(0),0);}
static uint32_t sound_tls_set(uint32_t sp){return cpp_tls_call(3,SOUND_ARG(0),SOUND_ARG(1));}
/* GetStartupInfoA(info): the same STARTUPINFOA the game's start-up received
 * (process_startup_info, guest_process_fixture.h): no strings, the launch flags and show command,
 * the standard handles only when STARTF_USESTDHANDLES is set. */
static uint32_t sound_startup_info(uint32_t sp){
    const uint32_t info=SOUND_ARG(0),flags=process_services[0],show=process_services[1];
    if(!process_access(info,68,3))SOUND_STOP();
    const uint32_t wire[17]={68u,0,0,0,0,0,0,0,0,0,0,flags,show,0,(flags&0x100u)?process_services[2]:0u,
                             (flags&0x100u)?process_services[3]:0u,(flags&0x100u)?process_services[4]:0u};
    memcpy((void *)XBOX_PTR(info),wire,68);
    return g_eax;
}
/* AudioDrv.dll's OpenAL32 imports on the host's OpenAL (openal_bridge.h). OpenAL32 functions are
 * cdecl (ALAPIENTRY on Windows): the caller pops the arguments. Float arguments are their bits on
 * the stack. Vectors are 3 floats (position, velocity, direction), the listener's orientation 6.
 * Counts are bounded to 256 names per call. */
#define SOUND_CDECL 0x100u
static float sound_float(uint32_t sp,unsigned i){return al_bridge_float(SOUND_ARG(i));}
static unsigned sound_vector_size(uint32_t param){
    if(param==0x100Fu)return 6u;                       /* AL_ORIENTATION */
    if(param==0x1004u||param==0x1006u||param==0x1005u)return 3u; /* AL_POSITION, AL_VELOCITY, AL_DIRECTION */
    SOUND_STOP();return 0;
}
static void sound_names_in(uint32_t sp,unsigned count_arg,unsigned names_arg,ALuint *names,uint32_t *count){
    *count=SOUND_ARG(count_arg);
    if(*count>256u||(*count&&!process_access(SOUND_ARG(names_arg),4u**count,1)))SOUND_STOP();
    for(uint32_t i=0;i<*count;i++)names[i]=MEM32(SOUND_ARG(names_arg)+4u*i);
}
/* An OpenAL error the bridge read before AudioDrv could (sound_al_gen): its next alGetError answers it. */
static ALenum sound_al_pending;
static uint32_t sound_al_gen(uint32_t sp,int buffers){
    const uint32_t count=SOUND_ARG(0),out=SOUND_ARG(1);ALuint names[256];
    if(count>256u||(count&&!process_access(out,4u*count,3)))SOUND_STOP();
    if(buffers)alGenBuffers((ALsizei)count,names);
    else{
        const ALenum earlier=alGetError(); /* AudioDrv has not read it yet: kept for its alGetError */
        if(earlier!=AL_NO_ERROR&&!sound_al_pending)sound_al_pending=earlier;
        alGenSources((ALsizei)count,names);
        /* AudioDrv first: if OpenAL refuses a source while the movies' one is set aside in this
         * context (a context without the 257th, openal_bridge.h), that one is given to AudioDrv and
         * movies play without sound (paced by the clock, bink_fixture.h). AudioDrv still sees the
         * first refusal's error only if the second try fails too. */
        const ALenum refused=count?alGetError():AL_NO_ERROR;
        if(refused!=AL_NO_ERROR&&al_bridge_movie_source&&al_bridge_movie_context==alcGetCurrentContext()){
            alDeleteSources(1,&al_bridge_movie_source);al_bridge_movie_source=0;al_bridge_movie_context=NULL;
            fprintf(stderr,"OpenAL: a source short for AudioDrv; the movies' source given to it (movies without sound)\n");
            alGenSources((ALsizei)count,names);
        }
        else if(refused!=AL_NO_ERROR&&!sound_al_pending)sound_al_pending=refused;
    }
    for(uint32_t i=0;i<count;i++)MEM32(out+4u*i)=names[i];
    return g_eax;
}
static uint32_t sound_al_gen_buffers(uint32_t sp){return sound_al_gen(sp,1);}
static uint32_t sound_al_gen_sources(uint32_t sp){return sound_al_gen(sp,0);}
static uint32_t sound_al_delete_buffers(uint32_t sp){ALuint names[256];uint32_t n;sound_names_in(sp,0,1,names,&n);alDeleteBuffers((ALsizei)n,names);return g_eax;}
static uint32_t sound_al_delete_sources(uint32_t sp){ALuint names[256];uint32_t n;sound_names_in(sp,0,1,names,&n);alDeleteSources((ALsizei)n,names);return g_eax;}
static int sound_al_trace=-1;
static int sound_tracing(void){if(sound_al_trace<0){const char *t=getenv("PSYNX_AL_TRACE");sound_al_trace=t&&*t=='1';}return sound_al_trace;}
static uint32_t sound_al_buffer_data(uint32_t sp){
    const uint32_t data=SOUND_ARG(2),size=SOUND_ARG(3);
    if(size>0x4000000u||(size&&!process_access(data,size,1)))SOUND_STOP();
    if(sound_tracing()){
        unsigned bad=0;
        if(SOUND_ARG(1)==0x10010u||SOUND_ARG(1)==0x10011u)for(uint32_t i=0;i+4<=size;i+=4){float v;memcpy(&v,(const void *)XBOX_PTR(data+i),4);if(!isfinite(v))bad++;}
        fprintf(stderr,"AL: alBufferData(%u, format %X, %u bytes, %u Hz)%s%u\n",SOUND_ARG(0),SOUND_ARG(1),size,SOUND_ARG(4),bad?" NON-FINITE floats: ":"",bad);
    }
    alBufferData(SOUND_ARG(0),(ALenum)SOUND_ARG(1),size?(const void *)XBOX_PTR(data):NULL,(ALsizei)size,(ALsizei)SOUND_ARG(4));
    return g_eax;
}
static uint32_t sound_al_distance_model(uint32_t sp){alDistanceModel((ALenum)SOUND_ARG(0));return g_eax;}
static uint32_t sound_al_get_enum(uint32_t sp){return (uint32_t)alGetEnumValue(cpp_checked_string(SOUND_ARG(0),128));}
static uint32_t sound_al_get_error(uint32_t sp){
    (void)sp;
    if(sound_al_pending){const ALenum error=sound_al_pending;sound_al_pending=AL_NO_ERROR;alGetError();return (uint32_t)error;}
    return (uint32_t)alGetError();
}
static uint32_t sound_al_extension(uint32_t sp){return alIsExtensionPresent(cpp_checked_string(SOUND_ARG(0),128));}
/* alGetProcAddress(name): NULL, ERROR none: the extension functions AudioDrv may ask for (EAX)
 * are not offered; alIsExtensionPresent answers for them as OpenAL Soft does. */
static uint32_t sound_al_proc(uint32_t sp){fprintf(stderr,"sound DLLs: alGetProcAddress(\"%s\") answered NULL\n",cpp_checked_string(SOUND_ARG(0),128));return 0;}
static uint32_t sound_al_get_listenerf(uint32_t sp){
    const uint32_t out=SOUND_ARG(1);if(!process_access(out,4,3))SOUND_STOP();
    ALfloat value;alGetListenerf((ALenum)SOUND_ARG(0),&value);memcpy((void *)XBOX_PTR(out),&value,4);return g_eax;
}
static uint32_t sound_al_get_listenerfv(uint32_t sp){
    const unsigned n=sound_vector_size(SOUND_ARG(0));const uint32_t out=SOUND_ARG(1);if(!process_access(out,4u*n,3))SOUND_STOP();
    ALfloat values[6];alGetListenerfv((ALenum)SOUND_ARG(0),values);memcpy((void *)XBOX_PTR(out),values,4u*n);return g_eax;
}
static uint32_t sound_al_listenerf(uint32_t sp){
    if(sound_tracing())fprintf(stderr,"AL: alListenerf(%X, %g)\n",SOUND_ARG(0),sound_float(sp,1));
    alListenerf((ALenum)SOUND_ARG(0),sound_float(sp,1));return g_eax;}
static uint32_t sound_al_listenerfv(uint32_t sp){
    const unsigned n=sound_vector_size(SOUND_ARG(0));const uint32_t in=SOUND_ARG(1);if(!process_access(in,4u*n,1))SOUND_STOP();
    ALfloat values[6];memcpy(values,(const void *)XBOX_PTR(in),4u*n);alListenerfv((ALenum)SOUND_ARG(0),values);return g_eax;
}
static uint32_t sound_al_get_sourcef(uint32_t sp){
    const uint32_t out=SOUND_ARG(2);if(!process_access(out,4,3))SOUND_STOP();
    ALfloat value;alGetSourcef(SOUND_ARG(0),(ALenum)SOUND_ARG(1),&value);memcpy((void *)XBOX_PTR(out),&value,4);return g_eax;
}
static uint32_t sound_al_get_sourcefv(uint32_t sp){
    const unsigned n=sound_vector_size(SOUND_ARG(1));const uint32_t out=SOUND_ARG(2);if(!process_access(out,4u*n,3))SOUND_STOP();
    ALfloat values[6];alGetSourcefv(SOUND_ARG(0),(ALenum)SOUND_ARG(1),values);memcpy((void *)XBOX_PTR(out),values,4u*n);return g_eax;
}
static uint32_t sound_al_get_sourcei(uint32_t sp){
    const uint32_t out=SOUND_ARG(2);if(!process_access(out,4,3))SOUND_STOP();
    ALint value;alGetSourcei(SOUND_ARG(0),(ALenum)SOUND_ARG(1),&value);MEM32(out)=(uint32_t)value;return g_eax;
}
static uint32_t sound_al_sourcef(uint32_t sp){
    if(sound_tracing()&&!isfinite(sound_float(sp,2)))fprintf(stderr,"AL: alSourcef(%u, %X, %g)\n",SOUND_ARG(0),SOUND_ARG(1),sound_float(sp,2));
    alSourcef(SOUND_ARG(0),(ALenum)SOUND_ARG(1),sound_float(sp,2));return g_eax;}
static uint32_t sound_al_sourcefv(uint32_t sp){
    const unsigned n=sound_vector_size(SOUND_ARG(1));const uint32_t in=SOUND_ARG(2);if(!process_access(in,4u*n,1))SOUND_STOP();
    ALfloat values[6];memcpy(values,(const void *)XBOX_PTR(in),4u*n);alSourcefv(SOUND_ARG(0),(ALenum)SOUND_ARG(1),values);return g_eax;
}
static uint32_t sound_al_sourcei(uint32_t sp){alSourcei(SOUND_ARG(0),(ALenum)SOUND_ARG(1),(ALint)SOUND_ARG(2));return g_eax;}
static uint32_t sound_al_play(uint32_t sp){alSourcePlay(SOUND_ARG(0));return g_eax;}
static uint32_t sound_al_pause(uint32_t sp){alSourcePause(SOUND_ARG(0));return g_eax;}
static uint32_t sound_al_stop(uint32_t sp){alSourceStop(SOUND_ARG(0));return g_eax;}
static uint32_t sound_al_playv(uint32_t sp){ALuint names[256];uint32_t n;sound_names_in(sp,0,1,names,&n);alSourcePlayv((ALsizei)n,names);return g_eax;}
static uint32_t sound_al_queue(uint32_t sp){ALuint names[256];uint32_t n;sound_names_in(sp,1,2,names,&n);alSourceQueueBuffers(SOUND_ARG(0),(ALsizei)n,names);return g_eax;}
static uint32_t sound_al_unqueue(uint32_t sp){
    const uint32_t count=SOUND_ARG(1),out=SOUND_ARG(2);ALuint names[256];
    if(count>256u||(count&&!process_access(out,4u*count,3)))SOUND_STOP();
    alSourceUnqueueBuffers(SOUND_ARG(0),(ALsizei)count,names);
    if(alGetError()==AL_NO_ERROR)for(uint32_t i=0;i<count;i++)MEM32(out+4u*i)=names[i];
    return g_eax;
}
static uint32_t sound_alc_open(uint32_t sp){return al_bridge_open(SOUND_ARG(0));}
static uint32_t sound_alc_close(uint32_t sp){return al_bridge_close(SOUND_ARG(0));}
static uint32_t sound_alc_create(uint32_t sp){return al_bridge_create_context(SOUND_ARG(0),SOUND_ARG(1));}
static uint32_t sound_alc_destroy(uint32_t sp){return al_bridge_destroy_context(SOUND_ARG(0));}
static uint32_t sound_alc_current(uint32_t sp){return al_bridge_make_current(SOUND_ARG(0));}
static uint32_t sound_alc_device(uint32_t sp){return al_bridge_contexts_device(SOUND_ARG(0));}
static uint32_t sound_alc_process(uint32_t sp){ALCcontext *c=al_bridge_context(SOUND_ARG(0));if(!c)SOUND_STOP();alcProcessContext(c);return g_eax;}
static uint32_t sound_alc_suspend(uint32_t sp){ALCcontext *c=al_bridge_context(SOUND_ARG(0));if(!c)SOUND_STOP();alcSuspendContext(c);return g_eax;}
/* midiOutOpen(handle out, device, callback, instance, flags): no MIDI output device
 * (MMSYSERR_NODRIVER, the handle cleared). The game's music is streamed through ISACT, not MIDI;
 * AudioDrv's other MIDI calls only follow a successful open. */
static uint32_t sound_midi_open(uint32_t sp){
    const uint32_t out=SOUND_ARG(0);
    if(out&&!process_access(out,4,3))SOUND_STOP();
    if(out)MEM32(out)=0;
    return 6u;
}
/* WINMM multimedia timers. AudioDrv starts one periodic timer (timeSetEvent(minimum period, 0,
 * 0x30101590, this, TIME_PERIODIC), 0x3010194F) whose callback mixes and feeds OpenAL. On Windows
 * it runs on the system's timer thread every period. Here it is a guest thread of its own (its
 * own thread block and stack, guest_threads.h) that is always ready: each time it gets the turn,
 * which is whenever a running guest thread gives the turn up (Sleep, waits) and at every present
 * (sound_frame_tick), it runs the callback once for every period that has passed since the last
 * call (none when less than one has), then hands the turn on. The turns come about once a frame,
 * so the calls come in bursts rather than evenly; AudioDrv's mixer reads how many buffers OpenAL
 * has played, so it keeps up as long as its buffers last that long. One timer at a time;
 * timeKillEvent ends it at its next turn.
 * Each run of the callback is recorded as a thread start and return (roadmap V1). */
static struct {uint32_t callback,user,period_ms;int live;unsigned slot;uint64_t due;} sound_timer;
/* The timer's period: the minimum timeGetDevCaps reports, so the one AudioDrv asks for. AudioDrv
 * tells ISACT that period when it starts the timer (0x30101964: period * 1000 microseconds), and
 * ISACT moves its own clock on by that much at every call: its sounds' positions, fades and ends
 * (a voice line ends after its length in calls). At one call a turn, about once a frame, ISACT's
 * clock ran 20 to 40 times slower than the real one: a four-second line lasted minutes, and
 * conversations waited for it (owner's Switch 0.5.4-test, 2026-12-02: cutscenes moved on only
 * at a button; desktop with the real clock at 20 frames a second: Coach Oleander's talk never
 * started). So each turn makes as many calls as periods have passed (sound_timer_calls), as the
 * Windows timer would have, and the period is 20 ms rather than 1: twenty times fewer calls for
 * the same clock, about as many a second as the one-a-turn calls before (41-60 on the console), so
 * the game thread spends no more on them (10 ms cost 0.4 ms a frame at 20 frames a second, desktop).
 * AudioDrv's buffers hold a second of sound, so 20 ms between refills is ample. */
#define SOUND_TIMER_PERIOD_MS 20u
static uint64_t sound_now_ns(void){struct timespec now;clock_gettime(CLOCK_MONOTONIC,&now);return (uint64_t)now.tv_sec*1000000000u+(uint64_t)now.tv_nsec;}
#define SOUND_TIMER_CATCH_UP 13u /* at most 260 ms of calls in one turn; the rest of a stall is let go */
/* The clock the calls follow: the real one where OpenAL mixes live (the console), otherwise the
 * game's (virtual) clock, as the rest of the sound path does, so a run repeats. 0: none yet. */
static uint64_t sound_timer_clock(void){
    if(al_live())return sound_now_ns();
    if(!timing_valid())return 0;
    int ok=1;const uint64_t now=timing_sample(timing_index?timing_index-1u:0u,&ok);
    return ok?now:0;
}
/* How many of the timer's periods (the delay timeSetEvent asked for) have passed since the last
 * call: the calls this turn makes (0 to SOUND_TIMER_CATCH_UP). */
static unsigned sound_timer_calls(void){
    const uint64_t now=sound_timer_clock(),period=(uint64_t)sound_timer.period_ms*1000000u;
    if(!now)return 1u;
    if(!sound_timer.due||now<sound_timer.due-period){sound_timer.due=now+period;return 1u;}
    if(now<sound_timer.due)return 0u;
    uint64_t calls=(now-sound_timer.due)/period+1u;
    if(calls>SOUND_TIMER_CATCH_UP){calls=SOUND_TIMER_CATCH_UP;sound_timer.due=now+period;}
    else sound_timer.due+=calls*period;
    return (unsigned)calls;
}
/* Live mixing: how often the mixer callback ran (real time), printed every 300 presents. */
static struct {uint64_t last,longest;uint32_t turns,calls;} sound_turns;
static void *sound_timer_main(void *argument) {
    const unsigned self=(unsigned)(uintptr_t)argument;
    guest_thread *t=&guest_threads[self];
    guest_self=self;
    pthread_mutex_lock(&guest_baton);
    for(;;){
        while(guest_current!=self)pthread_cond_wait(&t->wake,&guest_baton);
        if(!sound_timer.live||sound_timer.slot!=self)break;
        pthread_mutex_unlock(&guest_baton);
        al_bridge_advance(); /* OpenAL plays up to the game's current time before the mixer looks */
        const unsigned calls=sound_timer_calls();
        for(unsigned call=0;call<calls;call++){
            g_fs_base=t->tib;
            g_eax=g_ecx=g_edx=g_ebx=g_esi=g_edi=g_ebp=g_seh_ebp=0;
            g_df=0;g_fp_top=0;g_fp_control_word=0x027f;
            g_esp=t->stack_top;
            /* TimeProc(id, message 0, user, 0, 0), CALLBACK (stdcall) */
            PUSH32(g_esp,0u);PUSH32(g_esp,0u);PUSH32(g_esp,sound_timer.user);PUSH32(g_esp,0u);PUSH32(g_esp,1u);
            PUSH32(g_esp,GUEST_THREAD_RETURN);
            recomp_func_t callback=guest_threads_lookup(sound_timer.callback);
            if(!callback)guest_threads_stop(9,sound_timer.callback);
            /* Recorded like a guest thread's start and return (guest_threads.h): the callback starts
             * from a full register state of its own and returns to an address outside guest code. */
            guest_threads_resume(sound_timer.callback);
#ifdef GUEST_RUN
            GUEST_RUN(RECOMP_ABI_CALL(sound_timer.callback,callback));
#else
            RECOMP_ABI_CALL(sound_timer.callback,callback);
#endif
            guest_threads_returned();
            if(g_esp!=t->stack_top)guest_threads_stop(9,sound_timer.callback);
        }
        if(al_live()){
            const uint64_t now=sound_now_ns();
            if(sound_turns.last&&now-sound_turns.last>sound_turns.longest)sound_turns.longest=now-sound_turns.last;
            sound_turns.last=now;sound_turns.turns++;sound_turns.calls+=calls;
        }
        pthread_mutex_lock(&guest_baton);
        t->state=THREAD_READY;
        const unsigned next=guest_threads_pick();
        if(next==GUEST_THREAD_LIMIT){pthread_mutex_unlock(&guest_baton);guest_threads_stop(8,sound_timer.callback);}
        guest_threads[next].state=THREAD_RUNNING;guest_current=next;guest_threads_switched();
#ifdef PSYCH_D3D9_NATIVE
        psych_d9_host_thread_leave();
#endif
        pthread_cond_signal(&guest_threads[next].wake);
    }
    t->state=THREAD_EXITED;
    const unsigned next=guest_threads_pick();
    if(next==GUEST_THREAD_LIMIT){pthread_mutex_unlock(&guest_baton);guest_threads_stop(8,sound_timer.callback);}
    guest_threads[next].state=THREAD_RUNNING;guest_current=next;guest_threads_switched();
#ifdef PSYCH_D3D9_NATIVE
    psych_d9_host_thread_leave();
#endif
    pthread_cond_signal(&guest_threads[next].wake);
    pthread_mutex_unlock(&guest_baton);
    return NULL;
}
/* A turn for the timer thread at every present (d3d9_frame_fixture.h), so the mixer runs at least
 * once per frame even where the game itself never gives the turn up. */
static void sound_frame_tick(void){
    al_bridge_advance();if(sound_timer.live)guest_threads_yield();
    static uint32_t presents;static uint64_t since;
    if(al_live()&&++presents%300u==0u){
        const uint64_t now=sound_now_ns();
        if(since)fprintf(stderr,"sound mixer: %u turns, %u calls in %.1f s, longest gap %.1f ms; output ran dry %u times so far\n",
                         sound_turns.turns,sound_turns.calls,(double)(now-since)/1e9,(double)sound_turns.longest/1e6,al_live_restarts);
        since=now;sound_turns.turns=sound_turns.calls=0;sound_turns.longest=0;
    }
}
/* Live mixing (the console) only: a turn for the timer thread also when the game reads
 * QueryPerformanceCounter or calls a device draw, clear or stretch, and 8 ms of real time have
 * passed since the last one (the counter alone is read about once a frame: desktop trial with
 * PSYNX_SOUND_LIVE=1, `build/project/notes/m4.md`). At 12 to 27 frames
 * a second one turn per present fed AudioDrv's buffers every 40 to 80 ms (longer in stalls), so
 * they ran dry: late, broken sound (hardware v21, v22). On Windows the timer runs every millisecond
 * on a thread of its own, so a turn between two of the game's calls is one of its possible orders.
 * Never on the desktop, whose runs follow the game's clock and are replayed. */
static void sound_counter_tick(void){
    if(!sound_timer.live||guest_self==sound_timer.slot||!al_live())return;
    static uint64_t last;
    const uint64_t t=sound_now_ns();
    if(t-last<8000000u)return;
    last=t;guest_threads_yield();
}
/* timeGetDevCaps(caps, size 8): the minimum and maximum periods, SOUND_TIMER_PERIOD_MS (see there;
 * Windows XP reports 1) and 1,000,000 ms. */
static uint32_t sound_time_caps(uint32_t sp){
    const uint32_t caps=SOUND_ARG(0);
    if(SOUND_ARG(1)!=8u||!process_access(caps,8,3))SOUND_STOP();
    MEM32(caps)=SOUND_TIMER_PERIOD_MS;MEM32(caps+4)=1000000u;
    return 0;
}
static uint32_t sound_time_set(uint32_t sp){
    const uint32_t delay=SOUND_ARG(0),callback=SOUND_ARG(2),user=SOUND_ARG(3),flags=SOUND_ARG(4);
    if(sound_timer.live||flags!=1u||!delay||!guest_threads_lookup(callback))SOUND_STOP();
    guest_threads_init();
    unsigned slot=1;
    while(slot<GUEST_THREAD_LIMIT&&guest_threads[slot].state!=THREAD_FREE&&guest_threads[slot].state!=THREAD_EXITED)slot++;
    if(slot==GUEST_THREAD_LIMIT)SOUND_STOP();
    const uint32_t base=GUEST_THREAD_AREA+slot*GUEST_THREAD_SPAN,stack=GUEST_THREAD_DEFAULT_STACK,tib=base+stack;
    if(!guest_threads_commit(base,stack+0x1000u))SOUND_STOP();
    guest_thread *t=&guest_threads[slot];
    memset(t,0,sizeof *t);
    t->tib=tib;t->stack_low=base;t->stack_top=tib;t->start=callback;t->id=guest_threads[0].id+4u*slot;
    memset((void *)XBOX_PTR(tib),0,0x1000);
    MEM32(tib+0x00)=0xffffffffu;MEM32(tib+0x04)=t->stack_top;MEM32(tib+0x08)=t->stack_low;MEM32(tib+0x18)=tib;
    MEM32(tib+0x20)=MEM32(guest_threads[0].tib+0x20);MEM32(tib+0x24)=t->id;
    pthread_cond_init(&t->wake,NULL);
    sound_timer.callback=callback;sound_timer.user=user;sound_timer.live=1;sound_timer.slot=slot;sound_timer.period_ms=delay;sound_timer.due=0;
    t->state=THREAD_NEW;
    pthread_attr_t attribute;pthread_attr_init(&attribute);pthread_attr_setstacksize(&attribute,64u<<20);
    if(host_thread_create(&t->host,&attribute,sound_timer_main,(void *)(uintptr_t)slot))SOUND_STOP();
    pthread_attr_destroy(&attribute);
    fprintf(stderr,"sound DLLs: periodic timer every %u ms, callback %08X, as guest thread %u\n",delay,callback,slot);
    return 1u; /* the timer's id */
}
static uint32_t sound_time_kill(uint32_t sp){
    if(SOUND_ARG(0)!=1u||!sound_timer.live)return 97u; /* MMSYSERR_INVALPARAM */
    sound_timer.live=0;
    return 0;
}
/* CreateFileA from the DLLs' C runtime (_sopen, 0x300365F6 in isactwin): it always passes a
 * SECURITY_ATTRIBUTES for handle inheritance (length 12, no descriptor), adds access hints
 * (FILE_FLAG_SEQUENTIAL_SCAN, FILE_FLAG_RANDOM_ACCESS) and shares reading and writing. Inheritance
 * matters only to child processes, which there are none of, the hints do not change what is read,
 * and no file of the game folder is ever opened for writing here; so those are dropped and the file
 * is opened by the game's read-only model (file_fixture.h). Reads only; anything else stops. */
static uint32_t sound_create_file(uint32_t sp){
    uint32_t a[7];for(unsigned i=0;i<7;i++)a[i]=SOUND_ARG(i);
    if(a[3]){if(!process_access(a[3],12,1)||MEM32(a[3])!=12u||MEM32(a[3]+4u)||MEM32(a[3]+8u)>1u)SOUND_STOP();a[3]=0;}
    a[5]&=~0x18000000u;
    if(a[1]!=0x80000000u||(a[2]&~3u))SOUND_STOP();
    a[2]&=1u;
    /* Windows takes '/' as a separator (isactwin names its banks "workresource/sounds/..."); the
       file model takes '\\': the name is copied with backslashes. */
    static uint32_t name_copy;
    if(!name_copy){name_copy=galloc(264);if(!name_copy)exit(91);}
    const char *name=cpp_checked_string(a[0],260);const size_t length=strlen(name);
    for(size_t i=0;i<=length;i++)MEM8(name_copy+(uint32_t)i)=name[i]=='/'?'\\':(uint8_t)name[i];
    a[0]=name_copy;
    const uint32_t inside=cpp_game_folder_prefix(a[0]);
    if(inside)a[0]+=inside;
    lock_stop_note=cpp_checked_string(a[0],260);
    const uint32_t handle=cpp_open_readonly(a);
    lock_stop_note=NULL;
    return handle;
}
/* The current directory is the game folder as the game sees it (PROCESS_CRT+0x600, "C:\\Psychonauts").
 * GetCurrentDirectoryA(size, buffer): the length without the NUL, or the size needed with it. */
static uint32_t sound_current_directory(uint32_t sp){
    const uint32_t size=SOUND_ARG(0),buffer=SOUND_ARG(1);
    const char *folder=cpp_checked_string(PROCESS_CRT+0x600,260);const uint32_t length=(uint32_t)strlen(folder);
    if(size<=length)return length+1u;
    if(!process_access(buffer,length+1u,3))SOUND_STOP();
    memcpy((void *)XBOX_PTR(buffer),folder,length+1u);
    return length;
}
/* GetFullPathNameA(name, size, buffer, file part): as Windows builds it without looking at the disk:
 * slashes become backslashes, a relative name joins the current directory (a name starting with a
 * backslash the current drive; "C:name" the current directory of that drive, the game's), "." and ".." go; the file part points at the last component. Names
 * with another drive, UNC names and device names stop. */
static uint32_t sound_full_path(uint32_t sp){
    const uint32_t size=SOUND_ARG(1),buffer=SOUND_ARG(2),part=SOUND_ARG(3);
    const char *name=cpp_checked_string(SOUND_ARG(0),260),*folder=cpp_checked_string(PROCESS_CRT+0x600,260);
    char joined[600];
    lock_stop_note=name;
    if(!*name||(name[0]=='\\'&&name[1]=='\\')||(name[0]=='/'&&name[1]=='/'))SOUND_STOP();
    if(name[1]==':'){
        if((name[0]|32)!=(folder[0]|32))SOUND_STOP();
        if(name[2]=='\\'||name[2]=='/')snprintf(joined,sizeof joined,"%s",name);
        else snprintf(joined,sizeof joined,"%s\\%s",folder,name+2); /* "C:x": relative to that drive's current directory */
    }
    else if(name[0]=='\\'||name[0]=='/')snprintf(joined,sizeof joined,"%c:%s",folder[0],name);
    else snprintf(joined,sizeof joined,"%s\\%s",folder,name);
    for(char *c=joined;*c;c++)if(*c=='/')*c='\\';
    /* Components after "C:" */
    char out[600];size_t used=2;memcpy(out,joined,2);
    for(const char *c=joined+2;*c;){
        while(*c=='\\')c++;
        if(!*c)break;
        const char *end=strchr(c,'\\');const size_t length=end?(size_t)(end-c):strlen(c);
        if(length==1&&c[0]=='.'){}
        else if(length==2&&c[0]=='.'&&c[1]=='.'){while(used>2&&out[used-1]!='\\')used--;if(used>2)used--;}
        else{if(used+1+length>=sizeof out)SOUND_STOP();out[used++]='\\';memcpy(out+used,c,length);used+=length;}
        c+=length;
    }
    if(used==2)out[used++]='\\';
    const int trailing=joined[strlen(joined)-1]=='\\'&&used>3;
    if(trailing)out[used++]='\\';
    out[used]=0;
    lock_stop_note=NULL;
    if(size<=used)return (uint32_t)used+1u;
    if(!process_access(buffer,(uint32_t)used+1u,3)||(part&&!process_access(part,4,3)))SOUND_STOP();
    memcpy((void *)XBOX_PTR(buffer),out,used+1u);
    if(part){const char *last=strrchr(out,'\\');MEM32(part)=trailing||!last||!last[1]?0u:buffer+(uint32_t)(last+1-out);}
    return (uint32_t)used;
}
/* GetDriveTypeA: the game folder's drive is a fixed disk (DRIVE_FIXED, 3); any other root stops. */
static uint32_t sound_drive_type(uint32_t sp){
    const char *root=SOUND_ARG(0)?cpp_checked_string(SOUND_ARG(0),260):cpp_checked_string(PROCESS_CRT+0x600,260);
    if((root[0]|32)!=(cpp_checked_string(PROCESS_CRT+0x600,4)[0]|32)||root[1]!=':'||(SOUND_ARG(0)&&(root[2]!='\\'||root[3])))SOUND_STOP();
    return 3u;
}
/* SetCurrentDirectoryA: the game folder itself (no change). The file model resolves names against
 * the game folder, so another directory stops, naming it. */
static uint32_t sound_set_directory(uint32_t sp){
    const char *path=cpp_checked_string(SOUND_ARG(0),260),*folder=cpp_checked_string(PROCESS_CRT+0x600,260);
    size_t length=strlen(path);while(length>3&&(path[length-1]=='\\'||path[length-1]=='/'))length--;
    if(length!=strlen(folder)||strncasecmp(path,folder,length)){lock_stop_note=path;SOUND_STOP();}
    return 1;
}
/* SetEnvironmentVariableA: only the per-drive current directory "=X:" that the C runtime's _chdir
 * records; kept here, as nothing in the DLLs reads the environment back (their C runtime copied it
 * at start-up). Other names stop. */
static char sound_drive_directory[26][264];
static uint32_t sound_set_environment(uint32_t sp){
    const char *name=cpp_checked_string(SOUND_ARG(0),64);
    if(name[0]!='='||!((name[1]|32)>='a'&&(name[1]|32)<='z')||name[2]!=':'||name[3]){lock_stop_note=name;SOUND_STOP();}
    char *slot=sound_drive_directory[(name[1]|32)-'a'];
    if(!SOUND_ARG(1)){slot[0]=0;return 1;}
    const char *value=cpp_checked_string(SOUND_ARG(1),260);
    snprintf(slot,264,"%s",value);
    return 1;
}
/* GetFileType: a file the model opened is a disk file (FILE_TYPE_DISK, 1); other handles stop. */
static uint32_t sound_file_type(uint32_t sp){
    const uint32_t handle=SOUND_ARG(0),slot=(handle-0x0f080100u)/16u;
    if(handle<0x0f080100u||(handle-0x0f080100u)%16u||slot>=CPP_FILE_SLOTS||!cpp_files[slot].file)SOUND_STOP();
    return 1u;
}
static const struct {const char *name;unsigned arguments;sound_service_fn run;} sound_services[]={
    {"KERNEL32.dll!GetFileType",1,sound_file_type},
    {"KERNEL32.dll!SetEnvironmentVariableA",2,sound_set_environment},
    {"KERNEL32.dll!SetCurrentDirectoryA",1,sound_set_directory},
    {"KERNEL32.dll!GetCurrentDirectoryA",2,sound_current_directory},
    {"KERNEL32.dll!GetFullPathNameA",4,sound_full_path},
    {"KERNEL32.dll!GetDriveTypeA",1,sound_drive_type},
    {"KERNEL32.dll!CreateFileA",7,sound_create_file},
    {"WINMM.dll!timeGetDevCaps",2,sound_time_caps},
    {"WINMM.dll!timeSetEvent",5,sound_time_set},
    {"WINMM.dll!timeKillEvent",1,sound_time_kill},
    {"WINMM.dll!midiOutOpen",5,sound_midi_open},
    {"OpenAL32.dll!alBufferData",5|SOUND_CDECL,sound_al_buffer_data},
    {"OpenAL32.dll!alDeleteBuffers",2|SOUND_CDECL,sound_al_delete_buffers},
    {"OpenAL32.dll!alDeleteSources",2|SOUND_CDECL,sound_al_delete_sources},
    {"OpenAL32.dll!alDistanceModel",1|SOUND_CDECL,sound_al_distance_model},
    {"OpenAL32.dll!alGenBuffers",2|SOUND_CDECL,sound_al_gen_buffers},
    {"OpenAL32.dll!alGenSources",2|SOUND_CDECL,sound_al_gen_sources},
    {"OpenAL32.dll!alGetEnumValue",1|SOUND_CDECL,sound_al_get_enum},
    {"OpenAL32.dll!alGetError",0|SOUND_CDECL,sound_al_get_error},
    {"OpenAL32.dll!alGetListenerf",2|SOUND_CDECL,sound_al_get_listenerf},
    {"OpenAL32.dll!alGetListenerfv",2|SOUND_CDECL,sound_al_get_listenerfv},
    {"OpenAL32.dll!alGetProcAddress",1|SOUND_CDECL,sound_al_proc},
    {"OpenAL32.dll!alGetSourcef",3|SOUND_CDECL,sound_al_get_sourcef},
    {"OpenAL32.dll!alGetSourcefv",3|SOUND_CDECL,sound_al_get_sourcefv},
    {"OpenAL32.dll!alGetSourcei",3|SOUND_CDECL,sound_al_get_sourcei},
    {"OpenAL32.dll!alIsExtensionPresent",1|SOUND_CDECL,sound_al_extension},
    {"OpenAL32.dll!alListenerf",2|SOUND_CDECL,sound_al_listenerf},
    {"OpenAL32.dll!alListenerfv",2|SOUND_CDECL,sound_al_listenerfv},
    {"OpenAL32.dll!alSourcePause",1|SOUND_CDECL,sound_al_pause},
    {"OpenAL32.dll!alSourcePlay",1|SOUND_CDECL,sound_al_play},
    {"OpenAL32.dll!alSourcePlayv",2|SOUND_CDECL,sound_al_playv},
    {"OpenAL32.dll!alSourceQueueBuffers",3|SOUND_CDECL,sound_al_queue},
    {"OpenAL32.dll!alSourceStop",1|SOUND_CDECL,sound_al_stop},
    {"OpenAL32.dll!alSourceUnqueueBuffers",3|SOUND_CDECL,sound_al_unqueue},
    {"OpenAL32.dll!alSourcef",3|SOUND_CDECL,sound_al_sourcef},
    {"OpenAL32.dll!alSourcefv",3|SOUND_CDECL,sound_al_sourcefv},
    {"OpenAL32.dll!alSourcei",3|SOUND_CDECL,sound_al_sourcei},
    {"OpenAL32.dll!alcCloseDevice",1|SOUND_CDECL,sound_alc_close},
    {"OpenAL32.dll!alcCreateContext",2|SOUND_CDECL,sound_alc_create},
    {"OpenAL32.dll!alcDestroyContext",1|SOUND_CDECL,sound_alc_destroy},
    {"OpenAL32.dll!alcGetContextsDevice",1|SOUND_CDECL,sound_alc_device},
    {"OpenAL32.dll!alcMakeContextCurrent",1|SOUND_CDECL,sound_alc_current},
    {"OpenAL32.dll!alcOpenDevice",1|SOUND_CDECL,sound_alc_open},
    {"OpenAL32.dll!alcProcessContext",1|SOUND_CDECL,sound_alc_process},
    {"OpenAL32.dll!alcSuspendContext",1|SOUND_CDECL,sound_alc_suspend},
    {"KERNEL32.dll!GetStartupInfoA",1,sound_startup_info},
    {"KERNEL32.dll!TlsAlloc",0,sound_tls_alloc},
    {"KERNEL32.dll!TlsFree",1,sound_tls_free},
    {"KERNEL32.dll!TlsGetValue",1,sound_tls_get},
    {"KERNEL32.dll!TlsSetValue",2,sound_tls_set},
    {"KERNEL32.dll!GetSystemTimeAsFileTime",1,sound_get_system_time},
    {"KERNEL32.dll!GetCurrentProcessId",0,sound_process_id},
    {"KERNEL32.dll!GetCurrentThreadId",0,sound_thread_id},
    {"KERNEL32.dll!HeapCreate",3,sound_heap_create},
    {"KERNEL32.dll!HeapDestroy",1,sound_heap_destroy},
    {"KERNEL32.dll!GetProcessHeap",0,sound_process_heap},
    {"KERNEL32.dll!HeapAlloc",3,sound_heap_alloc},
    {"KERNEL32.dll!HeapFree",3,sound_heap_free},
    {"KERNEL32.dll!HeapReAlloc",4,sound_heap_realloc},
    {"KERNEL32.dll!HeapSize",3,sound_heap_size},
    {"KERNEL32.dll!GetModuleHandleW",1,sound_module_w},
    {"KERNEL32.dll!GetModuleHandleA",1,sound_module_a},
    {"KERNEL32.dll!GetProcAddress",2,sound_proc_address},
    {"KERNEL32.dll!LoadLibraryA",1,sound_load_library},
    {"KERNEL32.dll!FreeLibrary",1,sound_free_library},
    {"KERNEL32.dll!InitializeCriticalSectionAndSpinCount",2,sound_cs_spin},
    {"KERNEL32.dll!InterlockedIncrement",1,sound_increment},
    {"KERNEL32.dll!InterlockedDecrement",1,sound_decrement},
    {"KERNEL32.dll!SetLastError",1,sound_set_last_error},
    {"KERNEL32.dll!GetStdHandle",1,sound_std_handle},
    {"KERNEL32.dll!SetHandleCount",1,sound_handle_count},
    {"KERNEL32.dll!GetCommandLineA",0,sound_command_line},
    {"KERNEL32.dll!GetEnvironmentStrings",0,sound_environment_a},
    {"KERNEL32.dll!GetEnvironmentStringsW",0,sound_environment_w},
    {"KERNEL32.dll!FreeEnvironmentStringsA",1,sound_free_environment},
    {"KERNEL32.dll!FreeEnvironmentStringsW",1,sound_free_environment},
    {"KERNEL32.dll!GetModuleFileNameA",3,sound_module_file},
    {"KERNEL32.dll!GetACP",0,sound_acp},
    {"KERNEL32.dll!GetOEMCP",0,sound_oemcp},
    {"KERNEL32.dll!IsValidCodePage",1,sound_valid_code_page},
    {"KERNEL32.dll!GetCPInfo",2,sound_cp_info},
    {"KERNEL32.dll!WideCharToMultiByte",8,sound_wide_to_multi},
    {"KERNEL32.dll!MultiByteToWideChar",6,sound_multi_to_wide},
    {"KERNEL32.dll!GetStringTypeW",4,sound_string_type_w},
    {"KERNEL32.dll!LCMapStringW",6,sound_lcmap_w},
};
static unsigned sound_service_index;
static void sound_service(void) {
    const uint32_t sp=g_esp;
    const unsigned n=sound_services[sound_service_index].arguments&0xffu;
    if(!process_access(sp,4u+4u*n,1))sound_refused();
    process_crt_target=sound_unbound_called; /* a stop inside names this import's token */
    const uint32_t result=sound_services[sound_service_index].run(sp);
    /* stdcall pops the arguments; cdecl (SOUND_CDECL) leaves them to the caller */
    g_eax=result;g_esp=sp+4u+((sound_services[sound_service_index].arguments&SOUND_CDECL)?0u:4u*n);
}
static recomp_func_t sound_token(uint32_t va) {
    if(va>=SOUND_VORBIS_TOKEN&&va<SOUND_VORBIS_TOKEN+16u*(sizeof sound_vorbis/sizeof *sound_vorbis)&&!((va-SOUND_VORBIS_TOKEN)%16u)){
        sound_vorbis_index=(va-SOUND_VORBIS_TOKEN)/16u;process_crt_target=va;
        return rec_token(va,sound_vorbis_service);
    }
    if(va<SOUND_UNBOUND_TOKEN||va>=SOUND_UNBOUND_TOKEN+16u*SOUND_UNBOUND_LIMIT||(va-SOUND_UNBOUND_TOKEN)%16u)return NULL;
    const uint32_t index=(va-SOUND_UNBOUND_TOKEN)/16u;
    if(index>=sound_unbound_count)return NULL;
    sound_unbound_called=va;
    for(unsigned k=0;k<sizeof sound_services/sizeof *sound_services;k++)
        if(!strcasecmp(sound_services[k].name,sound_unbound[index])){sound_service_index=k;return rec_token(va,sound_service);}
    /* The game's answer, recorded at the DLL's own token: the original DLL code jumps there. */
    if(sound_import_game[index]){recomp_func_t game=process_lookup_host(sound_import_game[index]);if(game)return rec_token(va,game);}
    return sound_unbound_stop;
}

/* Calls a DLL function: `count` stack arguments, stdcall or cdecl, as a recorded callback. */
static uint32_t sound_guest_call(uint32_t function,unsigned count,const uint32_t *arguments,int stdcall) {
    const uint32_t outer_token=process_crt_target;
    const uint32_t sp=g_esp,bp=g_ebp,seh=g_seh_ebp,bx=g_ebx,si=g_esi,di=g_edi;
    const uint32_t fs=g_fs_base,head=MEM32(fs);
    const int df=g_df,top=g_fp_top;
    const uint16_t control=g_fp_control_word;
    recomp_func_t entry=bulk_lookup(function);
    if(!entry||!process_access(sp-4u*(count+1),4u*(count+1),3))lock_stop_at(9,function);
    for(unsigned i=count;i>0;i--)PUSH32(g_esp,arguments[i-1]);
    PUSH32(g_esp,0xFFFFFFF0u); /* return address: never jumped to */
    g_eax=function;
    rec_callback(function,entry)();
    if(!stdcall)g_esp+=4u*count;
    process_crt_target=outer_token;
    if(g_esp!=sp||g_ebx!=bx||g_esi!=si||g_edi!=di||g_fs_base!=fs||MEM32(fs)!=head||g_df!=df||g_fp_top!=top||g_fp_control_word!=control){
        fprintf(stderr,"sound DLLs: %08X returned with the caller's state changed\n",function);
        exit(97);
    }
    g_ebp=bp;
    g_seh_ebp=seh;
    return g_eax;
}

/* DLL_PROCESS_ATTACH for both, once. */
static void sound_dlls_attach(void) {
    if(sound_dlls_attached)return;
    sound_dlls_attached=1;
    for(unsigned k=0;k<SOUND_DLLS;k++){
        const uint32_t arguments[3]={sound_dlls[k].base,1u,0u};
        const uint32_t result=sound_guest_call(sound_dll_entry[k],3,arguments,1);
        fprintf(stderr,"sound DLLs: %s attached: %08X\n",sound_dlls[k].name,result);
        if(!result)lock_stop_at(8,sound_dll_entry[k]);
    }
}

/* The game's call of a sound DLL export through its import token: the DLL's export, cdecl. */
static uint32_t sound_export_call(unsigned k,uint32_t sp,unsigned count) {
    if(!process_access(sp+4,4u*count,1))lock_stop_at(8,process_crt_target);
    uint32_t arguments[4];
    for(unsigned i=0;i<count;i++)arguments[i]=MEM32(sp+4+4*i);
    sound_dlls_attach();
    return sound_guest_call(sound_dll_export[k],count,arguments,0);
}

/* MXCSR for the DLLs' ldmxcsr/stmxcsr (tools/pipeline/regenerate_game.py, dll=True). The runtime's
 * SSE arithmetic rounds to nearest with every exception masked, without flush-to-zero or
 * denormals-are-zero: the default 0x1F80. A load of anything else in the control bits stops. The
 * status flags (bits 0-5) are kept as loaded and not updated by arithmetic, as the x87 exception
 * flags are not modelled (CURRENT_STATE.md, decided by the owner 2026-11-14). */
static uint32_t sound_mxcsr=0x1f80u;
void psychonauts_ldmxcsr(uint32_t value,uint32_t site) {
    if((value&~0x3fu)!=0x1f80u){fprintf(stderr,"ldmxcsr %08X at %08X is not modelled\n",value,site);lock_stop_at(9,site);}
    sound_mxcsr=value;
}
uint32_t psychonauts_stmxcsr(void){return sound_mxcsr;}

/* EFLAGS at the DLLs' C runtime CPUID probe (tools/pipeline/regenerate_game.py, dll=True; the
 * same bytes in both DLLs): pushfd, toggle bit 21 (ID), popfd, pushfd, compare, popfd the saved
 * word. As the game's own probe (c_initialization_fixture.h, psychonauts_probe_pushfd): the first
 * pushfd follows xor eax,eax, so the arithmetic flags are defined (AF is not, and is 0 here), and
 * ID and DF are the process's current ones (cpu_flags); a popfd sets them and the second pushfd
 * reads back what it set. So the DLLs find CPUID and run it, as on Windows. Other sites stop. */
static const struct {uint32_t site;unsigned kind;} sound_flag_sites[]={
    {0x3010EBD9u,0},{0x3010EBE3u,1},{0x3010EBE4u,2},{0x3010EBEBu,1}, /* AudioDrv */
    {0x3002BFC7u,0},{0x3002BFD1u,1},{0x3002BFD2u,2},{0x3002BFD9u,1}, /* isactwin */
};
static unsigned sound_flag_kind(uint32_t site){
    for(unsigned i=0;i<sizeof sound_flag_sites/sizeof *sound_flag_sites;i++)if(sound_flag_sites[i].site==site)return sound_flag_sites[i].kind;
    lock_stop_at(9,site);
}
uint32_t psychonauts_sound_pushfd(uint32_t site){
    const unsigned kind=sound_flag_kind(site);
    if(kind==1)lock_stop_at(9,site);
    return kind==0?0x246u|(cpu_flags&0x200000u)|((uint32_t)g_df<<10):cpu_flags;
}
void psychonauts_sound_popfd(uint32_t flags,uint32_t site){
    if(sound_flag_kind(site)!=1||(flags&~0x200cd5u)!=0x202u)lock_stop_at(9,site); /* status flags, DF, ID; IF and bit 1 set */
    cpu_flags=flags;g_df=(flags>>10)&1u;
}

/* The C runtime's maths entries statically linked in the DLLs (pow, log10, sin, exp, _CIexp): their
 * x87 routines go through the old classification dispatcher (fxam, xlatb, a jump through a computed
 * table), which is not translated, and their SSE2 routines use instructions that are not lifted. They
 * are the same routines as msvcr90's, which the game imports and the runtime answers (decision D6,
 * crt_unary_fixture.h, crt_pow_fixture.h): tools/sound/build_dlls.py replaces each entry's body with
 * a call here, which answers it the same way, with the host's libm, in the same domains (positive
 * finite base and finite exponent and result for pow, positive finite for log10, finite for sin, the
 * measured exp domain, exp's overflow and underflow), under the control word 0x27F. Anything else
 * stops. The plain forms take their arguments on the stack (cdecl, the caller pops), the _CI forms
 * in ST(0) (and ST(1) for _CIpow); the result is left in ST(0). */
enum {SOUND_POW,SOUND_LOG10,SOUND_SIN,SOUND_EXP,SOUND_CIEXP,SOUND_CIPOW,SOUND_CILOG10,SOUND_CISIN,SOUND_CISQRT};
static const struct {uint32_t entry;unsigned kind;} sound_math_entries[]={
    {0x3010A330u,SOUND_EXP},{0x3010A36Cu,SOUND_CIEXP},{0x3010A3C0u,SOUND_POW},{0x3010A400u,SOUND_CIPOW},
    {0x3010AC80u,SOUND_LOG10},{0x3010ACC0u,SOUND_CILOG10},
    {0x30027820u,SOUND_LOG10},{0x30027860u,SOUND_CILOG10},{0x30027970u,SOUND_POW},{0x300279B0u,SOUND_CIPOW},
    {0x30028CB0u,SOUND_SIN},{0x30028CF0u,SOUND_CISIN},{0x30029120u,SOUND_EXP},{0x3002915Cu,SOUND_CIEXP},
    {0x30028BF0u,SOUND_CISQRT}, /* x87 only: no SSE2 dispatcher */
};
static double sound_stack_double(uint32_t at){
    if(!process_access(at,8,1))lock_stop_at(9,at);
    uint64_t bits=(uint64_t)MEM32(at)|((uint64_t)MEM32(at+4u)<<32);double value;memcpy(&value,&bits,8);return value;
}
static int sound_exp_domain(double x){const double size=fabs(x);return isfinite(x)&&(size<0x1p-1022||(size>=0x1p-30&&size<512.0));}
/* exp beyond the measured domain where the result is not in doubt: overflow (x above 709.79, the
 * largest finite result's argument) gives +inf and underflow (x below -745.14) +0, as the Microsoft
 * routine returns them. Its error path also sets the C runtime's errno to ERANGE in the DLL's own
 * per-thread data, which is not done here. AudioDrv reaches this without EAX: 0x30107720 fills its
 * reverb properties only through EAXGet, so the millibel values it then converts (0x301037F0) are
 * whatever the stack held, as on a Windows machine without EAX. */
static int sound_exp_limit(double x,double *result){
    if(isfinite(x)&&x>709.79){*result=INFINITY;return 1;}
    if(isfinite(x)&&x<-745.14){*result=0.0;return 1;}
    return 0;
}
static _Noreturn void sound_math_refused(uint32_t entry){
    fprintf(stderr,"sound DLL maths refused at %08X (return %08X): control %04X, ST(0) %.17g, stack %.17g %.17g\n",entry,MEM32(g_esp),g_fp_control_word,
            g_fp_stack[g_fp_top&7],process_access(g_esp+4u,16,1)?sound_stack_double(g_esp+4u):0.0,process_access(g_esp+4u,16,1)?sound_stack_double(g_esp+12u):0.0);
    lock_stop_at(9,entry);
}
static void sound_math_answer(uint32_t entry){
    unsigned kind=99;
    for(unsigned i=0;i<sizeof sound_math_entries/sizeof *sound_math_entries;i++)if(sound_math_entries[i].entry==entry)kind=sound_math_entries[i].kind;
    if(kind==99||g_fp_control_word!=0x27fu||fegetround()!=FE_TONEAREST)sound_math_refused(entry);
    double result=0.0;
    if(kind==SOUND_CIEXP){
        const double x=g_fp_stack[g_fp_top&7];double limit;
        if(sound_exp_limit(x,&limit))g_fp_stack[g_fp_top&7]=limit;
        else{if(!sound_exp_domain(x))sound_math_refused(entry);g_fp_stack[g_fp_top&7]=exp(x);}
    }else if(kind==SOUND_CIPOW){
        /* ST(1) to the power ST(0); one is popped and the result is left in ST(0). */
        const double y=g_fp_stack[g_fp_top&7],x=g_fp_stack[(g_fp_top+1)&7];
        if(!(x>0.0)||!isfinite(x)||!isfinite(y))sound_math_refused(entry);
        const double r=pow(x,y);
        if(!isfinite(r)||r==0.0)sound_math_refused(entry);
        g_fp_top=(g_fp_top+1)&7;g_fp_stack[g_fp_top]=r;
    }else if(kind==SOUND_CISQRT){
        /* fsqrt at 53-bit precision rounds correctly, as the host's sqrt does: one answer. */
        const double x=g_fp_stack[g_fp_top&7];
        if(!(x>=0.0)||!isfinite(x))sound_math_refused(entry);
        g_fp_stack[g_fp_top&7]=sqrt(x);
    }else if(kind==SOUND_CILOG10||kind==SOUND_CISIN){
        const double x=g_fp_stack[g_fp_top&7];
        if(kind==SOUND_CILOG10?!(x>0.0)||!isfinite(x):!isfinite(x))sound_math_refused(entry);
        g_fp_stack[g_fp_top&7]=kind==SOUND_CILOG10?log10(x):sin(x);
    }else{
        const double x=sound_stack_double(g_esp+4u);
        if(kind==SOUND_POW){
            const double y=sound_stack_double(g_esp+12u);
            if(!(x>0.0)||!isfinite(x)||!isfinite(y))sound_math_refused(entry);
            result=pow(x,y);
            if(!isfinite(result)||result==0.0)sound_math_refused(entry);
        }else if(kind==SOUND_LOG10){if(!(x>0.0)||!isfinite(x))sound_math_refused(entry);result=log10(x);}
        else if(kind==SOUND_SIN){if(!isfinite(x))sound_math_refused(entry);result=sin(x);}
        else if(!sound_exp_limit(x,&result)){if(!sound_exp_domain(x))sound_math_refused(entry);result=exp(x);}
        g_fp_top=(g_fp_top+7)&7;g_fp_stack[g_fp_top]=result;
    }
    g_esp+=4u; /* ret */
}

/* The C runtime's memcpy and memmove (VC8 memcpy.asm, two copies of the same code in each DLL): their
 * tail tables are indexed by `and edx, 3`, a bound the switch recovery cannot prove. Copying has one
 * answer, so tools/sound/build_dlls.py replaces their bodies with a call here, which copies count
 * bytes from source to destination as that code does, overlapping ranges included (memmove), and
 * returns the destination, as msvcr90's, which the game imports and the runtime answers. Found by
 * their exact opening bytes (build_dlls.py, copy_entries). cdecl: the caller pops the arguments. */
static void sound_memmove_answer(uint32_t entry){
    if(!process_access(g_esp,16,1))lock_stop_at(9,entry);
    const uint32_t destination=MEM32(g_esp+4u),source=MEM32(g_esp+8u),count=MEM32(g_esp+12u);
    if(count&&(!process_access(destination,count,3)||!process_access(source,count,1)))lock_stop_at(9,entry);
    if(count)memmove((void *)XBOX_PTR(destination),(const void *)XBOX_PTR(source),count);
    g_eax=destination;
    g_esp+=4u; /* ret */
}
/* Both are project code standing in for DLL code, so each call is a recorded crossing (an IN at
 * the function's entry, an OUT at its return): the replay applies their results instead of
 * running the DLL's own routines (roadmap V1). */
void psychonauts_sound_math(uint32_t entry){
    const uint32_t resume=process_access(g_esp,4,1)?MEM32(g_esp):0;
    rec_in(REC_WHY_TOKEN,entry);
    sound_math_answer(entry);
    rec_out(REC_HOW_RETURN,resume);
}
void psychonauts_sound_memmove(uint32_t entry){
    const uint32_t resume=process_access(g_esp,4,1)?MEM32(g_esp):0;
    rec_in(REC_WHY_TOKEN,entry);
    sound_memmove_answer(entry);
    rec_out(REC_HOW_RETURN,resume);
}
#endif
