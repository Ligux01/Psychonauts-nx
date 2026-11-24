/* Read-only reached Win32 file contracts; SH2 case matching and bounce reads. */
#include "sh2_file_path.inc"
#include "sh2_file_read.inc"
#include <errno.h>
_Static_assert(sizeof(off_t)==8,"Win32 file positions require 64-bit off_t");
/* Open files. Handles are 0x0F080100 + 16 * slot. With sound enabled, a
 * fresh game's camp load keeps more than 32 handles open at the same time.
 * The start-up harness only exercises its original eight slots. */
#ifdef SH2_WHOLE_GAME
#define CPP_FILE_SLOTS 128u
#else
#define CPP_FILE_SLOTS 8u
#endif
static struct {FILE *file;uint32_t words[8];char path[260];uint32_t share,userdata,pending;char host[768];} cpp_files[CPP_FILE_SLOTS];
static uint32_t cpp_file_totals[8];
#include "file_read_cache.h"
#ifdef SH2_USERDATA_SERVICES
#include "userdata_fixture.h"
#endif
/* The names in game-folder directory `dir`, read from the host once per run: the game folder is
 * immutable input (directory_fixture.h checks it against the captured one). On the Switch every
 * directory read is a file-system request, and listing the 910-entry shader cache folder again
 * for each of its files kept the first frame minutes away (2026-11-20). NULL when the directory
 * cannot be opened (nothing is kept then) or the table is full. */
#define CPP_LISTING_LIMIT 128u
static struct {char *path;char **names;unsigned count;} cpp_listings[CPP_LISTING_LIMIT];
static unsigned cpp_listing_count;
static int cpp_listing(const char *dir) {
    for(unsigned i=0;i<cpp_listing_count;i++)if(!strcmp(cpp_listings[i].path,dir))return (int)i;
    if(cpp_listing_count==CPP_LISTING_LIMIT)return -1;
    DIR *d=opendir(dir);if(!d)return -1;
    char **names=NULL;unsigned count=0,capacity=0;struct dirent *e;
    while((e=readdir(d))){
        if(count==capacity){capacity=capacity?2*capacity:64;names=realloc(names,capacity*sizeof *names);if(!names)exit(91);}
        if(!(names[count++]=strdup(e->d_name)))exit(91);
    }
    closedir(d);
    const unsigned slot=cpp_listing_count++;
    if(!(cpp_listings[slot].path=strdup(dir)))exit(91);
    cpp_listings[slot].names=names;cpp_listings[slot].count=count;
    return (int)slot;
}
/* One case-insensitive path component; ambiguity stays a guarded stop. */
static int cpp_ci_component(const char *dir,const char *name,char *out,size_t n) {
    const int k=cpp_listing(dir);int found=0;
    if(k>=0){
        for(unsigned i=0;i<cpp_listings[k].count;i++)
            if(!strcasecmp(cpp_listings[k].names[i],name)){if(found++)lock_stop_at(8,process_crt_target);snprintf(out,n,"%s",cpp_listings[k].names[i]);}
        return found;
    }
    DIR *d=opendir(dir);struct dirent *e;
    while(d && (e=readdir(d)))
        if(!strcasecmp(e->d_name,name)){if(found++){closedir(d);lock_stop_at(8,process_crt_target);}snprintf(out,n,"%s",e->d_name);}
    if(d)closedir(d);
    return found;
}
/* Stops an open, saying why beside the file name (lock_stop_note). */
static void cpp_open_refuse(const char *why) {
#ifdef SH2_WHOLE_GAME
    static char note[400];
    snprintf(note,sizeof note,"%s (%s)",lock_stop_note?lock_stop_note:"",why);
    lock_stop_note=note;
#else
    (void)why;
#endif
    lock_stop_at(8,process_crt_target);
}
#include "file_trace.h"
static uint32_t cpp_open_readonly(const uint32_t *a) {
    if(a[1]!=0x80000000u || a[2]>1 || a[3] || a[4]!=3 || (a[5]!=0x80 && a[5]!=0x60000001u) || a[6])
        cpp_open_refuse("access, sharing, disposition or flags not implemented");
    const char *name=cpp_checked_string(a[0],240),*root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if(!root)root="sdmc:/switch/psychonauts-nx";
#else
    if(!root)root="game";
#endif
    if(!*name || strpbrk(name,"/:"))
        lock_stop_at(8,process_crt_target);
    for(const unsigned char *p=(const unsigned char *)name;*p;p++)if(*p<32 || *p>=128)lock_stop_at(8,process_crt_target);
    file_trace(name);
    unsigned slot=CPP_FILE_SLOTS;
    for(unsigned i=0;i<CPP_FILE_SLOTS;i++)if(!cpp_files[i].file){slot=i;break;}
    if(slot==CPP_FILE_SLOTS)cpp_open_refuse("every file slot in use");
    char actual[256],part[256],path[768];
    size_t used=(size_t)snprintf(path,sizeof path,"%s",root);
    if(used>=sizeof path)lock_stop_at(8,process_crt_target);
    for(const char *cursor=name;;) {
        const char *end=strchr(cursor,'\\');
        const size_t length=end?(size_t)(end-cursor):strlen(cursor);
        if(!length || length>=sizeof part)lock_stop_at(8,process_crt_target);
        memcpy(part,cursor,length);part[length]=0;
        if(!strcmp(part,".") || !strcmp(part,".."))lock_stop_at(8,process_crt_target);
        if(!cpp_ci_component(path,part,actual,sizeof actual)){
            MEM32(g_fs_base+0x34)=end?3u:2u;cpp_file_totals[1]++;return 0xffffffffu;
        }
        const int added=snprintf(path+used,sizeof path-used,"/%s",actual);
        if(added<0 || (size_t)added>=sizeof path-used)lock_stop_at(8,process_crt_target);
        used+=(size_t)added;
        if(!end)break;
        cursor=end+1;
    }
    FILE *file=fopen(path,"rb");
    if(!file){
        unsigned err=errno==ENOENT?2:errno==EACCES?5:errno==EMFILE||errno==ENFILE?4:0;
        if(!err)lock_stop_at(8,process_crt_target);
        MEM32(g_fs_base+0x34)=err;cpp_file_totals[1]++;return 0xffffffffu;
    }
    struct stat st;
    if(fstat(fileno(file),&st) || !S_ISREG(st.st_mode)){fclose(file);lock_stop_at(8,process_crt_target);}
    for(unsigned i=0;i<CPP_FILE_SLOTS;i++) {
        /* Windows would refuse an exclusive pairing; that branch is not admitted. */
#ifdef __SWITCH__
        /* The SD card's file system gives no inode numbers (every file looked like every other,
         * found on hardware, 2026-11-20): the same file is the same resolved path. */
        const int same=cpp_files[i].file && !cpp_files[i].userdata && !strcmp(cpp_files[i].host,path);
#else
        struct stat other;
        const int same=cpp_files[i].file && !fstat(fileno(cpp_files[i].file),&other) && other.st_dev==st.st_dev && other.st_ino==st.st_ino;
#endif
        if(same && (!a[2] || !cpp_files[i].share)){fclose(file);cpp_open_refuse("already open without shared reading");}
    }
    /* The read cache owns buffering for immutable game files. */
    if (setvbuf(file, NULL, _IONBF, 0)) {
        fclose(file);
        cpp_open_refuse("cannot set game file buffering");
    }
    cpp_files[slot].file=file;cpp_files[slot].userdata=0;cpp_files[slot].pending=0;cpp_files[slot].share=a[2];cpp_files[slot].path[0]=0;
    snprintf(cpp_files[slot].host,sizeof cpp_files[slot].host,"%s",path);uint32_t *w=cpp_files[slot].words;
    uint32_t handle=0x0f080100u+16*slot;
    w[0]=1;w[1]=handle;w[2]=w[3]=0;w[4]=(uint32_t)st.st_size;w[5]=(uint32_t)((uint64_t)st.st_size>>32);
    w[6]=a[1];w[7]=a[5];cpp_file_totals[0]++;
    return handle;
}
static void cpp_file_save(uint32_t *out) {
    memcpy(out,cpp_file_totals,sizeof cpp_file_totals);
    for(unsigned i=0;i<8;i++)memcpy(out+8+8*i,cpp_files[i].words,sizeof cpp_files[i].words);
    /* Slots past the eighth fold into the eight so the 72-word record keeps its layout. */
    for(unsigned i=8;i<CPP_FILE_SLOTS;i++)
        for(unsigned k=0;k<8;k++)out[8+8*(i%8u)+k]^=(cpp_files[i].words[k]<<(i%31u))|(cpp_files[i].words[k]>>(32u-i%31u)%32u);
}

#ifdef SH2_WHOLE_GAME
/* Event objects (CreateEventA) and overlapped reads of game files.
 * An overlapped read completes before ReadFile returns, which Windows allows: ReadFile
 * returns TRUE, the OVERLAPPED block holds the final status and byte count, and its event
 * is signaled. So no operation is ever pending and nothing waits on an event; the cases
 * that would need either (an error status, a read at or past the end of the file) stop. */
#define CPP_EVENT_HANDLE 0x0f0a0100u
#define CPP_EVENT_LIMIT CPP_FILE_SLOTS /* one per open overlapped file */
_Static_assert(0x0f080100u + 16u * CPP_FILE_SLOTS <= CPP_EVENT_HANDLE, "file and event handle ranges");
#define CPP_FILE_OVERLAPPED 0x60000001u /* FILE_FLAG_OVERLAPPED|FILE_FLAG_NO_BUFFERING|READONLY */
#ifndef CPP_USERDATA_OVERLAPPED
#define CPP_USERDATA_OVERLAPPED 0xffffffffu /* no user-data overlay: never matches */
#endif
static struct {uint8_t used,manual,signaled;} cpp_events[CPP_EVENT_LIMIT];
static int cpp_event_slot(uint32_t handle) {
    if(handle<CPP_EVENT_HANDLE || handle>=CPP_EVENT_HANDLE+16u*CPP_EVENT_LIMIT || (handle-CPP_EVENT_HANDLE)%16u)return -1;
    const unsigned slot=(handle-CPP_EVENT_HANDLE)/16u;
    return cpp_events[slot].used?(int)slot:-1;
}
/* CreateEventA(security, manual_reset, initial_state, name): unnamed, default security. */
static uint32_t cpp_create_event(const uint32_t *a) {
    unsigned slot=0;
    while(slot<CPP_EVENT_LIMIT && cpp_events[slot].used)slot++;
    if(a[0] || a[1]>1u || a[2]>1u || a[3] || slot==CPP_EVENT_LIMIT) {
        fprintf(stderr,"CreateEventA refused: security %08X manual %08X initial %08X name %08X, %u events open, return %08X\n",
                a[0],a[1],a[2],a[3],slot,MEM32(g_esp));
        lock_stop_at(8,process_crt_target);
    }
    cpp_events[slot].used=1;cpp_events[slot].manual=(uint8_t)a[1];cpp_events[slot].signaled=(uint8_t)a[2];
    return CPP_EVENT_HANDLE+16u*slot;
}
static void cpp_event_signal(int slot) {cpp_events[slot].signaled=1;}
static uint32_t cpp_close_event(uint32_t handle) {
    const int slot=cpp_event_slot(handle);
    if(slot<0)lock_stop_at(8,process_crt_target);
    cpp_events[slot].used=0;
    return 1;
}
/* ReadFile with an OVERLAPPED block on a file opened with FILE_FLAG_OVERLAPPED|NO_BUFFERING. */
static uint32_t cpp_read_overlapped(unsigned slot,const uint32_t *a) {
    const uint32_t block=a[4];
    if(!a[2] || a[2]>8u*1024u*1024u || (a[3] && !process_access(a[3],4,3)) ||
       !process_access(block,20,3) || !process_access(a[1],a[2],3))lock_stop_at(8,process_crt_target);
    const uint32_t event=MEM32(block+16);
    const int signal=event?cpp_event_slot(event):-2;
    const uint64_t offset=(uint64_t)MEM32(block+8)|((uint64_t)MEM32(block+12)<<32);
    const uint64_t size=(uint64_t)cpp_files[slot].words[4]|((uint64_t)cpp_files[slot].words[5]<<32);
    /* Unbuffered reads need sector-aligned offset, length and buffer (512 bytes). */
    if(signal==-1 || ((offset|a[1]|a[2])&511u) || offset>=size || offset>INT64_MAX)lock_stop_at(8,process_crt_target);
    FILE *file=cpp_files[slot].file;
    const size_t count=size-offset<a[2]?(size_t)(size-offset):a[2];
    const size_t got=cpp_readonly_bytes(slot,a[1],count,offset,size);
    if(got!=count || ferror(file))lock_stop_at(8,process_crt_target);
    MEM32(block)=0;MEM32(block+4)=(uint32_t)got; /* Internal=STATUS_SUCCESS, InternalHigh=bytes */
    if(a[3])MEM32(a[3])=(uint32_t)got;
    if(signal>=0)cpp_events[signal].signaled=1;
    cpp_readonly_set_position(slot,offset+got);
    uint64_t total=(uint64_t)cpp_file_totals[4]|((uint64_t)cpp_file_totals[5]<<32);
    total+=got;cpp_file_totals[4]=(uint32_t)total;cpp_file_totals[5]=(uint32_t)(total>>32);cpp_file_totals[3]++;
    return 1;
}
/* GetOverlappedResult(file, overlapped, bytes_out, wait): the read (or the user-data file's write) already completed. */
static uint32_t cpp_overlapped_result(const uint32_t *a) {
    const unsigned slot=(a[0]-0x0f080100u)/16;
    if(a[0]<0x0f080100u || (a[0]-0x0f080100u)%16 || slot>=CPP_FILE_SLOTS || !cpp_files[slot].file ||
       cpp_files[slot].words[7]!=(cpp_files[slot].userdata?CPP_USERDATA_OVERLAPPED:CPP_FILE_OVERLAPPED) || a[3]>1u ||
       !process_access(a[1],20,1) || !process_access(a[2],4,3) || MEM32(a[1]))lock_stop_at(8,process_crt_target);
    MEM32(a[2])=MEM32(a[1]+4);
    return 1;
}
#endif
static uint32_t cpp_read_file(const uint32_t *a) {
#ifdef SH2_USERDATA_SERVICES
    unsigned candidate=(a[0]-0x0f080100u)/16;
    if(a[0]>=0x0f080100u&&(a[0]-0x0f080100u)%16==0&&candidate<CPP_FILE_SLOTS&&cpp_files[candidate].userdata)return cpp_userdata_io(a,0);
#endif
    unsigned slot=(a[0]-0x0f080100u)/16;
    if(a[0]<0x0f080100u || (a[0]-0x0f080100u)%16 || slot>=CPP_FILE_SLOTS || !cpp_files[slot].file) {
        lock_stop_at(8,process_crt_target);
    }
#ifdef SH2_WHOLE_GAME
    if(cpp_files[slot].words[7]==CPP_FILE_OVERLAPPED && a[4])return cpp_read_overlapped(slot,a);
#endif
    if(cpp_files[slot].words[7]!=0x80 || a[4])lock_stop_at(8,process_crt_target);
    if(a[2]>8u*1024u*1024u || !a[3] || !process_access(a[3],4,3) || (a[2] && !process_access(a[1],a[2],3))) {
        fprintf(stderr,"ReadFile refused: buffer %08X bytes %08X out %08X\n",a[1],a[2],a[3]);
        exit(91);
    }
    FILE *file=cpp_files[slot].file;
    const uint64_t position=cpp_readonly_position(slot);
    const uint64_t size=(uint64_t)cpp_files[slot].words[4]|((uint64_t)cpp_files[slot].words[5]<<32);
    const uint64_t remaining=position<size?size-position:0;
    const size_t count=remaining<a[2]?(size_t)remaining:a[2];
    const size_t got=cpp_readonly_bytes(slot,a[1],count,position,size);
    MEM32(a[3])=(uint32_t)got;
    cpp_readonly_set_position(slot,position+got);
    uint64_t total=(uint64_t)cpp_file_totals[4]|((uint64_t)cpp_file_totals[5]<<32);
    total+=got;cpp_file_totals[4]=(uint32_t)total;cpp_file_totals[5]=(uint32_t)(total>>32);cpp_file_totals[3]++;
    if(ferror(file)){MEM32(g_fs_base+0x34)=30;return 0;}
    return 1;
}

/* Game files and user-data files, write time only: the host's modification time. */
static uint32_t cpp_file_time(const uint32_t *a) {
    unsigned slot=(a[0]-0x0f080100u)/16;
    if(a[0]<0x0f080100u || (a[0]-0x0f080100u)%16 || slot>=CPP_FILE_SLOTS || !cpp_files[slot].file ||
       a[1] || a[2] || !a[3] || !process_access(a[3],8,3))lock_stop_at(8,process_crt_target);
    if(cpp_files[slot].userdata && fflush(cpp_files[slot].file))lock_stop_at(8,process_crt_target); /* pending writes count */
    struct stat st;
    if(fstat(fileno(cpp_files[slot].file),&st) || st.st_mtim.tv_sec<0)lock_stop_at(8,process_crt_target);
    const uint64_t ticks=((uint64_t)st.st_mtim.tv_sec*1000000000u+(uint64_t)st.st_mtim.tv_nsec)/100u+116444736000000000ull;
    MEM32(a[3])=(uint32_t)ticks;MEM32(a[3]+4)=(uint32_t)(ticks>>32);
    return 1;
}
static uint32_t cpp_seek_file(const uint32_t *a) {
    unsigned slot=(a[0]-0x0f080100u)/16;
    if(a[0]<0x0f080100u || (a[0]-0x0f080100u)%16 || slot>=CPP_FILE_SLOTS || !cpp_files[slot].file) {
        lock_stop_at(8,process_crt_target);
    }
    if(a[3]>2)lock_stop_at(8,process_crt_target);
    if(a[2] && !process_access(a[2],4,3))exit(91);
    /* Same signed offset/stdio operations as SH2 kernel32 SetFilePointer,
       with explicit negative/overflow guards and checked failure behavior. */
    int64_t offset=a[2]?(int64_t)((uint64_t)a[1]|((uint64_t)MEM32(a[2])<<32)):(int32_t)a[1];
    FILE *file=cpp_files[slot].file;
    const int64_t current=cpp_files[slot].userdata?ftello(file):(int64_t)cpp_readonly_position(slot);
    if(current<0)lock_stop_at(8,process_crt_target);
    uint64_t size=(uint64_t)cpp_files[slot].words[4]|((uint64_t)cpp_files[slot].words[5]<<32);
    if(size>INT64_MAX)lock_stop_at(8,process_crt_target);
    int64_t base=a[3]==0?0:a[3]==1?(int64_t)current:(int64_t)size;
    if(offset<0 && offset < -base){MEM32(g_fs_base+0x34)=131;return 0xffffffffu;}
    if(offset>0 && offset>INT64_MAX-base)lock_stop_at(8,process_crt_target);
    uint64_t position=(uint64_t)(base+offset);
    if(cpp_files[slot].userdata) {
        if(fseeko(file,offset,a[3]==0?SEEK_SET:a[3]==1?SEEK_CUR:SEEK_END))lock_stop_at(8,process_crt_target);
        const off_t actual=ftello(file);
        if(actual<0)lock_stop_at(8,process_crt_target);
        position=(uint64_t)actual;
    }
    if(a[2])MEM32(a[2])=(uint32_t)(position>>32);
    cpp_readonly_set_position(slot,position);
    cpp_file_totals[6]++;return (uint32_t)position;
}

#ifdef SH2_ENGINE_SERVICES
/* The reached migration-marker query. Absence is established from the actual
   readonly namespace; existing DOS attributes are not guessed from POSIX bits. */
static uint32_t cpp_missing_file_attributes(uint32_t address,uint32_t token) {
#ifdef SH2_USERDATA_SERVICES
    char overlay[260];if(cpp_userdata_path(address,overlay))return 0x20;
#endif
    const char *name=cpp_checked_string(address,260);
    const char *cwd=cpp_checked_string(PROCESS_CRT+0x600,260);
    size_t prefix=strlen(cwd);
    if(strncasecmp(name,cwd,prefix) || name[prefix]!=92)lock_stop_at(8,token);
    name+=prefix+1;
    if(!*name || !strcmp(name,".") || !strcmp(name,"..") || strpbrk(name,"/:\\*?"))lock_stop_at(8,token);
    for(const unsigned char *s=(const unsigned char *)name;*s;s++)if(*s<32||*s>=128)lock_stop_at(8,token);
    const char *root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if(!root)root="sdmc:/switch/psychonauts-nx";
#else
    if(!root)root="game";
#endif
    DIR *dir=opendir(root);if(!dir)lock_stop_at(8,token);
    unsigned found=0;struct dirent *entry;errno=0;
    while((entry=readdir(dir)))if(!strcasecmp(entry->d_name,name))++found;
    int error=errno;if(closedir(dir)||error||found)lock_stop_at(8,token);
    MEM32(g_fs_base+0x34)=2;
    return 0xffffffffu;
}
#endif
