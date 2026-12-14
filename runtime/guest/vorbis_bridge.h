/* vorbisfile.dll for isactwin.dll (roadmap M6: Ogg Vorbis streaming), on the host's libvorbisfile.
 *
 * isactwin loads vorbisfile.dll with LoadLibraryA and takes six functions with GetProcAddress:
 * ov_open_callbacks, ov_comment, ov_info, ov_pcm_total, ov_read and ov_clear (all cdecl). They are
 * answered here by the host library: each guest OggVorbis_File (the guest's own block, which the
 * host never writes) is paired with a host one; the guest's read, seek, close and tell callbacks
 * are called back as guest code (sound_guest_call), reading through a guest scratch buffer.
 * ov_info and ov_comment return guest copies of the host's structures (32-bit layouts), made once
 * per file and freed with it. The host decoder can differ from the Windows library in the lowest
 * bits of the samples.
 */
#ifndef VORBIS_BRIDGE_H
#define VORBIS_BRIDGE_H
#include <stdlib.h>
#include <vorbis/vorbisfile.h>

#define VORBIS_FILES 64u
#define VORBIS_SCRATCH 65536u
static struct {
    uint32_t guest;                  /* the guest's OggVorbis_File, 0 when free */
    OggVorbis_File file;
    uint32_t source,read,seek,close,tell;
    uint32_t info,comment;           /* guest copies, made on first request */
} vorbis_files[VORBIS_FILES];
static uint32_t vorbis_scratch;
/* Guest files whose open failed: vorbisfile allows ov_clear on them (it cleared them already). */
/* A failed open owns no decoder. Keep its address until clear or retry even
 * when more failures are outstanding than there are live decoder slots. */
static uint32_t *vorbis_failed;
static size_t vorbis_failed_count, vorbis_failed_capacity;

static int vorbis_forget_failure(uint32_t guest) {
    for (size_t i = 0; i < vorbis_failed_count; i++) {
        if (vorbis_failed[i] != guest) continue;
        vorbis_failed[i] = vorbis_failed[--vorbis_failed_count];
        if (!vorbis_failed_count) {
            free(vorbis_failed);
            vorbis_failed = NULL;
            vorbis_failed_capacity = 0;
        }
        return 1;
    }
    return 0;
}

static void vorbis_note_failure(uint32_t guest) {
    if (vorbis_failed_count == vorbis_failed_capacity) {
        const size_t capacity = vorbis_failed_capacity ? 2 * vorbis_failed_capacity : VORBIS_FILES;
        uint32_t *addresses = realloc(vorbis_failed, capacity * sizeof *addresses);
        if (!addresses) lock_stop_at(8, process_crt_target);
        vorbis_failed = addresses;
        vorbis_failed_capacity = capacity;
    }
    vorbis_failed[vorbis_failed_count++] = guest;
}

static uint32_t sound_guest_call(uint32_t function,unsigned count,const uint32_t *arguments,int stdcall);
static unsigned vorbis_slot(uint32_t guest){
    for(unsigned i=0;i<VORBIS_FILES;i++)if(vorbis_files[i].guest==guest&&guest)return i;
    lock_stop_at(8,process_crt_target);return 0;
}
static size_t vorbis_read_callback(void *out,size_t size,size_t count,void *context){
    const unsigned k=(unsigned)(uintptr_t)context-1u; /* slot + 1: the library treats a NULL source as none */size_t total=size*count,done=0;
    if(!vorbis_scratch){vorbis_scratch=galloc(VORBIS_SCRATCH);if(!vorbis_scratch)exit(91);}
    while(done<total){
        const uint32_t chunk=(uint32_t)(total-done<VORBIS_SCRATCH?total-done:VORBIS_SCRATCH);
        const uint32_t arguments[4]={vorbis_scratch,1u,chunk,vorbis_files[k].source};
        const uint32_t got=sound_guest_call(vorbis_files[k].read,4,arguments,0);
        if(got>chunk)lock_stop_at(8,vorbis_files[k].read);
        if(getenv("PSYNX_VORBIS_TRACE")){
            fprintf(stderr,"vorbisfile: read %u of %u from source %08X:",got,chunk,vorbis_files[k].source);
            for(uint32_t i=0;i<got&&i<16;i++)fprintf(stderr," %02X",MEM8(vorbis_scratch+i));
            fputc('\n',stderr);
        }
        memcpy((uint8_t *)out+done,(const void *)XBOX_PTR(vorbis_scratch),got);
        done+=got;
        if(got<chunk)break;
    }
    return size?done/size:0;
}
static int vorbis_seek_callback(void *context,ogg_int64_t offset,int whence){
    const unsigned k=(unsigned)(uintptr_t)context-1u; /* slot + 1: the library treats a NULL source as none */
    const uint32_t arguments[4]={vorbis_files[k].source,(uint32_t)offset,(uint32_t)((uint64_t)offset>>32),(uint32_t)whence};
    return (int)sound_guest_call(vorbis_files[k].seek,4,arguments,0);
}
static int vorbis_close_callback(void *context){
    const unsigned k=(unsigned)(uintptr_t)context-1u; /* slot + 1: the library treats a NULL source as none */
    const uint32_t arguments[1]={vorbis_files[k].source};
    return (int)sound_guest_call(vorbis_files[k].close,1,arguments,0);
}
static long vorbis_tell_callback(void *context){
    const unsigned k=(unsigned)(uintptr_t)context-1u; /* slot + 1: the library treats a NULL source as none */
    const uint32_t arguments[1]={vorbis_files[k].source};
    return (long)(int32_t)sound_guest_call(vorbis_files[k].tell,1,arguments,0);
}
/* ov_open_callbacks(source, file, initial, initial bytes, {read, seek, close, tell}) */
static uint32_t vorbis_open(uint32_t sp){
    const uint32_t source=MEM32(sp+4),guest=MEM32(sp+8),initial=MEM32(sp+12),bytes=MEM32(sp+16);
    if(!guest||initial||bytes||!MEM32(sp+20))lock_stop_at(8,process_crt_target);
    unsigned k=0;while(k<VORBIS_FILES&&vorbis_files[k].guest)k++;
    if(k==VORBIS_FILES)lock_stop_at(8,process_crt_target);
    for(unsigned i=0;i<VORBIS_FILES;i++)if(vorbis_files[i].guest==guest)lock_stop_at(8,process_crt_target);
    vorbis_files[k].guest=guest;vorbis_files[k].source=source;
    vorbis_files[k].read=MEM32(sp+20);vorbis_files[k].seek=MEM32(sp+24);vorbis_files[k].close=MEM32(sp+28);vorbis_files[k].tell=MEM32(sp+32);
    vorbis_files[k].info=vorbis_files[k].comment=0;
    ov_callbacks callbacks={vorbis_read_callback,vorbis_files[k].seek?vorbis_seek_callback:NULL,
                           vorbis_files[k].close?vorbis_close_callback:NULL,vorbis_files[k].tell?vorbis_tell_callback:NULL};
    const int result=ov_open_callbacks((void *)(uintptr_t)(k+1u),&vorbis_files[k].file,NULL,0,callbacks);
    /* A fresh open replaces the result of a previous open at the same guest address. */
    vorbis_forget_failure(guest);
    if(result){
        fprintf(stderr,"vorbisfile: ov_open_callbacks gave %d\n",result);
        vorbis_files[k].guest=0; /* the library cleared nothing the guest owns */
        vorbis_note_failure(guest);
    }
    return (uint32_t)result;
}
static uint32_t vorbis_info_call(uint32_t sp){
    const unsigned k=vorbis_slot(MEM32(sp+4));
    if((int32_t)MEM32(sp+8)!=-1&&MEM32(sp+8))lock_stop_at(8,process_crt_target);
    vorbis_info *info=ov_info(&vorbis_files[k].file,(int)MEM32(sp+8));
    if(!info)return 0;
    if(!vorbis_files[k].info){vorbis_files[k].info=galloc(32);if(!vorbis_files[k].info)exit(91);}
    const uint32_t words[8]={(uint32_t)info->version,(uint32_t)info->channels,(uint32_t)info->rate,(uint32_t)info->bitrate_upper,
                             (uint32_t)info->bitrate_nominal,(uint32_t)info->bitrate_lower,(uint32_t)info->bitrate_window,0u};
    memcpy((void *)XBOX_PTR(vorbis_files[k].info),words,32);
    return vorbis_files[k].info;
}
static uint32_t vorbis_comment_call(uint32_t sp){
    const unsigned k=vorbis_slot(MEM32(sp+4));
    if((int32_t)MEM32(sp+8)!=-1&&MEM32(sp+8))lock_stop_at(8,process_crt_target);
    vorbis_comment *comment=ov_comment(&vorbis_files[k].file,(int)MEM32(sp+8));
    if(!comment)return 0;
    if (!vorbis_files[k].comment) {
        /* One allocation owns the 32-bit layout, its tables, and the copied strings. */
        if (comment->comments < 0) lock_stop_at(8, process_crt_target);
        const uint32_t count = (uint32_t)comment->comments;
        const uint64_t table_bytes = 4ull * (count + 1u);
        const size_t vendor_bytes = comment->vendor ? strlen(comment->vendor) + 1u : 0;
        uint64_t bytes = 16ull + 2u * table_bytes + vendor_bytes;
        for (uint32_t i = 0; i < count; i++) {
            if (comment->comment_lengths[i] < 0) lock_stop_at(8, process_crt_target);
            bytes += (uint32_t)comment->comment_lengths[i] + 1u;
        }
        if (bytes > UINT32_MAX) lock_stop_at(8, process_crt_target);
        const uint32_t block = galloc((uint32_t)bytes);
        if (!block) exit(91);
        const uint32_t list = block + 16u, lengths = list + (uint32_t)table_bytes;
        uint32_t text = lengths + (uint32_t)table_bytes;
        for (uint32_t i = 0; i < count; i++) {
            const uint32_t length = (uint32_t)comment->comment_lengths[i];
            if (length) memcpy((void *)XBOX_PTR(text), comment->user_comments[i], length);
            MEM8(text + length) = 0;
            MEM32(list + 4u * i) = text;
            MEM32(lengths + 4u * i) = length;
            text += length + 1u;
        }
        MEM32(list + 4u * count) = 0;
        MEM32(lengths + 4u * count) = 0;
        MEM32(block) = list;
        MEM32(block + 4) = lengths;
        MEM32(block + 8) = count;
        MEM32(block + 12) = vendor_bytes ? text : 0;
        if (vendor_bytes) memcpy((void *)XBOX_PTR(text), comment->vendor, vendor_bytes);
        vorbis_files[k].comment = block;
    }
    return vorbis_files[k].comment;
}
static uint32_t vorbis_pcm_total(uint32_t sp){
    const unsigned k=vorbis_slot(MEM32(sp+4));
    const ogg_int64_t total=ov_pcm_total(&vorbis_files[k].file,(int)MEM32(sp+8));
    g_edx=(uint32_t)((uint64_t)total>>32);
    return (uint32_t)total;
}
/* ov_read(file, buffer, length, big endian, word, signed, &bitstream) */
static uint32_t vorbis_read(uint32_t sp){
    const unsigned k=vorbis_slot(MEM32(sp+4));
    const uint32_t buffer=MEM32(sp+8),length=MEM32(sp+12),stream=MEM32(sp+28);
    if(length>0x100000u||!process_access(buffer,length,3)||(stream&&!process_access(stream,4,3)))lock_stop_at(8,process_crt_target);
    static char host[0x100000];int bitstream=0;
    /* PSYNX_VORBIS_STATS=1: decoding cost (calls, seconds of sound made, host milliseconds), every 4,000 reads. */
    static int stats=-1;static uint64_t calls;static double audio_s,spent_ms;
    if(stats<0)stats=getenv("PSYNX_VORBIS_STATS")!=NULL;
    struct timespec t0;if(stats)clock_gettime(CLOCK_MONOTONIC,&t0);
    const long got=ov_read(&vorbis_files[k].file,host,(int)length,(int)MEM32(sp+16),(int)MEM32(sp+20),(int)MEM32(sp+24),&bitstream);
    if(stats){
        struct timespec t1;clock_gettime(CLOCK_MONOTONIC,&t1);
        spent_ms+=(double)(t1.tv_sec-t0.tv_sec)*1e3+(double)(t1.tv_nsec-t0.tv_nsec)/1e6;
        const vorbis_info *info=ov_info(&vorbis_files[k].file,-1);
        if(got>0&&info&&info->rate>0)audio_s+=(double)got/((double)MEM32(sp+20)*info->channels*info->rate);
        if(++calls%4000u==0)fprintf(stderr,"vorbisfile: %llu reads, %.1f s of sound in %.1f ms\n",(unsigned long long)calls,audio_s,spent_ms);
    }
    if (got > 0) {
        memcpy((void *)XBOX_PTR(buffer), host, (size_t)got);
        if (stream) MEM32(stream) = (uint32_t)bitstream;
    }
    return (uint32_t)got;
}
static uint32_t vorbis_clear(uint32_t sp){
    if (vorbis_forget_failure(MEM32(sp + 4))) return 0;
    const unsigned k=vorbis_slot(MEM32(sp+4));
    const int result=ov_clear(&vorbis_files[k].file);
    gfree(vorbis_files[k].info);
    gfree(vorbis_files[k].comment);
    vorbis_files[k].guest=0;
    return (uint32_t)result;
}
#endif
