/* OpenAL for the game program with the sound DLLs (roadmap M6, decision D8): the host's OpenAL Soft
 * behind guest handles. The game's own OpenAL calls (openal_fixture.h) and AudioDrv.dll's OpenAL32
 * imports (sound_dll_fixture.h) both come here, so the context the game creates is the one AudioDrv
 * renders into, as on Windows.
 *
 * Devices are guest handles 0x0F050100 + 16 n, contexts 0x0F050200 + 16 n (the values the silent
 * model gave the first ones). Source and buffer names pass through: OpenAL names are 32-bit. A
 * device name of the Windows router ("DirectSound3D", "DirectSound", "Generic Software",
 * "Generic Hardware") opens the host's default device: OpenAL Soft has none of those devices.
 *
 * Mixing follows the game's clock, not the host's (roadmap V1): every device the game opens is an
 * OpenAL Soft loopback device (ALC_SOFT_loopback, stereo 32-bit float), and al_bridge_advance
 * renders it up to the current virtual time (guest_timing_fixture.h) at each present and before
 * each turn of the mixer timer (sound_dll_fixture.h). So source states, offsets and processed-buffer
 * counts are the same in every run with the same input, and a sound run is repeatable like a
 * silent one. What is rendered goes to the host's default output device on a thread of its own
 * (al_sink), with a context of that thread's own (ALC_EXT_thread_local_context); nothing from that
 * device reaches the game. When the game's clock runs ahead of real time (the virtual clock of
 * a slow run) the sink drops what does not fit; behind it, the output has gaps. PSYNX_SOUND_OUTPUT=0
 * turns the output off, and recorded runs (PSYCHONAUTS_RECORD_DIR) have none.
 *
 * Live mixing (the Switch, whose runs are never recorded): the output thread renders the game's
 * device itself, in real time, a few buffers ahead, as a sound card mixes, and the game's thread
 * renders nothing. On the console the game's clock moved in large steps (hardware v20: 12 to 27
 * frames a second, longer stalls while loading), so rendering on it queued up to 1.5 s of sound
 * after a stall and starved the output between steps: late and broken sound. OpenAL Soft mixes on
 * a thread of its own on every other device, concurrently with the AL calls; device close and
 * context destruction wait for a render in progress (al_live_lock).
 */
#ifndef OPENAL_BRIDGE_H
#define OPENAL_BRIDGE_H
#include <AL/al.h>
#include <AL/alc.h>
#include <AL/alext.h>
#include <pthread.h>
#include <unistd.h>
#include "host_thread.h"

#define AL_BRIDGE_SLOTS 4u
#define AL_BRIDGE_DEVICE 0x0f050100u
#define AL_BRIDGE_CONTEXT 0x0f050200u
static ALCdevice *al_bridge_devices[AL_BRIDGE_SLOTS];
/* One source of the first context, set aside for the Bink movies' sound (bink_fixture.h) before the
 * game counts the sources it can have (it takes them all, and AudioDrv after it): the game sees one
 * fewer than the device has (255 of OpenAL Soft's 256). */
static ALuint al_bridge_movie_source;
static ALCcontext *al_bridge_movie_context; /* the context that source belongs to */
static ALCcontext *al_bridge_contexts[AL_BRIDGE_SLOTS];
static uint32_t al_bridge_context_device[AL_BRIDGE_SLOTS];
static ALCint al_bridge_rates[AL_BRIDGE_SLOTS];

static ALCdevice *al_bridge_device(uint32_t handle) {
    const uint32_t n=(handle-AL_BRIDGE_DEVICE)/16u;
    if(handle<AL_BRIDGE_DEVICE||(handle-AL_BRIDGE_DEVICE)%16u||n>=AL_BRIDGE_SLOTS)return NULL;
    return al_bridge_devices[n];
}
static ALCcontext *al_bridge_context(uint32_t handle) {
    const uint32_t n=(handle-AL_BRIDGE_CONTEXT)/16u;
    if(handle<AL_BRIDGE_CONTEXT||(handle-AL_BRIDGE_CONTEXT)%16u||n>=AL_BRIDGE_SLOTS)return NULL;
    return al_bridge_contexts[n];
}
/* alcOpenDevice(name): a guest handle, or 0 when the host cannot open it. */
static uint32_t al_bridge_open(uint32_t name_address) {
    const char *name=name_address?cpp_checked_string(name_address,256):NULL;
    if(name&&(!strcmp(name,"DirectSound3D")||!strcmp(name,"DirectSound")||!strcmp(name,"Generic Software")||!strcmp(name,"Generic Hardware")))name=NULL;
    unsigned n=0;while(n<AL_BRIDGE_SLOTS&&al_bridge_devices[n])n++;
    if(n==AL_BRIDGE_SLOTS)lock_stop_at(8,process_crt_target);
    (void)name; /* every device is a loopback device rendered on the game's clock (above) */
    LPALCLOOPBACKOPENDEVICESOFT open_loopback=(LPALCLOOPBACKOPENDEVICESOFT)alcGetProcAddress(NULL,"alcLoopbackOpenDeviceSOFT");
    ALCdevice *device=open_loopback?open_loopback(NULL):NULL;
    if(!device){fprintf(stderr,"OpenAL: the host could not open a loopback device\n");lock_stop_at(8,process_crt_target);}
    al_bridge_devices[n]=device;
    return AL_BRIDGE_DEVICE+16u*n;
}
static pthread_mutex_t al_live_lock=PTHREAD_MUTEX_INITIALIZER;
static ALCdevice *al_live_device; /* the device the live output thread renders; NULL once gone */
static uint32_t al_bridge_close(uint32_t handle) {
    ALCdevice *device=al_bridge_device(handle);
    if(!device)lock_stop_at(8,process_crt_target);
    for(unsigned n=0;n<AL_BRIDGE_SLOTS;n++)if(al_bridge_contexts[n]&&al_bridge_context_device[n]==handle)lock_stop_at(8,process_crt_target);
    pthread_mutex_lock(&al_live_lock);
    if(al_live_device==device)al_live_device=NULL;
    const ALCboolean closed=alcCloseDevice(device);
    pthread_mutex_unlock(&al_live_lock);
    if(closed)al_bridge_devices[(handle-AL_BRIDGE_DEVICE)/16u]=NULL;
    return closed;
}
/* alcCreateContext(device, attributes): a zero-terminated list of pairs, or NULL. */
static uint32_t al_bridge_create_context(uint32_t handle,uint32_t attributes) {
    ALCdevice *device=al_bridge_device(handle);
    if(!device)lock_stop_at(8,process_crt_target);
    /* The game's pairs, then the loopback render format: stereo float at the game's frequency
     * (44,100 Hz when it names none). */
    ALCint list[80];unsigned count=0;ALCint rate=44100;
    if(attributes){
        for(uint32_t at=attributes;;at+=8u){
            if(count>=64||!process_access(at,4,1))lock_stop_at(8,process_crt_target);
            const ALCint key=(ALCint)MEM32(at);
            if(!key)break;
            if(!process_access(at+4u,4,1))lock_stop_at(8,process_crt_target);
            const ALCint value=(ALCint)MEM32(at+4u);
            if(key==ALC_FREQUENCY){rate=value;continue;}
            if(key==ALC_FORMAT_CHANNELS_SOFT||key==ALC_FORMAT_TYPE_SOFT||key==ALC_MONO_SOURCES||key==ALC_STEREO_SOURCES)lock_stop_at(8,process_crt_target);
            list[count++]=key;list[count++]=value;
        }
    }
    LPALCISRENDERFORMATSUPPORTEDSOFT supported=(LPALCISRENDERFORMATSUPPORTEDSOFT)alcGetProcAddress(device,"alcIsRenderFormatSupportedSOFT");
    if(rate<8000||rate>192000||!supported||!supported(device,rate,ALC_STEREO_SOFT,ALC_FLOAT_SOFT))lock_stop_at(8,process_crt_target);
    list[count++]=ALC_FORMAT_CHANNELS_SOFT;list[count++]=ALC_STEREO_SOFT;
    list[count++]=ALC_FORMAT_TYPE_SOFT;list[count++]=ALC_FLOAT_SOFT;
    list[count++]=ALC_FREQUENCY;list[count++]=rate;
    /* 257 sources, OpenAL Soft's 256 and one more (asked as 257 mono, 0 stereo: OpenAL Soft 1.21 and 1.23 both
     * take the larger of that and 256 and subtract the stereo ones): AudioDrv makes exactly 256 and goes to an error
     * path when one is refused (0x301107D6), and the movies keep one of their own (below).
     * PSYNX_AL_SOURCES=N (diagnosis) asks for N instead: 256 tries the fallback in sound_al_gen. */
    const char *sources=getenv("PSYNX_AL_SOURCES");
    list[count++]=ALC_MONO_SOURCES;list[count++]=sources&&*sources?atoi(sources):257;list[count++]=ALC_STEREO_SOURCES;list[count++]=0;list[count]=0;
    unsigned n=0;while(n<AL_BRIDGE_SLOTS&&al_bridge_contexts[n])n++;
    if(n==AL_BRIDGE_SLOTS)lock_stop_at(8,process_crt_target);
    ALCcontext *context=alcCreateContext(device,list);
    if(!context)return 0;
    al_bridge_rates[n]=rate;
    /* The movies' source, set aside before AudioDrv takes its 256 (the context has 257, above). Again in each new context once the context it was
     * made in is gone: the game makes a context, probes 47 sources, destroys it and makes the one it
     * keeps, and with the source left in the first one, movies used source 1 of the second, which is
     * AudioDrv's (0.5.3: "OpenAL refused the movie's sound", the intro silent and unpaced). */
    if(!al_bridge_movie_source){
        ALCcontext *previous=alcGetCurrentContext();
        alcMakeContextCurrent(context);alGetError();
        alGenSources(1,&al_bridge_movie_source);
        if(alGetError()!=AL_NO_ERROR)al_bridge_movie_source=0;
        else al_bridge_movie_context=context;
        alcMakeContextCurrent(previous);
    }
    al_bridge_contexts[n]=context;al_bridge_context_device[n]=handle;
    return AL_BRIDGE_CONTEXT+16u*n;
}
static uint32_t al_bridge_destroy_context(uint32_t handle) {
    ALCcontext *context=al_bridge_context(handle);
    if(!context)lock_stop_at(8,process_crt_target);
    if(alcGetCurrentContext()==context)alcMakeContextCurrent(NULL);
    pthread_mutex_lock(&al_live_lock);
    alcDestroyContext(context);
    pthread_mutex_unlock(&al_live_lock);
    if(context==al_bridge_movie_context){al_bridge_movie_source=0;al_bridge_movie_context=NULL;} /* went with it */
    al_bridge_contexts[(handle-AL_BRIDGE_CONTEXT)/16u]=NULL;
    return 0;
}
static uint32_t al_bridge_make_current(uint32_t handle) {
    ALCcontext *context=NULL;
    if(handle){context=al_bridge_context(handle);if(!context)lock_stop_at(8,process_crt_target);}
    return alcMakeContextCurrent(context);
}
static uint32_t al_bridge_contexts_device(uint32_t handle) {
    const uint32_t n=(handle-AL_BRIDGE_CONTEXT)/16u;
    if(!al_bridge_context(handle))lock_stop_at(8,process_crt_target);
    return al_bridge_context_device[n];
}
/* A host string copied into guest memory once per (string, query) and kept: OpenAL's strings stay
 * valid for the device's life. Lists (two NULs at the end) keep their terminator. */
static uint32_t al_bridge_string(const char *text,int list) {
    static struct {const char *host;uint32_t guest;} copies[16];
    if(!text)return 0;
    for(unsigned i=0;i<16;i++)if(copies[i].host==text)return copies[i].guest;
    size_t length=strlen(text)+1;
    if(list)while(text[length])length+=strlen(text+length)+1;
    const uint32_t guest=galloc((uint32_t)length+1u);
    if(!guest)exit(91);
    memcpy((void *)XBOX_PTR(guest),text,length);MEM8(guest+(uint32_t)length)=0;
    for(unsigned i=0;i<16;i++)if(!copies[i].host){copies[i].host=text;copies[i].guest=guest;break;}
    return guest;
}
/* alcGetString(device or NULL, ALC_DEFAULT_DEVICE_SPECIFIER 0x1004 or ALC_DEVICE_SPECIFIER 0x1005). */
static uint32_t al_bridge_get_string(uint32_t handle,uint32_t param) {
    if(param!=0x1004u&&param!=0x1005u)lock_stop_at(8,process_crt_target);
    ALCdevice *device=NULL;
    if(handle){device=al_bridge_device(handle);if(!device)lock_stop_at(8,process_crt_target);}
    return al_bridge_string(alcGetString(device,(ALCenum)param),!handle&&param==0x1005u);
}
static float al_bridge_float(uint32_t bits){float value;memcpy(&value,&bits,4);return value;}

/* The output: a ring of rendered frames, played by a host thread on the default device. */
#define AL_SINK_FRAMES 65536u /* about 1.5 s at 44,100 Hz */
#define AL_SINK_CHUNK 1024u
static struct {pthread_mutex_t lock;float ring[2u*AL_SINK_FRAMES];uint32_t head,count;ALCint rate;int state;pthread_t thread;} al_sink={.lock=PTHREAD_MUTEX_INITIALIZER};
static void *al_sink_main(void *unused) {
    (void)unused;
    ALCdevice *device=alcOpenDevice(NULL);
    const ALCint attributes[]={ALC_FREQUENCY,al_sink.rate,0};
    ALCcontext *context=device?alcCreateContext(device,attributes):NULL;
    PFNALCSETTHREADCONTEXTPROC set_thread=(PFNALCSETTHREADCONTEXTPROC)alcGetProcAddress(NULL,"alcSetThreadContext");
    ALuint source=0,buffers[4];
    if(!context||!set_thread||!set_thread(context)){fprintf(stderr,"OpenAL: no sound output (the host's default device did not open)\n");return NULL;}
    alGenSources(1,&source);alGenBuffers(4,buffers);
    static float chunk[2u*AL_SINK_CHUNK];
    ALuint spare[4];unsigned spares=4;
    memcpy(spare,buffers,sizeof spare);
    for(;;){
        ALint processed=0,state=0;
        alGetSourcei(source,AL_BUFFERS_PROCESSED,&processed);
        while(processed-->0&&spares<4u)alSourceUnqueueBuffers(source,1,&spare[spares++]);
        while(spares){
            uint32_t frames=0;
            pthread_mutex_lock(&al_sink.lock);
            if(al_sink.count>=AL_SINK_CHUNK){
                for(;frames<AL_SINK_CHUNK;frames++){
                    const uint32_t at=(al_sink.head+frames)%AL_SINK_FRAMES;
                    chunk[2u*frames]=al_sink.ring[2u*at];chunk[2u*frames+1u]=al_sink.ring[2u*at+1u];
                }
                al_sink.head=(al_sink.head+frames)%AL_SINK_FRAMES;al_sink.count-=frames;
            }
            pthread_mutex_unlock(&al_sink.lock);
            if(!frames)break;
            const ALuint buffer=spare[--spares];
            alBufferData(buffer,AL_FORMAT_STEREO_FLOAT32,chunk,(ALsizei)(sizeof(float)*2u*frames),al_sink.rate);
            alSourceQueueBuffers(source,1,&buffer);
        }
        alGetSourcei(source,AL_SOURCE_STATE,&state);
        if(spares<4u&&state!=AL_PLAYING)alSourcePlay(source);
        usleep(5000);
    }
    return NULL;
}
static void al_sink_push(const float *frames,uint32_t count,ALCint rate) {
    if(!al_sink.state){
        const char *output=getenv("PSYNX_SOUND_OUTPUT"),*recording=getenv("PSYCHONAUTS_RECORD_DIR");
        al_sink.state=(output&&*output=='0')||(recording&&*recording)?-1:1;
        al_sink.rate=rate;
        if(al_sink.state>0&&host_thread_create(&al_sink.thread,NULL,al_sink_main,NULL))al_sink.state=-1;
    }
    if(al_sink.state<0||rate!=al_sink.rate)return;
    pthread_mutex_lock(&al_sink.lock);
    for(uint32_t i=0;i<count&&al_sink.count<AL_SINK_FRAMES;i++,al_sink.count++){
        const uint32_t at=(al_sink.head+al_sink.count)%AL_SINK_FRAMES;
        al_sink.ring[2u*at]=frames[2u*i];al_sink.ring[2u*at+1u]=frames[2u*i+1u];
    }
    pthread_mutex_unlock(&al_sink.lock);
}
/* Live mixing (see the top): decided once. On the desktop only with PSYNX_SOUND_LIVE=1 (with
 * PSYNX_REAL_CLOCK=1: the console's sound path, for trying it here); never in recorded runs. */
static int al_live(void) {
    static int state;
    if(!state){
        const char *output=getenv("PSYNX_SOUND_OUTPUT"),*recording=getenv("PSYCHONAUTS_RECORD_DIR");
#ifdef __SWITCH__
        state=(output&&*output=='0')||(recording&&*recording)?-1:1;
#else
        const char *live=getenv("PSYNX_SOUND_LIVE");
        state=live&&*live=='1'&&!(output&&*output=='0')&&!(recording&&*recording)?1:-1;
#endif
    }
    return state>0;
}
static ALCint al_live_rate;
/* Live output: six chunks of 512 frames queued (70 ms at 44,100 Hz; 4 x 1,024 queued 93 ms, on
 * top of the output device's own periods and AudioDrv's streaming: late sound on the console), and
 * how often the output ran dry and was started again (reported with the mixer turns). In the
 * desktop trial (PSYNX_SOUND_LIVE=1) 4 x 512 ran dry about 8 times a second; 6 x 512 never. */
#define AL_LIVE_CHUNK 512u
#define AL_LIVE_BUFFERS 6u
static uint32_t al_live_restarts;
static void *al_live_main(void *unused) {
    (void)unused;
    host_thread_core(host_spare_core()); /* away from the game's core: 3 with four cores, else 2 */
    ALCdevice *output=alcOpenDevice(NULL);
    const ALCint attributes[]={ALC_FREQUENCY,al_live_rate,ALC_REFRESH,100,0}; /* 10 ms device periods where honoured */
    ALCcontext *context=output?alcCreateContext(output,attributes):NULL;
    PFNALCSETTHREADCONTEXTPROC set_thread=(PFNALCSETTHREADCONTEXTPROC)alcGetProcAddress(NULL,"alcSetThreadContext");
    pthread_mutex_lock(&al_live_lock);
    LPALCRENDERSAMPLESSOFT render=al_live_device?(LPALCRENDERSAMPLESSOFT)alcGetProcAddress(al_live_device,"alcRenderSamplesSOFT"):NULL;
    pthread_mutex_unlock(&al_live_lock);
    if(!context||!set_thread||!set_thread(context)||!render){fprintf(stderr,"OpenAL: no sound output (the host's default device did not open)\n");return NULL;}
    ALuint source=0,buffers[AL_LIVE_BUFFERS],spare[AL_LIVE_BUFFERS];unsigned spares=AL_LIVE_BUFFERS;
    alGenSources(1,&source);alGenBuffers(AL_LIVE_BUFFERS,buffers);memcpy(spare,buffers,sizeof spare);
    static float chunk[2u*AL_LIVE_CHUNK];
    int started=0;
    for(;;){
        ALint processed=0,state=0;
        alGetSourcei(source,AL_BUFFERS_PROCESSED,&processed);
        while(processed-->0&&spares<AL_LIVE_BUFFERS)alSourceUnqueueBuffers(source,1,&spare[spares++]);
        while(spares){
            pthread_mutex_lock(&al_live_lock);
            const int alive=al_live_device!=NULL;
            if(alive)render(al_live_device,chunk,(ALCsizei)AL_LIVE_CHUNK);
            pthread_mutex_unlock(&al_live_lock);
            if(!alive)return NULL;
            const ALuint buffer=spare[--spares];
            alBufferData(buffer,AL_FORMAT_STEREO_FLOAT32,chunk,(ALsizei)(sizeof chunk),al_live_rate);
            alSourceQueueBuffers(source,1,&buffer);
        }
        alGetSourcei(source,AL_SOURCE_STATE,&state);
        if(state!=AL_PLAYING){if(started)al_live_restarts++;alSourcePlay(source);started=1;}
        usleep(2000);
    }
}
/* Starts the live output once the game's first context exists. */
static void al_live_start(void) {
    static int started;
    if(started||!al_bridge_contexts[0])return;
    ALCdevice *device=al_bridge_device(al_bridge_context_device[0]);
    if(!device)return;
    started=1;
    pthread_mutex_lock(&al_live_lock);
    al_live_device=device;al_live_rate=al_bridge_rates[0];
    pthread_mutex_unlock(&al_live_lock);
    if(host_thread_create(&al_sink.thread,NULL,al_live_main,NULL))fprintf(stderr,"OpenAL: no live output thread\n");
}
/* Render the game's first context's device up to the current virtual time (see the top). The
 * first call sets the origin. Reading the clock consumes no sample, as GetTickCount does. */
static void al_bridge_advance(void) {
    if(al_live()){al_live_start();return;}
    static uint64_t origin,rendered;static int started;
    if(!al_bridge_contexts[0]||!timing_valid())return;
    ALCdevice *device=al_bridge_device(al_bridge_context_device[0]);
    if(!device)return;
    int ok=1;const uint64_t now=timing_sample(timing_index?timing_index-1u:0u,&ok);
    if(!ok)return;
    if(!started){started=1;origin=now;rendered=0;}
    if(now<origin)return;
    const ALCint rate=al_bridge_rates[0];
    const uint64_t target=(uint64_t)(((__uint128_t)(now-origin)*(uint64_t)rate)/1000000000u);
    static LPALCRENDERSAMPLESSOFT render;
    if(!render)render=(LPALCRENDERSAMPLESSOFT)alcGetProcAddress(device,"alcRenderSamplesSOFT");
    if(!render)lock_stop_at(9,0x0f050100u);
    static float frames[2u*AL_SINK_CHUNK];
    while(rendered<target){
        const uint32_t n=target-rendered>AL_SINK_CHUNK?AL_SINK_CHUNK:(uint32_t)(target-rendered);
        render(device,frames,(ALCsizei)n);
        al_sink_push(frames,n,rate);
        /* PSYNX_SOUND_RAW=path: everything rendered, raw 32-bit float stereo at `rate`. */
        static FILE *raw;static int raw_checked;
        if(!raw_checked){raw_checked=1;const char *path=getenv("PSYNX_SOUND_RAW");if(path&&*path&&!(raw=fopen(path,"wb")))fprintf(stderr,"OpenAL: cannot write %s\n",path);}
        if(raw&&fwrite(frames,sizeof(float)*2u,n,raw)!=n){fclose(raw);raw=NULL;}
        rendered+=n;
    }
}
#endif
