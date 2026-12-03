/* The game's binkw32.dll calls, on runtime/video (roadmap decision D8).
 *
 * Answered: BinkSetSoundTrack, BinkOpen (by file name), BinkGetTrackID, BinkSetVolume,
 * BinkWait, BinkDoFrame, BinkCopyToBuffer, BinkNextFrame, BinkClose.
 *
 * The game reads the BINK structure directly. The fields here hold what the real DLL put
 * there for the same movie (manifests/windows/bink_dflogo_reference.json):
 *
 *   +0x00 Width         +0x0C FrameNum (from 1)   +0x18 FrameRateDiv   +0x28 file size - 8
 *   +0x04 Height        +0x10 LastFrameNum        +0x1C ReadError      +0xE8 largest frame
 *   +0x08 Frames        +0x14 FrameRate           +0x20 OpenFlags      +0xEC Frames, +0xF0 NumTracks
 *
 * The DLL's other fields (buffer pointers, plane sizes, internal counters) are left zero.
 *
 * Differences from the DLL, on purpose:
 *   - Without the sound DLLs: no sound. Tracks are reported and volume calls accepted, nothing is
 *     played, and BinkWait always says it is time for the next frame (the DLL paces by real time;
 *     the runtime's clock is virtual, guest_timing_fixture.h).
 *   - With them (SH2_SOUND_DLLS): the first track BinkSetSoundTrack chose is decoded whole when the
 *     movie opens (bink_video_ffmpeg.c) and plays on an OpenAL source of the game's context from
 *     the first frame; BinkSetVolume sets its gain (32768 is full volume), and BinkWait holds a
 *     frame back until the sound has reached its time, so the pictures follow the sound as the
 *     DLL's do. When the pictures are behind the sound instead (a device slower than the movie),
 *     BinkNextFrame skips the ones whose time has passed (bink_catch_up), so they keep together
 *     with the sound playing on; the DLL, under the game's BINKNOSKIP, would hold the sound back.
 *     Without an OpenAL context yet, the movie plays silent and unpaced as before.
 *
 * Not implemented, and stops the run: opening from memory or a file handle, BinkSetSoundSystem
 * and BinkOpenDirectSound, copy formats other than the game's (flags 0x80000003, offset 0,0),
 * BinkNextFrame past the last frame (the DLL starts over), and decoding in a build without
 * a picture decoder.
 *
 * Included only in whole-game builds, after stdio_fixture.h (game folder paths).
 */
#include "../video/bink_video.h"

#define BINK_MOVIES 4u
#define BINK_STRUCT_BYTES 0x400u
#define BINK_OPEN_FLAGS 0x00084000u /* BINKNOSKIP | BINKSNDTRACK */
#define BINK_COPY_FLAGS 0x80000003u /* BINKCOPYALL | BINKSURFACE32 */

#ifdef CPP_IMPORT__BINKSETSOUNDTRACK_8
#define BINK_SETSOUNDTRACK CPP_IMPORT__BINKSETSOUNDTRACK_8
#else
#define BINK_SETSOUNDTRACK 0u
#endif
#ifdef CPP_IMPORT__BINKOPEN_8
#define BINK_OPEN CPP_IMPORT__BINKOPEN_8
#else
#define BINK_OPEN 0u
#endif
#ifdef CPP_IMPORT__BINKGETTRACKID_8
#define BINK_GETTRACKID CPP_IMPORT__BINKGETTRACKID_8
#else
#define BINK_GETTRACKID 0u
#endif
#ifdef CPP_IMPORT__BINKSETVOLUME_12
#define BINK_SETVOLUME CPP_IMPORT__BINKSETVOLUME_12
#else
#define BINK_SETVOLUME 0u
#endif
#ifdef CPP_IMPORT__BINKWAIT_4
#define BINK_WAIT CPP_IMPORT__BINKWAIT_4
#else
#define BINK_WAIT 0u
#endif
#ifdef CPP_IMPORT__BINKDOFRAME_4
#define BINK_DOFRAME CPP_IMPORT__BINKDOFRAME_4
#else
#define BINK_DOFRAME 0u
#endif
#ifdef CPP_IMPORT__BINKCOPYTOBUFFER_28
#define BINK_COPYTOBUFFER CPP_IMPORT__BINKCOPYTOBUFFER_28
#else
#define BINK_COPYTOBUFFER 0u
#endif
#ifdef CPP_IMPORT__BINKNEXTFRAME_4
#define BINK_NEXTFRAME CPP_IMPORT__BINKNEXTFRAME_4
#else
#define BINK_NEXTFRAME 0u
#endif
#ifdef CPP_IMPORT__BINKCLOSE_4
#define BINK_CLOSE CPP_IMPORT__BINKCLOSE_4
#else
#define BINK_CLOSE 0u
#endif

typedef struct {
    uint32_t address; /* guest BINK structure; allocated once per slot and reused */
    int open;
    PsychBinkHeader header;
    PsychBinkVideo *video;
    uint32_t decoded; /* pictures decoded so far */
#ifdef SH2_SOUND_DLLS
    ALuint source, buffer; /* the movie's sound, when it has some */
    unsigned rate;
    int playing;
    uint64_t started_ns; /* live mixing without the movie's sound: when the first picture was shown */
#endif
} BinkMovie;
#ifdef SH2_SOUND_DLLS
static uint32_t bink_sound_track; /* the first track id BinkSetSoundTrack chose, or UINT32_MAX */
static int bink_sound_chosen;
/* Decodes the chosen track and puts it in an OpenAL buffer and source, not yet playing. */
static void bink_sound_open(BinkMovie *movie, const char *path) {
    movie->source = movie->buffer = 0;movie->playing = 0;movie->started_ns = 0;
    if (!bink_sound_chosen || !alcGetCurrentContext()) return;
    unsigned index = UINT32_MAX;
    for (unsigned i = 0; i < movie->header.tracks; i++) if (movie->header.track_ids[i] == bink_sound_track) index = i;
    if (index == UINT32_MAX) return;
    short *samples; size_t frames; unsigned channels, rate;
    if (!psych_bink_audio_decode(path, index, &samples, &frames, &channels, &rate)) { fprintf(stderr, "Bink: no sound decoded\n"); return; }
    ALenum error = alGetError(); /* clears an earlier error */
    const char *step = "alGenBuffers";
    alGenBuffers(1, &movie->buffer);
    if ((error = alGetError()) == AL_NO_ERROR) {
        step = "alBufferData";
        alBufferData(movie->buffer, channels == 2 ? AL_FORMAT_STEREO16 : AL_FORMAT_MONO16, samples, (ALsizei)(frames * channels * sizeof *samples), (ALsizei)rate);
        error = alGetError();
    }
    free(samples);
    if (error == AL_NO_ERROR) {
        step = "the source";
        movie->source = al_bridge_movie_source; /* set aside when the game's context was made */
        if (!movie->source) { fprintf(stderr, "Bink: no source set aside for movies\n"); alDeleteBuffers(1, &movie->buffer); movie->buffer = 0; return; }
        alSourcei(movie->source, AL_SOURCE_RELATIVE, AL_TRUE);
        alSource3f(movie->source, AL_POSITION, 0.0f, 0.0f, 0.0f);
        alSourcei(movie->source, AL_BUFFER, (ALint)movie->buffer);
        error = alGetError();
    }
    if (error != AL_NO_ERROR) {
        ALint state = 0, type = 0, queued = 0, attached = 0;
        alGetSourcei(al_bridge_movie_source, AL_SOURCE_STATE, &state);alGetSourcei(al_bridge_movie_source, AL_SOURCE_TYPE, &type);
        alGetSourcei(al_bridge_movie_source, AL_BUFFERS_QUEUED, &queued);alGetSourcei(al_bridge_movie_source, AL_BUFFER, &attached);
        fprintf(stderr, "Bink: OpenAL refused the movie's sound at %s: %X (%u Hz, %u channels, %zu frames); source %u: is %d, state %X, type %X, queued %d, buffer %d\n",
                step, error, rate, channels, frames, al_bridge_movie_source, (int)alIsSource(al_bridge_movie_source), state, type, queued, attached);
        movie->source = 0; return;
    }
    movie->rate = rate;
}
/* Whether the sound is still short of the current frame's time: BinkWait's answer. */
static uint64_t bink_now_ns(void) { struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now); return (uint64_t)now.tv_sec * 1000000000u + (uint64_t)now.tv_nsec; }
/* How far the movie has played, in seconds, by its sound; or, where OpenAL mixes live (the console)
 * and the movie has no sound of its own (none decoded, or no source: 0.5.3), by the real clock from
 * its first picture, so it is still shown at its own speed. -1: neither (it is not paced). */
static double bink_played(BinkMovie *movie) {
    if (movie->source && movie->playing) {
        al_bridge_advance(); /* the sound has played up to the game's current time (openal_bridge.h) */
        ALint state = 0, offset = 0;
        alGetSourcei(movie->source, AL_SOURCE_STATE, &state);
        if (state != AL_PLAYING) return -1.0;
        alGetSourcei(movie->source, AL_SAMPLE_OFFSET, &offset);
        return (double)offset / movie->rate;
    }
    if (movie->started_ns) return (double)(bink_now_ns() - movie->started_ns) / 1e9;
    return -1.0;
}
/* Whether the sound is still short of the current frame's time: BinkWait's answer. */
static int bink_sound_ahead(BinkMovie *movie) {
    const double played = bink_played(movie);
    if (played < 0.0) return 0;
    const uint32_t frame = MEM32(movie->address + 0x0c);
    const double frame_time = (double)(frame - 1u) * movie->header.frame_rate_div / movie->header.frame_rate;
    return played < frame_time;
}
/* The frame BinkNextFrame moves to: `next`, or with the sound already past the time of the frames
 * after it, the last of those whose time has come. The game shows whatever frame number it finds
 * after BinkNextFrame and ends the movie when it equals Frames (0x489233), so the number never
 * goes past Frames. Without this the pictures fell behind the sound on a console that shows
 * fewer pictures a second than the movie has (owner's Switch 0.5.4-test: 20 presents a second
 * for the 30-frame intro, the talking well behind the voices). The DLL keeps them together
 * either way; under BINKNOSKIP it holds the sound back instead, which plays in gaps. */
static uint32_t bink_catch_up(BinkMovie *movie, uint32_t next) {
    if (!movie->header.frame_rate) return next;
    const double sound = bink_played(movie), frame_seconds = (double)movie->header.frame_rate_div / movie->header.frame_rate;
    if (sound < 0.0) return next;
    /* Frame n is shown from (n - 1) * frame_seconds. */
    while (next < movie->header.frames && (double)next * frame_seconds <= sound) next++;
    return next;
}
static void bink_sound_close(BinkMovie *movie) {
    if (movie->source) { alSourceStop(movie->source); alSourcei(movie->source, AL_BUFFER, 0); } /* kept for the next movie */
    if (movie->buffer) alDeleteBuffers(1, &movie->buffer);
    movie->source = movie->buffer = 0;movie->playing = 0;
}
#else
static uint32_t bink_catch_up(BinkMovie *movie, uint32_t next) { (void)movie; return next; } /* no sound to follow */
#endif

static BinkMovie bink_movies[BINK_MOVIES];

static BinkMovie *bink_movie(uint32_t address, uint32_t token) {
    for (unsigned i = 0; i < BINK_MOVIES; i++) {
        if (address && bink_movies[i].open && bink_movies[i].address == address) return &bink_movies[i];
    }
    lock_stop_at(8, token);
}

/* BinkOpen(name, flags): NULL when the file does not exist. */
static uint32_t bink_open(uint32_t name_address, uint32_t flags, uint32_t token) {
    static unsigned char start[4096];
    char path[768], why[256] = "";
    const char *name = cpp_checked_string(name_address, 260);
    lock_stop_note = name;
    if (flags != BINK_OPEN_FLAGS) lock_stop_at(8, token);
    if (!stdio_game_path(name + cpp_game_folder_prefix(name_address), path)) {
        lock_stop_note = NULL;
        return 0;
    }
    BinkMovie *movie = NULL;
    for (unsigned i = 0; i < BINK_MOVIES && !movie; i++) {
        if (!bink_movies[i].open) movie = &bink_movies[i];
    }
    FILE *file = fopen(path, "rb");
    if (!movie || !file) lock_stop_at(8, token);
    const size_t got = fread(start, 1, sizeof start, file);
    fclose(file);
    if (!psych_bink_header(start, got, &movie->header)) lock_stop_at(8, token);
    if (psych_bink_video_available()) {
        movie->video = psych_bink_video_open(path, why, sizeof why);
        if (!movie->video) {
            fprintf(stderr, "Bink: %s\n", why);
            lock_stop_at(8, token);
        }
    }
    if (!movie->address) movie->address = galloc(BINK_STRUCT_BYTES);
    if (!movie->address || !process_access(movie->address, BINK_STRUCT_BYTES, 3)) lock_stop_at(8, token);
    const uint32_t bink = movie->address;
    memset((void *)XBOX_PTR(bink), 0, BINK_STRUCT_BYTES);
    MEM32(bink + 0x00) = movie->header.width;
    MEM32(bink + 0x04) = movie->header.height;
    MEM32(bink + 0x08) = movie->header.frames;
    MEM32(bink + 0x0c) = 1;
    MEM32(bink + 0x10) = 0xffffffffu;
    MEM32(bink + 0x14) = movie->header.frame_rate;
    MEM32(bink + 0x18) = movie->header.frame_rate_div;
    MEM32(bink + 0x20) = flags;
    MEM32(bink + 0x28) = movie->header.file_size - 8u;
    MEM32(bink + 0xe8) = movie->header.largest_frame;
    MEM32(bink + 0xec) = movie->header.frames;
    MEM32(bink + 0xf0) = movie->header.tracks;
    movie->decoded = 0;
    movie->open = 1;
#ifdef SH2_SOUND_DLLS
    bink_sound_open(movie, path);
#endif
    lock_stop_note = NULL;
    return bink;
}

/* BinkDoFrame: decodes the picture of the current frame. Frames come in order. */
static uint32_t bink_do_frame(BinkMovie *movie, uint32_t token) {
    const uint32_t frame = MEM32(movie->address + 0x0c);
    if (!movie->video || frame < movie->decoded || frame > movie->header.frames) lock_stop_at(8, token);
    if (frame > movie->decoded) {
        /* Pictures BinkNextFrame skipped (bink_catch_up) are decoded, as later ones need them, but
         * never converted or shown. */
        while (movie->decoded < frame) {
            if (!psych_bink_video_decode_next(movie->video)) lock_stop_at(8, token);
            movie->decoded++;
        }
#ifdef SH2_SOUND_DLLS
        if (movie->decoded == 1u && movie->source && !movie->playing) { alSourcePlay(movie->source); movie->playing = 1; }
        if (movie->decoded == 1u && !movie->source && al_live()) movie->started_ns = bink_now_ns();
        /* PSYNX_BINK_TRACE=1 (roadmap V3): how far the sound is ahead of each new picture. */
        static int trace = -1;
        if (trace < 0) { const char *t = getenv("PSYNX_BINK_TRACE"); trace = t && *t == '1'; }
        const double played = trace ? bink_played(movie) : -1.0; /* the sound's time, or the clock's */
        if (trace && played >= 0.0) {
            const double picture = (double)(frame - 1u) * movie->header.frame_rate_div / movie->header.frame_rate;
            const double lead = played - picture;
            static double worst; if (lead > worst) worst = lead;
            static uint32_t printed; /* frames may be skipped (bink_catch_up): one line per 30 */
            if (frame < printed) printed = 0;
            if (frame >= printed + 30u || frame == 1u || frame == movie->header.frames) {
                printed = frame;
                fprintf(stderr, "bink: frame %u of %u, picture %.3f s, sound ahead by %.3f s (most so far %.3f s)\n",
                        frame, movie->header.frames, picture, lead, worst);
            }
        }
#endif
    }
    MEM32(movie->address + 0x10) = frame;
    return 0;
}

/* BinkCopyToBuffer(bink, dest, destpitch, destheight, destx, desty, flags). */
static uint32_t bink_copy_to_buffer(BinkMovie *movie, uint32_t sp, uint32_t token) {
    const uint32_t destination = MEM32(sp + 8), pitch = MEM32(sp + 12), dest_height = MEM32(sp + 16);
    const uint32_t width = movie->header.width;
    const uint32_t rows = dest_height < movie->header.height ? dest_height : movie->header.height;
    if (MEM32(sp + 20) || MEM32(sp + 24) || MEM32(sp + 28) != BINK_COPY_FLAGS || !movie->video || !movie->decoded ||
        !rows || pitch < width * 4u || pitch > 0x10000u)
        lock_stop_at(8, token);
    const uint64_t bytes = (uint64_t)pitch * (rows - 1u) + width * 4u;
    if (!process_access(destination, (uint32_t)bytes, 3)) lock_stop_at(8, token);
    if (!psych_bink_video_copy_bgr0(movie->video, (unsigned char *)XBOX_PTR(destination), pitch, rows)) lock_stop_at(8, token);
    return 0;
}

/* Nonzero when the token is a Bink import answered here. */
static int bink_token(uint32_t token) {
    if (!token) return 0;
    return token == BINK_SETSOUNDTRACK || token == BINK_OPEN || token == BINK_GETTRACKID || token == BINK_SETVOLUME ||
           token == BINK_WAIT || token == BINK_DOFRAME || token == BINK_COPYTOBUFFER || token == BINK_NEXTFRAME ||
           token == BINK_CLOSE;
}

/* Stack arguments of each (all are stdcall). */
static unsigned bink_arguments(uint32_t token) {
    if (token == BINK_COPYTOBUFFER) return 7;
    if (token == BINK_SETVOLUME) return 3;
    if (token == BINK_SETSOUNDTRACK || token == BINK_OPEN || token == BINK_GETTRACKID) return 2;
    return 1;
}

static uint32_t bink_call(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 4u * bink_arguments(token), 1)) lock_stop_at(8, token);
    const uint32_t a = MEM32(sp + 4), b = MEM32(sp + 8);
    if (token == BINK_SETSOUNDTRACK) {
        /* BinkSetSoundTrack(count, ids): which tracks the next BinkOpen plays. Nothing is
         * played here, so the choice is only checked. Returns nothing. */
        if (a > PSYCH_BINK_MAX_TRACKS || (a && !process_access(b, 4u * a, 1))) lock_stop_at(8, token);
#ifdef SH2_SOUND_DLLS
        bink_sound_chosen = a != 0;bink_sound_track = a ? MEM32(b) : UINT32_MAX;
#endif
        return g_eax;
    }
    if (token == BINK_OPEN) return bink_open(a, b, token);
    BinkMovie *movie = bink_movie(a, token);
    if (token == BINK_GETTRACKID) {
        if (b >= movie->header.tracks) lock_stop_at(8, token);
        return movie->header.track_ids[b];
    }
#ifdef SH2_SOUND_DLLS
    if (token == BINK_SETVOLUME) {
        /* BinkSetVolume(bink, track, volume): 32768 is full volume. Returns nothing. */
        if (movie->source && MEM32(sp + 8) == bink_sound_track) alSourcef(movie->source, AL_GAIN, (float)MEM32(sp + 12) / 32768.0f);
        return g_eax;
    }
    if (token == BINK_WAIT) return (uint32_t)bink_sound_ahead(movie); /* 1: not yet time */
#else
    if (token == BINK_SETVOLUME) return g_eax; /* returns nothing; no sound */
    if (token == BINK_WAIT) return 0;          /* time for the next frame */
#endif
    if (token == BINK_DOFRAME) return bink_do_frame(movie, token);
    if (token == BINK_COPYTOBUFFER) return bink_copy_to_buffer(movie, sp, token);
    if (token == BINK_NEXTFRAME) {
        const uint32_t frame = MEM32(movie->address + 0x0c);
        if (frame >= movie->header.frames) lock_stop_at(8, token);
        MEM32(movie->address + 0x0c) = bink_catch_up(movie, frame + 1u);
        return g_eax; /* returns nothing */
    }
    /* BinkClose */
#ifdef SH2_SOUND_DLLS
    bink_sound_close(movie);
#endif
    psych_bink_video_close(movie->video);
    movie->video = NULL;
    movie->open = 0;
    return g_eax;
}
