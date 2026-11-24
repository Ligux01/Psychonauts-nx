/* Bink movies for the game's 11 binkw32 calls (roadmap decision D8).
 *
 * bink_header.c reads the container header: everything the game looks at in the BINK
 * structure. It is plain C and builds everywhere.
 * bink_video_ffmpeg.c decodes pictures with FFmpeg's Bink decoder and converts them, with
 * Bink's own colour conversion, to the 32-bit layout BinkCopyToBuffer writes. bink_video_none.c stands in where FFmpeg is not
 * linked: movies open, but no picture can be decoded.
 *
 * Host-side only: nothing here touches guest memory.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define PSYCH_BINK_MAX_TRACKS 8u

typedef struct {
    uint32_t width, height;
    uint32_t frames;
    uint32_t frame_rate, frame_rate_div; /* frames per second = frame_rate / frame_rate_div */
    uint32_t file_size;                  /* the header's size field plus 8 */
    uint32_t largest_frame;
    uint32_t tracks;                     /* audio tracks */
    uint32_t track_ids[PSYCH_BINK_MAX_TRACKS];
} PsychBinkHeader;

/* Parses the start of a .bik file (at least 44 bytes plus 12 per audio track).
 * Returns 1, or 0 when it is not a Bink 1 movie this code knows. */
int psych_bink_header(const unsigned char *data, size_t size, PsychBinkHeader *header);

typedef struct PsychBinkVideo PsychBinkVideo;

/* 1 when pictures can be decoded in this build. */
int psych_bink_video_available(void);
/* Opens a movie file for decoding; NULL with a reason in `why` on failure. */
PsychBinkVideo *psych_bink_video_open(const char *path, char *why, size_t why_size);
/* Decodes the next picture in file order. Returns 1, or 0 at the end or on an error. */
int psych_bink_video_decode_next(PsychBinkVideo *video);
/* The last decoded picture as rows of 4-byte pixels: blue, green, red, 0. `pitch` is the
 * distance between rows in `pixels`; `rows` of them are written (at most the height). */
int psych_bink_video_copy_bgr0(PsychBinkVideo *video, unsigned char *pixels, size_t pitch, uint32_t rows);
void psych_bink_video_close(PsychBinkVideo *video);
/* Decodes audio track `index` (0 is the first audio stream) of a movie whole, as interleaved
 * signed 16-bit samples (Bink's decoders give floats; they are scaled by 32767 and clamped).
 * Returns 1 with a malloc'd buffer the caller frees, or 0 (no such track, no decoder). */
int psych_bink_audio_decode(const char *path, unsigned index, short **samples, size_t *frames, unsigned *channels, unsigned *rate);
