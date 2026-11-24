/* Stand-in for builds without FFmpeg: no picture can be decoded. */
#include "bink_video.h"
#include <stdio.h>

int psych_bink_video_available(void) {
    return 0;
}

PsychBinkVideo *psych_bink_video_open(const char *path, char *why, size_t why_size) {
    (void)path;
    if (why && why_size) snprintf(why, why_size, "this build has no Bink picture decoder");
    return NULL;
}

int psych_bink_video_decode_next(PsychBinkVideo *video) {
    (void)video;
    return 0;
}

int psych_bink_video_copy_bgr0(PsychBinkVideo *video, unsigned char *pixels, size_t pitch, uint32_t rows) {
    (void)video;
    (void)pixels;
    (void)pitch;
    (void)rows;
    return 0;
}

void psych_bink_video_close(PsychBinkVideo *video) {
    (void)video;
}

int psych_bink_audio_decode(const char *path, unsigned index, short **samples, size_t *frames, unsigned *channels, unsigned *rate) {
    (void)path;(void)index;(void)samples;(void)frames;(void)channels;(void)rate;
    return 0;
}
