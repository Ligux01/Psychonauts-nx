/* Test program for runtime/video: prints the header of a movie and writes chosen frames.
 *
 *   probe MOVIE.bik [FRAME OUTPUT.bgra]...
 *
 * Frames are numbered from 0 and must be given in rising order. Each output file holds the
 * picture as BinkCopyToBuffer would write it: rows of blue, green, red, 0.
 */
#include "bink_video.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    static unsigned char start[4096];
    PsychBinkHeader header;
    char why[256] = "";
    if (argc < 2 || (argc % 2)) return 90;
    FILE *file = fopen(argv[1], "rb");
    if (!file) return 91;
    const size_t got = fread(start, 1, sizeof start, file);
    fclose(file);
    if (!psych_bink_header(start, got, &header)) return 92;
    printf("header %u %u %u %u %u %u %u %u\n", header.width, header.height, header.frames, header.frame_rate,
           header.frame_rate_div, header.file_size, header.tracks, header.tracks ? header.track_ids[0] : 0u);
    if (argc == 2) return 0;
    if (!psych_bink_video_available()) {
        puts("no decoder");
        return 0;
    }
    PsychBinkVideo *video = psych_bink_video_open(argv[1], why, sizeof why);
    if (!video) {
        fprintf(stderr, "%s\n", why);
        return 93;
    }
    const size_t pitch = (size_t)header.width * 4u + 8u; /* wider than a row: the padding must stay untouched */
    const size_t bytes = pitch * header.height;
    unsigned char *pixels = malloc(bytes);
    if (!pixels) return 94;
    unsigned decoded = 0;
    for (int pair = 2; pair < argc; pair += 2) {
        const unsigned wanted = (unsigned)strtoul(argv[pair], NULL, 10);
        while (decoded <= wanted) {
            if (!psych_bink_video_decode_next(video)) return 95;
            decoded++;
        }
        memset(pixels, 0xa5, bytes);
        if (!psych_bink_video_copy_bgr0(video, pixels, pitch, header.height)) return 96;
        FILE *output = fopen(argv[pair + 1], "wb");
        if (!output) return 97;
        for (uint32_t y = 0; y < header.height; y++) {
            const unsigned char *row = pixels + (size_t)y * pitch;
            for (unsigned i = 0; i < 8; i++) {
                if (row[(size_t)header.width * 4u + i] != 0xa5) return 98;
            }
            fwrite(row, 4, header.width, output);
        }
        fclose(output);
    }
    /* Past the last picture there is nothing to decode. */
    while (decoded < header.frames) {
        if (!psych_bink_video_decode_next(video)) return 99;
        decoded++;
    }
    if (psych_bink_video_decode_next(video)) return 100;
    psych_bink_video_close(video);
    puts("done");
    return 0;
}
