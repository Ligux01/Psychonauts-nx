/* The Bink 1 container header. Layout, little-endian:
 *    0  "BIK" and a revision letter      20  width          36  video flags
 *    4  file size minus 8                24  height         40  audio tracks
 *    8  frames                           28  frame rate     44  per track: 4 bytes,
 *   12  largest frame size               32  frame rate         then 4 bytes (rate, flags),
 *   16  frames again                         divider            then 4 bytes: track id
 */
#include "bink_video.h"
#include <string.h>

static uint32_t word(const unsigned char *data, size_t offset) {
    return (uint32_t)data[offset] | ((uint32_t)data[offset + 1] << 8) | ((uint32_t)data[offset + 2] << 16) |
           ((uint32_t)data[offset + 3] << 24);
}

int psych_bink_header(const unsigned char *data, size_t size, PsychBinkHeader *header) {
    if (!data || !header || size < 44 || memcmp(data, "BIK", 3)) return 0;
    if (data[3] < 'b' || data[3] > 'k') return 0;
    memset(header, 0, sizeof *header);
    header->file_size = word(data, 4) + 8u;
    header->frames = word(data, 8);
    header->largest_frame = word(data, 12);
    header->width = word(data, 20);
    header->height = word(data, 24);
    header->frame_rate = word(data, 28);
    header->frame_rate_div = word(data, 32);
    header->tracks = word(data, 40);
    if (!header->frames || !header->width || !header->height || header->width > 7680u || header->height > 4800u ||
        !header->frame_rate || !header->frame_rate_div || header->tracks > PSYCH_BINK_MAX_TRACKS)
        return 0;
    if (size < 44u + 12u * header->tracks) return 0;
    for (uint32_t i = 0; i < header->tracks; i++) header->track_ids[i] = word(data, 44u + 8u * header->tracks + 4u * i);
    return 1;
}
