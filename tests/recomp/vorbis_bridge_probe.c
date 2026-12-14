#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <vorbis/vorbisfile.h>

static _Alignas(uint32_t) uint8_t arena[1 << 20];
static uint8_t media[1 << 17];
static uint32_t used = 4096, live, close_calls, source_pos, media_size;
static uint32_t allocation[sizeof arena / 8];
static uint32_t process_crt_target, g_edx;
#define XBOX_PTR(address) (&arena[address])
#define MEM8(address) arena[address]
#define MEM32(address) (*(uint32_t *)XBOX_PTR(address))

static void require(int ok, const char *error) {
    if (!ok) {
        fprintf(stderr, "%s\n", error);
        exit(2);
    }
}
static _Noreturn void lock_stop_at(unsigned reason, uint32_t target) {
    fprintf(stderr, "unexpected stop %u at %08x\n", reason, target);
    exit(3);
}
static int process_access(uint32_t address, uint32_t bytes, int mode) {
    (void)mode;
    return (uint64_t)address + bytes <= sizeof arena;
}
static uint32_t galloc(uint32_t bytes) {
    const uint32_t address = used;
    used += (bytes + 7u) & ~7u;
    require(used < sizeof arena && !allocation[address / 8], "allocation overflow");
    memset(XBOX_PTR(address), 0, bytes);
    allocation[address / 8] = bytes;
    live += bytes;
    return address;
}
static void gfree(uint32_t address) {
    if (!address) return;
    require(address < used && !(address & 7) && allocation[address / 8], "invalid free");
    live -= allocation[address / 8];
    allocation[address / 8] = 0;
}
static uint32_t sound_guest_call(uint32_t function, unsigned count, const uint32_t *args, int stdcall) {
    require(!stdcall && args[count - 1] == 77, "bad callback arguments");
    if (function == 2) {
        require(count == 1, "bad close arity");
        close_calls++;
        return 0;
    }
    require(function == 1 && count == 4 && args[1] == 1, "bad read arity");
    uint32_t amount = media_size - source_pos;
    if (amount > args[2]) amount = args[2];
    memcpy(XBOX_PTR(args[0]), media + source_pos, amount);
    source_pos += amount;
    return amount;
}
#include "vorbis_bridge.h"

static uint32_t open_at(uint32_t guest) {
    source_pos = 0;
    MEM32(4) = 77;
    MEM32(8) = guest;
    MEM32(12) = MEM32(16) = MEM32(24) = MEM32(32) = 0;
    MEM32(20) = 1;
    MEM32(28) = 2;
    return vorbis_open(0);
}
static uint32_t open_source(void) {
    return open_at(512);
}
int main(int argc, char **argv) {
    require(argc == 3, "need mode and valid Ogg");
    FILE *in = fopen(argv[2], "rb");
    require(in != NULL, "cannot open the Ogg input");
    media_size = (uint32_t)fread(media, 1, sizeof media, in);
    require(media_size && feof(in) && !fclose(in), "bad source size");

    if (!strcmp(argv[1], "failed-batch")) {
        const uint32_t valid_size = media_size;
        const unsigned count = 2 * VORBIS_FILES + 1;
        media_size = 0;
        for (unsigned i = 0; i < count; i++)
            require((int32_t)open_at(0x20000 + i * 4096) == OV_ENOTVORBIS, "expected empty stream");
        media_size = valid_size;
        require(!open_at(0x20000 + VORBIS_FILES * 4096), "retry failed");
        for (unsigned i = count; i > 0; i--) {
            MEM32(4) = 0x20000 + (i - 1) * 4096;
            require(!vorbis_clear(0), "could not clear stream");
            require(close_calls == (i <= VORBIS_FILES + 1), "wrong close callback count");
        }
        return 0;
    }

    if (!strcmp(argv[1], "retry")) {
        const uint32_t valid_size = media_size;
        media_size = 0;
        require((int32_t)open_source() == OV_ENOTVORBIS, "empty source did not fail");
        MEM32(4) = 512;
        require(!vorbis_clear(0) && !close_calls, "clear of failed open called close");
        require((int32_t)open_source() == OV_ENOTVORBIS, "empty source did not fail");
        require(!close_calls, "failed open closed the caller's source");
        media_size = valid_size;
        require(!open_source(), "retry did not open");
        MEM32(4) = 512;
        require(!vorbis_clear(0), "clear did not succeed");
        printf("successful retry close callbacks: %u\n", close_calls);
        return close_calls == 1 ? 0 : 1;
    }

    in = fopen(argv[2], "rb");
    OggVorbis_File reference;
    require(in && !ov_open_callbacks(in, &reference, NULL, 0, OV_CALLBACKS_STREAMONLY),
            "the reference library did not open the stream");
    if (!strcmp(argv[1], "eof")) {
        require(!open_source(), "valid open failed");
        MEM32(4) = 512;
        MEM32(8) = 1024;
        MEM32(12) = 4096;
        MEM32(16) = 0;
        MEM32(20) = 2;
        MEM32(24) = 1;
        MEM32(28) = 768;

        char pcm[4096];
        unsigned chunks = 0;
        for (;;) {
            /* Observed in isactwin on an EOF read of its streaming buffer. */
            const int saved_index = 0x10280;
            int bitstream = saved_index;
            MEM32(768) = (uint32_t)saved_index;
            const long expected = ov_read(&reference, pcm, sizeof pcm, 0, 2, 1, &bitstream);
            const int32_t actual = (int32_t)vorbis_read(0);
            require(actual == expected && expected >= 0, "PCM read size changed");
            if (!expected) {
                require(chunks && bitstream == saved_index, "reference did not reach EOF with index intact");
                require(MEM32(768) == (uint32_t)bitstream, "bridge overwrote the bitstream index at EOF");
                break;
            }
            require(MEM32(768) == (uint32_t)bitstream &&
                    !memcmp(XBOX_PTR(1024), pcm, (size_t)expected), "decoded audio changed");
            chunks++;
        }
        require(!vorbis_clear(0) && close_calls == 1 && !ov_clear(&reference), "stream close failed");
        return 0;
    }
    const vorbis_info *expected_info = ov_info(&reference, -1);
    const vorbis_comment *expected_comments = ov_comment(&reference, -1);
    require(expected_info && expected_comments, "the reference did not expose metadata");
    char pcm[256];
    int bitstream;
    const long pcm_size = ov_read(&reference, pcm, sizeof pcm, 0, 2, 1, &bitstream);
    require(pcm_size > 0 && bitstream == 0, "the reference did not decode PCM");
    for (unsigned i = 0; i < 16; i++) {
        require(!open_source(), "valid open failed");
        MEM32(4) = 512;
        MEM32(8) = UINT32_MAX;
        const uint32_t info = vorbis_info_call(0), comment = vorbis_comment_call(0);
        require(info && MEM32(info + 4) == (uint32_t)expected_info->channels &&
                MEM32(info + 8) == (uint32_t)expected_info->rate, "info changed");
        require(comment && MEM32(comment + 8) == (uint32_t)expected_comments->comments, "comment count changed");
        require(MEM32(comment + 12) &&
                !strcmp((char *)XBOX_PTR(MEM32(comment + 12)), expected_comments->vendor), "vendor changed");
        const uint32_t list = MEM32(comment), lengths = MEM32(comment + 4);
        for (int j = 0; j < expected_comments->comments; j++) {
            const uint32_t text = MEM32(list + 4u * j), n = MEM32(lengths + 4u * j);
            require(n == (uint32_t)expected_comments->comment_lengths[j] &&
                    !memcmp(XBOX_PTR(text), expected_comments->user_comments[j], n) &&
                    !MEM8(text + n), "comment bytes changed");
        }
        require(vorbis_info_call(0) == info && vorbis_comment_call(0) == comment, "copies changed within the stream");

        MEM32(8) = 1024;
        MEM32(12) = sizeof pcm;
        MEM32(16) = 0;
        MEM32(20) = 2;
        MEM32(24) = 1;
        MEM32(28) = 768;
        require(vorbis_read(0) == (uint32_t)pcm_size && MEM32(768) == (uint32_t)bitstream &&
                !memcmp(XBOX_PTR(1024), pcm, (size_t)pcm_size), "decoded audio changed");
        require(!vorbis_clear(0) && close_calls == i + 1, "clear did not close the source");
    }
    require(!ov_clear(&reference), "reference stream did not close");
    printf("guest bytes after 16 closed streams: %u (scratch: %u)\n", live, VORBIS_SCRATCH);
    return live == VORBIS_SCRATCH ? 0 : 1;
}
