#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static union {
    uint32_t words[4096];
    unsigned char bytes[16384];
} memory;
#define XBOX_PTR(address) (memory.bytes + (address))
#define MEM32(address) (memory.words[(address) / 4u])
#define SH2_WHOLE_GAME
static const uint32_t g_fs_base = 0;
static const uint32_t g_esp = 0;
static const uint32_t process_crt_target = 0;
static const char *lock_stop_note;
static _Noreturn void lock_stop_at(unsigned reason, uint32_t target) {
    fprintf(stderr, "unexpected stop %u at %08x (%s)\n", reason, target, lock_stop_note ? lock_stop_note : "");
    exit(91);
}
static int process_access(uint32_t address, uint32_t count, unsigned permissions) {
    (void)permissions;
    return address <= sizeof memory.bytes && count <= sizeof memory.bytes - address;
}
static const char *cpp_checked_string(uint32_t address, unsigned limit) {
    if (!process_access(address, limit, 1) || !memchr(XBOX_PTR(address), 0, limit)) abort();
    return (const char *)XBOX_PTR(address);
}

#include "file_fixture.h"

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "readonly file cache assertion %d\n", __LINE__); return 1; } } while (0)

static int test_simultaneous_package_handles(void) {
    enum { PACKAGE_HANDLES = 65 };
    uint32_t files[PACKAGE_HANDLES], events[PACKAGE_HANDLES];
    const uint32_t create[] = {0x100, 0x80000000u, 1, 0, 3, CPP_FILE_OVERLAPPED, 0};
    for (unsigned slot = 0; slot < PACKAGE_HANDLES; ++slot) {
        files[slot] = cpp_open_readonly(create);
        events[slot] = cpp_create_event((uint32_t[]){0, 0, 0, 0});
        CHECK(files[slot] == 0x0f080100u + 16u * slot);
        CHECK(events[slot] == CPP_EVENT_HANDLE + 16u * slot);
    }
    const unsigned last = PACKAGE_HANDLES - 1;
    MEM32(0x300 + 8) = 65536;
    MEM32(0x300 + 16) = events[last];
    const uint32_t read[] = {files[last], 0x400, 512, 0x200, 0x300};
    CHECK(cpp_read_file(read) && MEM32(0x200) == 512);
    CHECK(!memcmp(XBOX_PTR(0x400), "ry1234", 6));
    CHECK(cpp_readonly_position(last) == 66048 && cpp_readonly_position(0) == 0);
    CHECK(cpp_events[cpp_event_slot(events[last])].signaled && !cpp_events[cpp_event_slot(events[0])].signaled);
    for (unsigned slot = 0; slot < PACKAGE_HANDLES; ++slot) {
        CHECK(cpp_close_event(events[slot]));
        CHECK(!fclose(cpp_files[slot].file));
        cpp_readonly_close(slot);
        cpp_files[slot].file = NULL;
    }
    return 0;
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && !setenv("PSYCHONAUTS_GAME_ROOT", argv[1], 1));
    memcpy(XBOX_PTR(0x100), "aSSet.Db", sizeof "aSSet.Db");
    uint32_t create[] = {0x100, 0x80000000u, 1, 0, 3, 0x80, 0};
    const uint32_t file = cpp_open_readonly(create);
    CHECK(file == 0x0f080100u);
    const uint32_t read[] = {file, 0x400, 12, 0x200, 0};
    uint32_t seek[] = {file, 65530, 0, 0};
    CHECK(cpp_seek_file(seek) == 65530);
    CHECK(cpp_read_file(read) && MEM32(0x200) == 12);
    CHECK(!memcmp(XBOX_PTR(0x400), "boundary1234", 12));
    seek[1] = (uint32_t)-12;
    seek[3] = 1;
    CHECK(cpp_seek_file(seek) == 65530);
    CHECK(cpp_read_file(read) && !memcmp(XBOX_PTR(0x400), "boundary1234", 12));
    seek[1] = (uint32_t)-10;
    seek[3] = 0;
    CHECK(cpp_seek_file(seek) == UINT32_MAX && MEM32(0x34) == 131);
    CHECK(cpp_readonly_position(0) == 65542);

    seek[1] = (uint32_t)-9;
    seek[3] = 2;
    seek[2] = 0x204;
    MEM32(0x204) = UINT32_MAX;
    CHECK(cpp_seek_file(seek) == 508 && MEM32(0x204) == 1);
    memset(XBOX_PTR(0x400), 0x7f, 12);
    CHECK(cpp_read_file(read) && MEM32(0x200) == 9);
    CHECK(!memcmp(XBOX_PTR(0x400), "\0\0\0ending", 9) && XBOX_PTR(0x400)[9] == 0x7f);
    CHECK(cpp_read_file(read) && !MEM32(0x200));
    seek[1] = 3;
    seek[3] = 1;
    MEM32(0x204) = 0;
    CHECK(cpp_seek_file(seek) == 520 && MEM32(0x204) == 1);
    CHECK(cpp_read_file(read) && !MEM32(0x200));

    CHECK(!fclose(cpp_files[0].file));
    cpp_readonly_close(0);
    cpp_files[0].file = NULL;
    create[5] = CPP_FILE_OVERLAPPED;
    CHECK(cpp_open_readonly(create) == file && cpp_readonly_position(0) == 0);
    const uint32_t event = cpp_create_event((uint32_t[]){0, 0, 0, 0});
    MEM32(0x300 + 8) = 65536;
    MEM32(0x300 + 16) = event;
    const uint32_t overlapped[] = {file, 0x400, 512, 0x200, 0x300};
    CHECK(cpp_read_file(overlapped) && MEM32(0x200) == 512 && !MEM32(0x300) && MEM32(0x304) == 512);
    CHECK(!memcmp(XBOX_PTR(0x400), "ry1234", 6) && cpp_readonly_position(0) == 66048);
    CHECK(cpp_events[cpp_event_slot(event)].signaled);
    CHECK(cpp_overlapped_result((uint32_t[]){file, 0x300, 0x200, 0}) && MEM32(0x200) == 512);
    CHECK(cpp_close_event(event));
    CHECK(!fclose(cpp_files[0].file));
    cpp_readonly_close(0);
    cpp_files[0].file = NULL;
    return test_simultaneous_package_handles();
}
