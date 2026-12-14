/* Inject one driver failure while forwarding all genuine rendering to SDL/OpenGL. */
#define _GNU_SOURCE
#include <SDL2/SDL.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { UNIFORM_BUFFER = 0x8a11, OUT_OF_MEMORY = 0x0505 };

static unsigned frame, map_count, orphan_count;
static _Thread_local uint32_t injected_error;
static void *(*map_range)(uint32_t, intptr_t, intptr_t, uint32_t);
static void (*buffer_data)(uint32_t, intptr_t, const void *, uint32_t);
static void (*buffer_subdata)(uint32_t, intptr_t, intptr_t, const void *);
static uint32_t (*get_error)(void);
static int injected;

static int failure_due(unsigned count)
{
    const char *after_frame = getenv("PSYNX_TEST_UNIFORM_FRAME");
    return after_frame ? frame >= strtoul(after_frame, NULL, 10) : count >= 2;
}

static void *test_map(uint32_t target, intptr_t offset, intptr_t bytes, uint32_t access)
{
    static int resumed;
    const char *mode = getenv("PSYNX_TEST_UNIFORM_FAILURE");
    if (target == UNIFORM_BUFFER && mode && strcmp(mode, "orphan") && !injected && failure_due(++map_count)) {
        injected = 1;
        fprintf(stderr, "test uniform fault: %s map at present %u, offset %ld, bytes %ld\n",
                mode, frame, (long)offset, (long)bytes);
        if (!strcmp(mode, "invalid")) return map_range(target, -1, bytes, access);
        if (strcmp(mode, "null")) injected_error = OUT_OF_MEMORY;
        return NULL;
    }
    void *mapped = map_range(target, offset, bytes, access);
    if (target == UNIFORM_BUFFER && injected && mapped && !resumed) {
        resumed = 1;
        fprintf(stderr, "test uniform upload: mapping resumed at present %u\n", frame);
    }
    return mapped;
}

static void test_data(uint32_t target, intptr_t bytes, const void *data, uint32_t usage)
{
    const char *mode = getenv("PSYNX_TEST_UNIFORM_FAILURE");
    if (target == UNIFORM_BUFFER && mode && !strcmp(mode, "orphan") && !injected &&
        ++orphan_count >= 2 && failure_due(orphan_count)) {
        injected = 1;
        injected_error = OUT_OF_MEMORY;
        fprintf(stderr, "test uniform fault: orphan at present %u\n", frame);
        return;
    }
    buffer_data(target, bytes, data, usage);
}

static void test_subdata(uint32_t target, intptr_t offset, intptr_t bytes, const void *data)
{
    static intptr_t previous_offset;
    static int wrapped;
    const char *mode = getenv("PSYNX_TEST_UNIFORM_FAILURE");
    if (target == UNIFORM_BUFFER && injected) {
        if (mode && !strcmp(mode, "upload")) {
            fprintf(stderr, "test uniform fault: invalid upload at present %u\n", frame);
            offset = -1;
        } else if (offset < previous_offset && !wrapped) {
            wrapped = 1;
            fprintf(stderr, "test uniform upload: wrapped at present %u\n", frame);
        }
        previous_offset = offset;
    }
    buffer_subdata(target, offset, bytes, data);
}

static uint32_t test_error(void)
{
    const uint32_t error = injected_error;
    injected_error = 0;
    return error ? error : get_error();
}

void *SDL_GL_GetProcAddress(const char *name)
{
    void *(*resolve)(const char *) = dlsym(RTLD_NEXT, "SDL_GL_GetProcAddress");
    void *address = resolve(name);
    if (!address) return NULL;
    if (!strcmp(name, "glMapBufferRange")) {
        memcpy(&map_range, &address, sizeof map_range);
        return test_map;
    }
    if (!strcmp(name, "glBufferData")) {
        memcpy(&buffer_data, &address, sizeof buffer_data);
        return test_data;
    }
    if (!strcmp(name, "glBufferSubData")) {
        memcpy(&buffer_subdata, &address, sizeof buffer_subdata);
        return test_subdata;
    }
    if (!strcmp(name, "glGetError")) {
        memcpy(&get_error, &address, sizeof get_error);
        return test_error;
    }
    return address;
}

void SDL_GL_SwapWindow(SDL_Window *window)
{
    void (*swap)(SDL_Window *) = dlsym(RTLD_NEXT, "SDL_GL_SwapWindow");
    swap(window);
    frame++;
}
