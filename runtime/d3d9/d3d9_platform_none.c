/* No-GPU platform: a window and context that exist only as bookkeeping, so that
 * replay and QEMU runs take the same path through the graphics host. */
#include "d3d9_platform.h"

static uint32_t window_id;
static int context_live;

int psych_d9_platform_quit_requested(void) {
    return 0;
}

void psych_d9_platform_mouse(int32_t *dx, int32_t *dy, uint32_t *buttons) {
    *dx = *dy = 0;
    *buttons = 0;
}

int psych_d9_platform_pad(unsigned index, PsychD9Pad *pad) {
    (void)index;
    (void)pad;
    return 0;
}

void psych_d9_platform_keyboard(uint8_t state[256]) {
    for (unsigned i = 0; i < 256; i++) state[i] = 0;
}

int psych_d9_platform_has_gpu(void) {
    return 0;
}

uint32_t psych_d9_window_create(const char *title, uint32_t width, uint32_t height) {
    (void)title;
    if (window_id || !width || !height) return 0;
    window_id = 1;
    return window_id;
}

uint32_t psych_d9_window_alive(uint32_t id) {
    return window_id && id == window_id ? id : 0;
}

uint32_t psych_d9_window_destroy(uint32_t id) {
    if (!psych_d9_window_alive(id)) return 0;
    window_id = 0;
    return 1;
}

int32_t psych_d9_window_input_focus(uint32_t id) {
    return psych_d9_window_alive(id) ? 0 : -1;
}

int32_t psych_d9_input_count(void) {
    return 0;
}

int psych_d9_context_create(uint32_t window) {
    if (context_live || !psych_d9_window_alive(window)) return 0;
    context_live = 1;
    return 1;
}

void psych_d9_context_destroy(void) {
    context_live = 0;
}

int psych_d9_context_acquire(void) {
    return context_live;
}

void psych_d9_context_leave(void) {
}

void *psych_d9_context_proc(const char *name) {
    (void)name;
    return 0;
}

void psych_d9_window_drawable(uint32_t *width, uint32_t *height) {
    *width = 0;
    *height = 0;
}

void psych_d9_window_swap(void) {
}

void psych_d9_window_pump(void) {
}

const char *psych_d9_platform_error(void) {
    return "no-GPU platform";
}
