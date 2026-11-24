/* What the graphics host needs from the platform: one window and one OpenGL
 * context. d3d9_platform_sdl.c provides them through SDL2; d3d9_platform_none.c
 * is the no-GPU variant. Used only by d3d9_host.c. */
#pragma once
#include <stdint.h>

/* 1 when a real window and OpenGL context stand behind these calls. */
int psych_d9_platform_has_gpu(void);

uint32_t psych_d9_window_create(const char *title, uint32_t width, uint32_t height); /* window id, 0 on failure */
uint32_t psych_d9_window_alive(uint32_t id);                                         /* id, or 0 */
uint32_t psych_d9_window_destroy(uint32_t id);                                       /* 1, or 0 */
int32_t psych_d9_window_input_focus(uint32_t id);                                    /* 0 or 1, -1 on failure */
int32_t psych_d9_input_count(void);                                                  /* controllers, -1 on failure */

/* An OpenGL 4.3 or later core context on the window, current on the calling thread. */
int psych_d9_context_create(uint32_t window);
void psych_d9_context_destroy(void);
/* Make the context current on the calling thread. Fails while another thread holds it. */
int psych_d9_context_acquire(void);
/* Release the context if the calling thread holds it. */
void psych_d9_context_leave(void);
void *psych_d9_context_proc(const char *name);
/* Size of the window's drawable area in pixels. */
void psych_d9_window_drawable(uint32_t *width, uint32_t *height);
/* Show what was drawn to the window's own framebuffer (on the thread that holds the context). */
void psych_d9_window_swap(void);
/* Let the window system breathe: read its events (on the thread that made the window). */
void psych_d9_window_pump(void);
const char *psych_d9_platform_error(void);
/* 1 when the player asks to leave the program (on the Switch: + and - held together). */
int psych_d9_platform_quit_requested(void);
/* The keyboard as DirectInput reports it: state[DIK code] is 0x80 for a key held down. On the
 * Switch, controller buttons stand for a few keys (d3d9_platform_sdl.c). */
void psych_d9_platform_keyboard(uint8_t state[256]);
/* Game controller `index` (0..3) in XInput's XINPUT_GAMEPAD layout: buttons, triggers 0..255,
 * thumb sticks -32768..32767 with Y up. Returns 1 when one is connected there. */
typedef struct {
    uint16_t buttons;
    uint8_t left_trigger, right_trigger;
    int16_t thumb_lx, thumb_ly, thumb_rx, thumb_ry;
} PsychD9Pad;
int psych_d9_platform_pad(unsigned index, PsychD9Pad *pad);
/* The mouse: motion in pixels since the last call, and the buttons held (bit 0 left, 1 right,
 * 2 middle, 3 and 4 the side buttons). Nothing while the window does not have the focus. */
void psych_d9_platform_mouse(int32_t *dx, int32_t *dy, uint32_t *buttons);
