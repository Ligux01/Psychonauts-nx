/* SDL2 platform: one window and one OpenGL core context.
 *
 * Game threads take turns (runtime/guest/guest_threads.h), and an OpenGL context
 * can be current on one thread only. The thread that needs the context takes it
 * with psych_d9_context_acquire; a thread handing over its turn gives it up with
 * psych_d9_context_leave. */
#include "d3d9_platform.h"
#include <SDL2/SDL.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __SWITCH__
#include <EGL/egl.h>
#include <switch.h>
#endif

static SDL_Window *window;
static SDL_GLContext context;
static int context_held;
static pthread_t context_holder;

int psych_d9_platform_has_gpu(void) {
    return 1;
}

const char *psych_d9_platform_error(void) {
    return SDL_GetError();
}

uint32_t psych_d9_window_create(const char *title, uint32_t width, uint32_t height) {
    if (window || !width || !height || width > 16384u || height > 16384u) return 0;
    /* Leave SIGTERM and SIGINT to the program. */
    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER)) return 0;
    Uint32 flags = SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE;
    if (getenv("PSYCHONAUTS_WINDOW_HIDDEN")) flags |= SDL_WINDOW_HIDDEN;
    window = SDL_CreateWindow(title ? title : "", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                              (int)width, (int)height, flags);
    if (!window) return 0;
    return SDL_GetWindowID(window);
}

uint32_t psych_d9_window_alive(uint32_t id) {
    return window && id && SDL_GetWindowID(window) == id ? id : 0;
}

uint32_t psych_d9_window_destroy(uint32_t id) {
    if (!psych_d9_window_alive(id) || context) return 0;
    SDL_DestroyWindow(window);
    window = NULL;
#ifdef __SWITCH__
    /* As SH2's window backend: release EGL's per-thread state before SDL_Quit, which the
     * console needs for a clean return to the launcher (Phase 24, M3 spike). */
    if (!eglReleaseThread()) {
        SDL_Quit();
        return 0;
    }
#endif
    SDL_Quit();
    return 1;
}

int32_t psych_d9_window_input_focus(uint32_t id) {
    if (!psych_d9_window_alive(id)) return -1;
    return (SDL_GetWindowFlags(window) & SDL_WINDOW_INPUT_FOCUS) != 0;
}

/* Controllers DirectInput's EnumDevices(game controllers) would list. A joystick SDL knows as a game
 * controller (an Xbox pad, the Switch's Joy-Cons and Pro Controller) is the game's XInput pad
 * (psych_d9_host_pad) and is left out; only other joysticks count, and the guest refuses those
 * (dinput_fixture.h, EnumDevices answered for none). Found on hardware, 2026-11-20 (v12). */
int32_t psych_d9_input_count(void) {
    if (SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER) != 0) return -1;
    SDL_JoystickUpdate();
    int32_t count = 0;
    for (int i = 0; i < SDL_NumJoysticks(); i++)
        if (!SDL_IsGameController(i)) count++;
    return count;
}

int psych_d9_context_create(uint32_t id) {
    static const int versions[3][2] = {{4, 6}, {4, 5}, {4, 3}};
    if (context || !psych_d9_window_alive(id)) return 0;
    for (unsigned i = 0; i < 3 && !context; i++) {
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, versions[i][0]);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, versions[i][1]);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
        context = SDL_GL_CreateContext(window);
    }
    if (!context) return 0;
    context_held = 1;
    context_holder = pthread_self();
    SDL_GL_SetSwapInterval(1);
    return 1;
}

int psych_d9_context_acquire(void) {
    if (!context) return 0;
    if (context_held) return pthread_equal(context_holder, pthread_self());
    if (SDL_GL_MakeCurrent(window, context)) return 0;
    context_held = 1;
    context_holder = pthread_self();
    return 1;
}

void psych_d9_context_leave(void) {
    if (!context || !context_held || !pthread_equal(context_holder, pthread_self())) return;
    SDL_GL_MakeCurrent(window, NULL);
    context_held = 0;
}

void psych_d9_context_destroy(void) {
    if (!context) return;
    if (psych_d9_context_acquire()) SDL_GL_MakeCurrent(window, NULL);
    SDL_GL_DeleteContext(context);
    context = NULL;
    context_held = 0;
}

void psych_d9_window_drawable(uint32_t *width, uint32_t *height) {
    int w = 0, h = 0;
    if (window) SDL_GL_GetDrawableSize(window, &w, &h);
    *width = (uint32_t)(w > 0 ? w : 0);
    *height = (uint32_t)(h > 0 ? h : 0);
}

void psych_d9_window_swap(void) {
    if (!window) return;
#ifndef __SWITCH__
    /* PSYNX_FPS_CAP=N (desktop diagnosis): at most N pictures a second, so a real-clock run
     * (PSYNX_REAL_CLOCK=1) can play at the console's rate (about 20) instead of hundreds. */
    {
        static double cap = -1.0;
        static Uint64 next;
        if (cap < 0.0) {
            const char *text = getenv("PSYNX_FPS_CAP");
            cap = text && *text ? strtod(text, NULL) : 0.0;
        }
        if (cap > 0.0) {
            const Uint64 hz = SDL_GetPerformanceFrequency(), step = (Uint64)((double)hz / cap);
            Uint64 now = SDL_GetPerformanceCounter();
            if (next > now) SDL_Delay((Uint32)((next - now) * 1000u / hz));
            now = SDL_GetPerformanceCounter();
            next = (next && now < next + step ? next : now) + step;
        }
    }
#endif
#ifdef __SWITCH__
    /* Steady pacing on the console, opt-in (an empty file named fps-steady beside the NRO sets
     * PSYNX_PACING=steady; otherwise the adaptive vsync below: v66 had it on by default and it felt
     * less responsive, the menus most, owner 2026-11-29). Gameplay frames of 30-80 ms (hardware
     * 2026-11-29) were each shown as soon as ready, so the time between pictures wobbled from frame
     * to frame. Here each frame is shown a whole number of refreshes after the last one: the
     * smallest number (1 to 4: 60, 30, 20 or 15 pictures a second) that holds 80% of the recent
     * frames' production times (the time from the end of one swap to the start of the next, so the
     * pacing wait itself does not count). Slower frames raise the interval at the next check (every
     * 30 frames); a lower one has to hold for three checks first. The game measures its own frame
     * time, so motion follows the steadier pictures. The Switch EGL config allows any interval. */
    static int pacing = -1;
    if (pacing < 0) {
        const char *mode = getenv("PSYNX_PACING");
        pacing = mode && !strcmp(mode, "steady");
    }
    if (pacing) {
        static Uint64 swap_end;
        static double ready[60];
        static unsigned frames, interval, lower_checks;
        const Uint64 hz = SDL_GetPerformanceFrequency(), now = SDL_GetPerformanceCounter();
        if (!interval) {
            interval = 1;
            SDL_GL_SetSwapInterval(1);
        }
        if (swap_end && hz) ready[frames++ % 60u] = 1000.0 * (double)(now - swap_end) / (double)hz;
        if (frames >= 60u && frames % 30u == 0) {
            double sorted[60];
            memcpy(sorted, ready, sizeof sorted);
            for (unsigned i = 1; i < 60u; i++)
                for (unsigned j = i; j && sorted[j - 1] > sorted[j]; j--) {
                    const double swap = sorted[j]; sorted[j] = sorted[j - 1]; sorted[j - 1] = swap;
                }
            const double p80 = sorted[47];
            unsigned want = (unsigned)(p80 / (1000.0 / 60.0) + 0.95);
            want = want < 1u ? 1u : want > 4u ? 4u : want;
            if (want < interval) want = ++lower_checks >= 3u ? want : interval;
            else lower_checks = 0;
            if (want != interval) {
                interval = want;
                lower_checks = 0;
                SDL_GL_SetSwapInterval((int)interval);
                fprintf(stderr, "pacing: a picture every %u refreshes (%u a second); 80%% of recent frames took up to %.0f ms\n",
                        interval, 60u / interval, p80);
            }
        }
        SDL_GL_SwapWindow(window);
        swap_end = SDL_GetPerformanceCounter();
        return;
    }
    {
        static Uint64 last;
        static int waiting = 1;
        const Uint64 now = SDL_GetPerformanceCounter(), hz = SDL_GetPerformanceFrequency();
        if (last && hz) {
            const double ms = 1000.0 * (double)(now - last) / (double)hz;
            const int wait = waiting ? ms < 20.0 : ms < 16.0;
            if (wait != waiting) {
                SDL_GL_SetSwapInterval(wait);
                waiting = wait;
            }
        }
        last = now;
    }
#endif
    SDL_GL_SwapWindow(window);
}

void psych_d9_window_pump(void) {
    if (window) SDL_PumpEvents();
}

int psych_d9_platform_quit_requested(void) {
#ifdef __SWITCH__
    /* Read at each present: + and - held together end the program cleanly (the guest stops,
     * the window and context are torn down, guest memory is released). */
    static PadState pad;
    static int configured;
    if (!configured) {
        padConfigureInput(1, HidNpadStyleSet_NpadStandard);
        padInitializeDefault(&pad);
        configured = 1;
    }
    padUpdate(&pad);
    const u64 both = HidNpadButton_Plus | HidNpadButton_Minus;
    /* Held for 2 seconds: one present with both down ended the game (owner's 0.5.4-test run,
     * 2026-12-02: the game "just closed" in the camera tutorial, whose hints name + for the
     * journal; the log showed this stop, reason 13). */
    static u64 held_since;
    const u64 now = armGetSystemTick();
    if ((padGetButtons(&pad) & both) != both) {
        held_since = 0;
        return 0;
    }
    if (!held_since) held_since = now;
    return armTicksToNs(now - held_since) >= 2000000000ull;
#else
    return 0;
#endif
}

/* SDL scancodes to DirectInput key codes (DIK_*, scan code set 1). Keys without a row read up. */
static const uint8_t dik_of_scancode[SDL_NUM_SCANCODES] = {
    [SDL_SCANCODE_ESCAPE] = 0x01, [SDL_SCANCODE_1] = 0x02, [SDL_SCANCODE_2] = 0x03, [SDL_SCANCODE_3] = 0x04,
    [SDL_SCANCODE_4] = 0x05, [SDL_SCANCODE_5] = 0x06, [SDL_SCANCODE_6] = 0x07, [SDL_SCANCODE_7] = 0x08,
    [SDL_SCANCODE_8] = 0x09, [SDL_SCANCODE_9] = 0x0A, [SDL_SCANCODE_0] = 0x0B, [SDL_SCANCODE_MINUS] = 0x0C,
    [SDL_SCANCODE_EQUALS] = 0x0D, [SDL_SCANCODE_BACKSPACE] = 0x0E, [SDL_SCANCODE_TAB] = 0x0F,
    [SDL_SCANCODE_Q] = 0x10, [SDL_SCANCODE_W] = 0x11, [SDL_SCANCODE_E] = 0x12, [SDL_SCANCODE_R] = 0x13,
    [SDL_SCANCODE_T] = 0x14, [SDL_SCANCODE_Y] = 0x15, [SDL_SCANCODE_U] = 0x16, [SDL_SCANCODE_I] = 0x17,
    [SDL_SCANCODE_O] = 0x18, [SDL_SCANCODE_P] = 0x19, [SDL_SCANCODE_LEFTBRACKET] = 0x1A,
    [SDL_SCANCODE_RIGHTBRACKET] = 0x1B, [SDL_SCANCODE_RETURN] = 0x1C, [SDL_SCANCODE_LCTRL] = 0x1D,
    [SDL_SCANCODE_A] = 0x1E, [SDL_SCANCODE_S] = 0x1F, [SDL_SCANCODE_D] = 0x20, [SDL_SCANCODE_F] = 0x21,
    [SDL_SCANCODE_G] = 0x22, [SDL_SCANCODE_H] = 0x23, [SDL_SCANCODE_J] = 0x24, [SDL_SCANCODE_K] = 0x25,
    [SDL_SCANCODE_L] = 0x26, [SDL_SCANCODE_SEMICOLON] = 0x27, [SDL_SCANCODE_APOSTROPHE] = 0x28,
    [SDL_SCANCODE_GRAVE] = 0x29, [SDL_SCANCODE_LSHIFT] = 0x2A, [SDL_SCANCODE_BACKSLASH] = 0x2B,
    [SDL_SCANCODE_Z] = 0x2C, [SDL_SCANCODE_X] = 0x2D, [SDL_SCANCODE_C] = 0x2E, [SDL_SCANCODE_V] = 0x2F,
    [SDL_SCANCODE_B] = 0x30, [SDL_SCANCODE_N] = 0x31, [SDL_SCANCODE_M] = 0x32, [SDL_SCANCODE_COMMA] = 0x33,
    [SDL_SCANCODE_PERIOD] = 0x34, [SDL_SCANCODE_SLASH] = 0x35, [SDL_SCANCODE_RSHIFT] = 0x36,
    [SDL_SCANCODE_KP_MULTIPLY] = 0x37, [SDL_SCANCODE_LALT] = 0x38, [SDL_SCANCODE_SPACE] = 0x39,
    [SDL_SCANCODE_CAPSLOCK] = 0x3A, [SDL_SCANCODE_F1] = 0x3B, [SDL_SCANCODE_F2] = 0x3C, [SDL_SCANCODE_F3] = 0x3D,
    [SDL_SCANCODE_F4] = 0x3E, [SDL_SCANCODE_F5] = 0x3F, [SDL_SCANCODE_F6] = 0x40, [SDL_SCANCODE_F7] = 0x41,
    [SDL_SCANCODE_F8] = 0x42, [SDL_SCANCODE_F9] = 0x43, [SDL_SCANCODE_F10] = 0x44, [SDL_SCANCODE_KP_7] = 0x47,
    [SDL_SCANCODE_KP_8] = 0x48, [SDL_SCANCODE_KP_9] = 0x49, [SDL_SCANCODE_KP_MINUS] = 0x4A,
    [SDL_SCANCODE_KP_4] = 0x4B, [SDL_SCANCODE_KP_5] = 0x4C, [SDL_SCANCODE_KP_6] = 0x4D,
    [SDL_SCANCODE_KP_PLUS] = 0x4E, [SDL_SCANCODE_KP_1] = 0x4F, [SDL_SCANCODE_KP_2] = 0x50,
    [SDL_SCANCODE_KP_3] = 0x51, [SDL_SCANCODE_KP_0] = 0x52, [SDL_SCANCODE_KP_PERIOD] = 0x53,
    [SDL_SCANCODE_F11] = 0x57, [SDL_SCANCODE_F12] = 0x58, [SDL_SCANCODE_KP_ENTER] = 0x9C,
    [SDL_SCANCODE_RCTRL] = 0x9D, [SDL_SCANCODE_KP_DIVIDE] = 0xB5, [SDL_SCANCODE_RALT] = 0xB8,
    [SDL_SCANCODE_HOME] = 0xC7, [SDL_SCANCODE_UP] = 0xC8, [SDL_SCANCODE_PAGEUP] = 0xC9, [SDL_SCANCODE_LEFT] = 0xCB,
    [SDL_SCANCODE_RIGHT] = 0xCD, [SDL_SCANCODE_END] = 0xCF, [SDL_SCANCODE_DOWN] = 0xD0,
    [SDL_SCANCODE_PAGEDOWN] = 0xD1, [SDL_SCANCODE_INSERT] = 0xD2, [SDL_SCANCODE_DELETE] = 0xD3,
};

void psych_d9_platform_keyboard(uint8_t state[256]) {
    for (unsigned i = 0; i < 256; i++) state[i] = 0;
    if (!window) return;
#ifndef __SWITCH__
    /* DirectInput's foreground keyboard reads nothing while another window has the focus. */
    if (!(SDL_GetWindowFlags(window) & SDL_WINDOW_INPUT_FOCUS)) return;
#endif
    int count = 0;
    const Uint8 *keys = SDL_GetKeyboardState(&count);
    for (int code = 0; code < count && code < SDL_NUM_SCANCODES; code++) {
        if (keys[code] && dik_of_scancode[code]) state[dik_of_scancode[code]] = 0x80;
    }
#ifdef __SWITCH__
    /* Until the game's own controller path (XInput) is reached: the bottom button (the Switch's
     * B, the game's A by position) = Enter, the directional buttons = the arrow keys, + = Escape
     * (- with + leaves the program). Enter goes with the confirming button: on the Switch's A it
     * also confirmed while XInput said back, and menus could only be left with + (hardware v53).
     * Nothing sends Escape but +: it opens the pause menu (hardware v21). */
    static PadState pad;
    static int configured;
    if (!configured) {
        padConfigureInput(1, HidNpadStyleSet_NpadStandard);
        padInitializeDefault(&pad);
        configured = 1;
    }
    padUpdate(&pad);
    const u64 held = padGetButtons(&pad);
    static const struct { u64 button; uint8_t dik; } map[] = {
        {HidNpadButton_B, 0x1C}, {HidNpadButton_Up, 0xC8}, {HidNpadButton_Down, 0xD0},
        {HidNpadButton_Left, 0xCB}, {HidNpadButton_Right, 0xCD}, {HidNpadButton_Plus, 0x01},
    };
    if (!((held & HidNpadButton_Plus) && (held & HidNpadButton_Minus)))
        for (unsigned i = 0; i < sizeof map / sizeof *map; i++)
            if (held & map[i].button) state[map[i].dik] = 0x80;
#endif
}

/* SDL game controllers in XInput's layout (roadmap D8). SDL's A, B, X, Y are positional, as on
 * an Xbox pad; its Y axes point down, XInput's up. */
static SDL_GameController *pads[4];

static int16_t pad_flip(int value) {
    return (int16_t)(value <= -32767 ? 32767 : -value);
}

void psych_d9_platform_mouse(int32_t *dx, int32_t *dy, uint32_t *buttons) {
    int x = 0, y = 0;
    const Uint32 held = SDL_GetRelativeMouseState(&x, &y);
    *dx = *dy = 0;
    *buttons = 0;
    if (!window || !(SDL_GetWindowFlags(window) & SDL_WINDOW_INPUT_FOCUS)) return;
    *dx = x;
    *dy = y;
    static const Uint32 masks[5] = {SDL_BUTTON_LMASK, SDL_BUTTON_RMASK, SDL_BUTTON_MMASK, SDL_BUTTON_X1MASK, SDL_BUTTON_X2MASK};
    for (unsigned i = 0; i < 5; i++)
        if (held & masks[i]) *buttons |= 1u << i;
}

int psych_d9_platform_pad(unsigned index, PsychD9Pad *pad) {
    if (index >= 4u || !window) return 0;
    static int initialised;
    if (!initialised) {
        initialised = SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER) == 0 ? 1 : -1;
    }
    if (initialised < 0) return 0;
    SDL_GameControllerUpdate();
    if (pads[index] && !SDL_GameControllerGetAttached(pads[index])) {
        SDL_GameControllerClose(pads[index]);
        pads[index] = NULL;
    }
    if (!pads[index]) {
        /* The index-th attached controller, by joystick order. */
        unsigned seen = 0;
        for (int j = 0; j < SDL_NumJoysticks(); j++) {
            if (!SDL_IsGameController(j)) continue;
            if (seen++ == index) {
                pads[index] = SDL_GameControllerOpen(j);
                break;
            }
        }
        if (!pads[index]) return 0;
    }
    SDL_GameController *c = pads[index];
    static const struct { int button; uint16_t bit; } map[] = {
        {SDL_CONTROLLER_BUTTON_DPAD_UP, 0x0001}, {SDL_CONTROLLER_BUTTON_DPAD_DOWN, 0x0002},
        {SDL_CONTROLLER_BUTTON_DPAD_LEFT, 0x0004}, {SDL_CONTROLLER_BUTTON_DPAD_RIGHT, 0x0008},
        {SDL_CONTROLLER_BUTTON_START, 0x0010}, {SDL_CONTROLLER_BUTTON_BACK, 0x0020},
        {SDL_CONTROLLER_BUTTON_LEFTSTICK, 0x0040}, {SDL_CONTROLLER_BUTTON_RIGHTSTICK, 0x0080},
        {SDL_CONTROLLER_BUTTON_LEFTSHOULDER, 0x0100}, {SDL_CONTROLLER_BUTTON_RIGHTSHOULDER, 0x0200},
        /* By position, as other ports do: on the Switch SDL maps by position (a:b1 b:b0 x:b3 y:b2,
         * b0 being the Switch's A), so the bottom button (the Switch's B) is the game's A (jump,
         * confirm) and the right one (the Switch's A) the game's B (back). The game still draws
         * Xbox letters (owner's choice, 2026-11-24: same layout as other ports, prompts as they are). */
        {SDL_CONTROLLER_BUTTON_A, 0x1000}, {SDL_CONTROLLER_BUTTON_B, 0x2000},
        {SDL_CONTROLLER_BUTTON_X, 0x4000}, {SDL_CONTROLLER_BUTTON_Y, 0x8000},
    };
    pad->buttons = 0;
    for (unsigned i = 0; i < sizeof map / sizeof *map; i++)
        if (SDL_GameControllerGetButton(c, (SDL_GameControllerButton)map[i].button)) pad->buttons |= map[i].bit;
    pad->left_trigger = (uint8_t)(SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_TRIGGERLEFT) * 255 / 32767);
    pad->right_trigger = (uint8_t)(SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_TRIGGERRIGHT) * 255 / 32767);
    pad->thumb_lx = SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_LEFTX);
    pad->thumb_ly = pad_flip(SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_LEFTY));
    pad->thumb_rx = SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_RIGHTX);
    pad->thumb_ry = pad_flip(SDL_GameControllerGetAxis(c, SDL_CONTROLLER_AXIS_RIGHTY));
#ifdef __SWITCH__
    /* Raw button polling and SD logging are only needed when diagnosing input mappings. */
    static int trace_pad = -1;
    if (trace_pad < 0) {
        const char *profile = getenv("PSYNX_DRAW_PROFILE");
        trace_pad = profile && *profile == '1';
    }
    if (trace_pad) {
        static int listed;
        static uint32_t last_raw[4] = {0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu};
        if (!listed) {
            listed = 1;
            for (int j = 0; j < SDL_NumJoysticks(); j++)
                fprintf(stderr, "input: joystick %d \"%s\"%s\n", j, SDL_JoystickNameForIndex(j),
                        SDL_IsGameController(j) ? " (game controller)" : "");
        }
        SDL_Joystick *joystick = SDL_GameControllerGetJoystick(c);
        uint32_t raw = 0;
        const int count = joystick ? SDL_JoystickNumButtons(joystick) : 0;
        for (int b = 0; b < count && b < 32; b++)
            if (SDL_JoystickGetButton(joystick, b)) raw |= 1u << b;
        if (raw != last_raw[index]) {
            last_raw[index] = raw;
            fprintf(stderr, "input: pad %u raw buttons %08X -> XInput buttons %04X\n", index, (unsigned)raw, (unsigned)pad->buttons);
        }
    }
#endif
    return 1;
}

void *psych_d9_context_proc(const char *name) {
    return SDL_GL_GetProcAddress(name);
}
