/* Window messages for the game's one window: showing it, painting it and the message pump.
 *
 * USER32 functions answered here: ShowWindow, UpdateWindow, ValidateRect, PeekMessageA,
 * TranslateMessage, DispatchMessageA, PostQuitMessage, GetForegroundWindow, SetCursor,
 * LoadCursorA, and DefWindowProcA for the messages
 * sent from here.
 *
 * What Windows sends was measured with a window created like the game's
 * (tools/windows/capture_windows_show.py, manifests/windows/user32_show_window_reference.json).
 * The game's window procedure passes all of these to DefWindowProcA except WM_ACTIVATE and
 * WM_PAINT, so each message carries the result DefWindowProcA gave in the measurement.
 *
 * Differences from the measurement, on purpose:
 *   - Values that are handles or ids on Windows are fixed here: the device context of
 *     WM_ERASEBKGND, the thread id of WM_ACTIVATEAPP (the game thread's), and hwndInsertAfter
 *     in the WINDOWPOS structures (0; it was another window's handle).
 *   - Messages only a modern Windows desktop adds (WM_GETICON, WM_DWMNCRENDERINGCHANGED,
 *     registered shell messages, messages for other windows) are not sent or queued.
 *
 * Key messages (game program only, CPP_KEY_MESSAGES): when the queue is empty, PeekMessageA
 * compares the host keyboard (psych_d9_host_keyboard, DirectInput scan codes, the same state
 * DirectInput reads) with the last state it saw and queues WM_KEYDOWN/WM_KEYUP for each change,
 * in scan-code order: wParam the virtual key (user32_mapvirtualkey_table.h, map type 1, and the
 * extended keys below), lParam repeat 1, scan code, extended bit, previous state and transition
 * as Windows sets them. Holding a key does not repeat. TranslateMessage turns a WM_KEYDOWN that
 * has a character on the US layout into WM_CHAR at the front of the queue (letters, digits,
 * punctuation with and without Shift, Space, Enter, Backspace, Tab, Escape). The game's window
 * procedure keeps WM_CHAR (the text entry of the profile name, 0x465E99) and passes key messages
 * to DefWindowProcA, which answers 0 for them. Not delivered as messages: Alt and F10 (they
 * would be WM_SYSKEYDOWN and start the window's menu loop) and keys with Ctrl held.
 *
 * Not implemented, and stops the run: other show commands, hiding, mouse messages from the
 * host window, message filters, and DefWindowProcA for a message not sent from here.
 *
 * Included only in whole-game builds, after window_fixture.h.
 */
#define CPP_GAME_WINDOW 0x10001u
#if defined(PSYCH_D3D9_NATIVE) && defined(CPP_KEYBOARD_LAYOUT) && defined(CPP_IMPORT_MAPVIRTUALKEYEXA)
#define CPP_KEY_MESSAGES 1 /* the game program, with the measured key table */
#endif
#define CPP_ERASE_DEVICE_CONTEXT 0x0f0a0100u
#define WM_PAINT_MESSAGE 0x000fu
#define WM_QUIT_MESSAGE 0x0012u

#ifdef CPP_IMPORT_SHOWWINDOW
#define MESSAGE_SHOWWINDOW CPP_IMPORT_SHOWWINDOW
#else
#define MESSAGE_SHOWWINDOW 0u
#endif
#ifdef CPP_IMPORT_UPDATEWINDOW
#define MESSAGE_UPDATEWINDOW CPP_IMPORT_UPDATEWINDOW
#else
#define MESSAGE_UPDATEWINDOW 0u
#endif
#ifdef CPP_IMPORT_VALIDATERECT
#define MESSAGE_VALIDATERECT CPP_IMPORT_VALIDATERECT
#else
#define MESSAGE_VALIDATERECT 0u
#endif
#ifdef CPP_IMPORT_PEEKMESSAGEA
#define MESSAGE_PEEKMESSAGEA CPP_IMPORT_PEEKMESSAGEA
#else
#define MESSAGE_PEEKMESSAGEA 0u
#endif
#ifdef CPP_IMPORT_TRANSLATEMESSAGE
#define MESSAGE_TRANSLATEMESSAGE CPP_IMPORT_TRANSLATEMESSAGE
#else
#define MESSAGE_TRANSLATEMESSAGE 0u
#endif
#ifdef CPP_IMPORT_DISPATCHMESSAGEA
#define MESSAGE_DISPATCHMESSAGEA CPP_IMPORT_DISPATCHMESSAGEA
#else
#define MESSAGE_DISPATCHMESSAGEA 0u
#endif
#ifdef CPP_IMPORT_POSTQUITMESSAGE
#define MESSAGE_POSTQUITMESSAGE CPP_IMPORT_POSTQUITMESSAGE
#else
#define MESSAGE_POSTQUITMESSAGE 0u
#endif

#ifdef CPP_IMPORT_GETFOREGROUNDWINDOW
#define MESSAGE_GETFOREGROUNDWINDOW CPP_IMPORT_GETFOREGROUNDWINDOW
#else
#define MESSAGE_GETFOREGROUNDWINDOW 0u
#endif
#ifdef CPP_IMPORT_SETCURSOR
#define MESSAGE_SETCURSOR CPP_IMPORT_SETCURSOR
#else
#define MESSAGE_SETCURSOR 0u
#endif
#ifdef CPP_IMPORT_LOADCURSORA
#define MESSAGE_LOADCURSORA CPP_IMPORT_LOADCURSORA
#else
#define MESSAGE_LOADCURSORA 0u
#endif
/* The system arrow cursor: an opaque handle, the same every time it is loaded. */
#define CPP_CURSOR_ARROW 0x00010003u

/* The cursor SetCursor last chose. The arrow at first; what Windows has there before the
 * game's first call depends on the desktop and was not measured. The game ignores the
 * value SetCursor returns. The host pointer is not hidden or shown yet. */
static uint32_t cpp_cursor = CPP_CURSOR_ARROW;

static int cpp_window_visible;
static int cpp_window_paint_pending; /* the window has an area Windows wants painted */
static int cpp_quit_posted;
static uint32_t cpp_quit_code;
static uint32_t cpp_window_positions; /* guest memory for three WINDOWPOS structures */

/* Key messages waiting in the queue: message, wParam, lParam. */
#define CPP_KEY_QUEUE 64u
static uint32_t cpp_key_queue[CPP_KEY_QUEUE][3];
static unsigned cpp_key_count;
static uint8_t cpp_key_seen[256]; /* the host keyboard as PeekMessageA last saw it */

static void cpp_key_push(int front, uint32_t message, uint32_t wparam, uint32_t lparam) {
    if (cpp_key_count == CPP_KEY_QUEUE) lock_stop_at(8, process_crt_target);
    if (front) {
        memmove(cpp_key_queue[1], cpp_key_queue[0], cpp_key_count * sizeof *cpp_key_queue);
    }
    uint32_t *slot = cpp_key_queue[front ? 0 : cpp_key_count];
    slot[0] = message; slot[1] = wparam; slot[2] = lparam;
    cpp_key_count++;
}

#ifdef CPP_KEY_MESSAGES
/* Virtual key of a DirectInput scan code; 0 when the key sends no message. */
static uint32_t cpp_key_virtual(unsigned dik) {
    static const uint8_t extended[][2] = {
        {0x9C, 0x0D}, {0x9D, 0x11}, {0xB5, 0x6F}, {0xC7, 0x24}, {0xC8, 0x26}, {0xC9, 0x21}, {0xCB, 0x25},
        {0xCD, 0x27}, {0xCF, 0x23}, {0xD0, 0x28}, {0xD1, 0x22}, {0xD2, 0x2D}, {0xD3, 0x2E},
    };
    if (dik == 0x38u || dik == 0xB8u || dik == 0x44u) return 0; /* Alt, right Alt, F10 */
    if (dik >= 0x80u) {
        for (unsigned i = 0; i < sizeof extended / sizeof *extended; i++) if (extended[i][0] == dik) return extended[i][1];
        return 0;
    }
    return user32_mapvirtualkey_us[1][dik];
}

/* Queues the host keyboard's changes since the last look. */
static void cpp_key_poll(void) {
    uint8_t now[256];
    psych_d9_host_keyboard(now);
    const int control = (now[0x1D] | now[0x9D]) & 0x80;
    for (unsigned dik = 1; dik < 256; dik++) {
        const int down = now[dik] & 0x80, was = cpp_key_seen[dik] & 0x80;
        if (down == was) continue;
        cpp_key_seen[dik] = now[dik];
        const uint32_t vk = cpp_key_virtual(dik);
        if (!vk || (control && vk != 0x11u)) continue;
        const uint32_t lparam = 1u | (dik & 0x7Fu) << 16 | (dik & 0x80u ? 1u << 24 : 0u) | (down ? 0u : 3u << 30);
        cpp_key_push(0, down ? 0x100u : 0x101u, vk, lparam);
    }
}

/* The character a key gives on the US layout, 0 for none. */
static uint32_t cpp_key_character(uint32_t vk) {
    static const char shifted[] = "1!2@3#4$5%6^7&8*9(0)-_=+[{]}\\|;:'\"`~,<.>/?";
    const int shift = (cpp_key_seen[0x2A] | cpp_key_seen[0x36]) & 0x80;
    if (vk == 0x0Du || vk == 0x08u || vk == 0x09u || vk == 0x1Bu || vk == 0x20u) return vk;
    if (vk >= 'A' && vk <= 'Z') return shift ? vk : vk + 32u;
    const uint32_t plain = vk < 256u ? user32_mapvirtualkey_us[2][vk] & 0x7FFFu : 0u;
    if (!plain || plain < 0x20u || plain > 0x7Eu || (vk >= 0x60u && vk <= 0x6Fu)) return 0;
    if (!shift) return plain;
    for (unsigned i = 0; shifted[i]; i += 2) if ((uint32_t)(unsigned char)shifted[i] == plain) return (unsigned char)shifted[i + 1];
    return 0;
}
#endif

/* The message being delivered to the window procedure, for DefWindowProcA. */
static unsigned cpp_message_depth;
static uint32_t cpp_message_sent[3];
static uint32_t cpp_message_default_result;

/* Calls the game's window procedure with one message and returns its result.
 * `default_result` is what DefWindowProcA answers if the procedure passes the message on. */
static uint32_t cpp_send_window_message(uint32_t message, uint32_t wparam, uint32_t lparam, uint32_t default_result) {
    const uint32_t outer_token = process_crt_target;
    const uint32_t sp = g_esp, bp = g_ebp, seh = g_seh_ebp, bx = g_ebx, si = g_esi, di = g_edi;
    const uint32_t fs = g_fs_base, head = MEM32(fs);
    const int df = g_df, top = g_fp_top;
    const uint16_t control = g_fp_control_word;
    if (cpp_message_depth || !process_access(sp - 20, 20, 3)) lock_stop_at(8, process_crt_target);
    uint32_t arguments[] = {CPP_GAME_WINDOW, message, wparam, lparam};
    cpp_message_sent[0] = message;
    cpp_message_sent[1] = wparam;
    cpp_message_sent[2] = lparam;
    cpp_message_default_result = default_result;
    cpp_message_depth = 1;
    g_eax = CPP_WINDOW_PROC;
    const uint32_t result = guest_call(CPP_WINDOW_PROC, 4, arguments, 1);
    cpp_message_depth = 0;
    process_crt_target = outer_token;
    /* A stdcall procedure returns with the stack and the saved registers as they were. */
    if (g_esp != sp || g_ebx != bx || g_esi != si || g_edi != di || g_fs_base != fs || MEM32(fs) != head ||
        g_df != df || g_fp_top != top || g_fp_control_word != control)
        exit(97);
    g_ebp = bp;
    g_seh_ebp = seh;
    return result;
}

/* DefWindowProcA called by the window procedure for the message it was just sent. */
static uint32_t cpp_message_default(uint32_t hwnd, uint32_t message, uint32_t wparam, uint32_t lparam) {
    if (hwnd != CPP_GAME_WINDOW || message != cpp_message_sent[0] || wparam != cpp_message_sent[1] ||
        lparam != cpp_message_sent[2])
        lock_stop_at(8, process_crt_target);
    if (message == WM_PAINT_MESSAGE) cpp_window_paint_pending = 0; /* the default paint validates the window */
    return cpp_message_default_result;
}

static uint32_t cpp_window_position(unsigned index, uint32_t cx, uint32_t cy, uint32_t flags) {
    if (!cpp_window_positions) cpp_window_positions = galloc(3u * 28u);
    if (!cpp_window_positions) lock_stop_at(8, process_crt_target);
    const uint32_t address = cpp_window_positions + 28u * index;
    const uint32_t fields[7] = {CPP_GAME_WINDOW, 0u, 0u, 0u, cx, cy, flags};
    memcpy((void *)XBOX_PTR(address), fields, sizeof fields);
    return address;
}

/* ShowWindow(hwnd, nCmdShow) with SW_SHOWDEFAULT (10), which is SW_SHOWNORMAL for a program
 * started the usual way. Returns whether the window was visible before. */
static uint32_t cpp_show_window(uint32_t hwnd, uint32_t command) {
    if (hwnd != CPP_GAME_WINDOW || command != 10u || !cpp_window_wire[1] || MEM32(g_fs_base + 0x24) != cpp_window_wire[6])
        lock_stop_at(8, process_crt_target);
    if (cpp_window_visible) return 24u; /* measured: no messages, and this value */
    const uint32_t thread = MEM32(g_fs_base + 0x24);
    cpp_send_window_message(0x0018u, 1u, 0u, 0u);                                    /* WM_SHOWWINDOW */
    cpp_send_window_message(0x0046u, 0u, cpp_window_position(0, 0u, 0u, 0x43u), 0u); /* WM_WINDOWPOSCHANGING */
    cpp_send_window_message(0x0046u, 0u, cpp_window_position(1, 0u, 0u, 0x03u), 0u);
    cpp_send_window_message(0x001cu, 1u, thread, 0u);                                /* WM_ACTIVATEAPP */
    cpp_send_window_message(0x0086u, 1u, 0u, 1u);                                    /* WM_NCACTIVATE */
    cpp_send_window_message(0x0282u, 2u, 0u, 0u);                                    /* WM_IME_NOTIFY */
    cpp_send_window_message(0x0281u, 1u, 0xc000000fu, 0u);                           /* WM_IME_SETCONTEXT */
    cpp_send_window_message(0x0007u, 0u, 0u, 0u);                                    /* WM_SETFOCUS */
    cpp_send_window_message(0x0006u, 1u, 0u, 0u);                                    /* WM_ACTIVATE, WA_ACTIVE */
    cpp_send_window_message(0x0085u, 1u, 0u, 0u);                                    /* WM_NCPAINT */
    cpp_send_window_message(0x0014u, CPP_ERASE_DEVICE_CONTEXT, 0u, 0u);              /* WM_ERASEBKGND */
    cpp_send_window_message(0x0047u, 0u, cpp_window_position(2, 640u, 480u, 0x10001843u), 0u); /* WM_WINDOWPOSCHANGED */
    cpp_send_window_message(0x0005u, 0u, 624u | (441u << 16), 0u);                   /* WM_SIZE: client 624x441 */
    cpp_send_window_message(0x0003u, 0u, 8u | (31u << 16), 0u);                      /* WM_MOVE: client origin 8,31 */
    cpp_window_visible = 1;
    cpp_window_paint_pending = 1;
    return 0;
}

/* UpdateWindow(hwnd): sends WM_PAINT at once when the window has something to paint. */
static uint32_t cpp_update_window(uint32_t hwnd) {
    if (hwnd != CPP_GAME_WINDOW || !cpp_window_wire[1]) lock_stop_at(8, process_crt_target);
    if (cpp_window_visible && cpp_window_paint_pending) cpp_send_window_message(WM_PAINT_MESSAGE, 0u, 0u, 0u);
    return 1;
}

/* PeekMessageA(lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg), without filters.
 * The queue holds only WM_QUIT; WM_PAINT is made up while the window needs painting, as
 * Windows does when nothing else is waiting. */
static uint32_t cpp_peek_message(uint32_t sp) {
    const uint32_t message = MEM32(sp + 4), hwnd = MEM32(sp + 8), remove = MEM32(sp + 20);
    if (!process_access(message, 28, 3) || (hwnd && hwnd != CPP_GAME_WINDOW) || MEM32(sp + 12) || MEM32(sp + 16) || remove > 1u)
        lock_stop_at(8, process_crt_target);
    uint32_t fields[7] = {0u, 0u, 0u, 0u, 0u, 0u, 0u}; /* hwnd, message, wParam, lParam, time, pt.x, pt.y */
#ifdef CPP_KEY_MESSAGES
    if (!cpp_quit_posted && !cpp_key_count && cpp_window_visible) cpp_key_poll();
#endif
    if (cpp_quit_posted) {
        fields[1] = WM_QUIT_MESSAGE;
        fields[2] = cpp_quit_code;
        if (remove) cpp_quit_posted = 0;
    } else if (cpp_key_count) {
        fields[0] = CPP_GAME_WINDOW;
        memcpy(fields + 1, cpp_key_queue[0], 3 * sizeof *fields);
        if (remove) memmove(cpp_key_queue[0], cpp_key_queue[1], --cpp_key_count * sizeof *cpp_key_queue);
    } else if (cpp_window_visible && cpp_window_paint_pending) {
        fields[0] = CPP_GAME_WINDOW;
        fields[1] = WM_PAINT_MESSAGE;
    } else {
        return 0;
    }
    memcpy((void *)XBOX_PTR(message), fields, sizeof fields);
    return 1;
}

/* DispatchMessageA(lpMsg): to the window procedure. WM_PAINT, key messages and WM_QUIT come out of the queue. */
static uint32_t cpp_dispatch_message(uint32_t message) {
    if (!process_access(message, 28, 1)) lock_stop_at(8, process_crt_target);
    /* A message for no window (WM_QUIT, which the game's loop dispatches before testing for
     * it) reaches no window procedure. */
    if (!MEM32(message) && MEM32(message + 4) == WM_QUIT_MESSAGE) return 0;
    const uint32_t kind = MEM32(message + 4);
    if (MEM32(message) == CPP_GAME_WINDOW && (kind == 0x100u || kind == 0x101u || kind == 0x102u))
        return cpp_send_window_message(kind, MEM32(message + 8), MEM32(message + 12), 0u); /* DefWindowProcA: 0 */
    if (MEM32(message) != CPP_GAME_WINDOW || kind != WM_PAINT_MESSAGE) lock_stop_at(8, process_crt_target);
    return cpp_send_window_message(WM_PAINT_MESSAGE, MEM32(message + 8), MEM32(message + 12), 0u);
}

/* Nonzero when the token is a USER32 import answered here. */
static int cpp_message_token(uint32_t token) {
    if (!token) return 0;
    return token == MESSAGE_SHOWWINDOW || token == MESSAGE_UPDATEWINDOW || token == MESSAGE_VALIDATERECT ||
           token == MESSAGE_PEEKMESSAGEA || token == MESSAGE_TRANSLATEMESSAGE || token == MESSAGE_DISPATCHMESSAGEA ||
           token == MESSAGE_POSTQUITMESSAGE || token == MESSAGE_GETFOREGROUNDWINDOW || token == MESSAGE_SETCURSOR ||
           token == MESSAGE_LOADCURSORA;
}

/* Stack arguments of each (all are stdcall). */
static unsigned cpp_message_arguments(uint32_t token) {
    if (token == MESSAGE_PEEKMESSAGEA) return 5;
    if (token == MESSAGE_GETFOREGROUNDWINDOW) return 0;
    if (token == MESSAGE_SHOWWINDOW || token == MESSAGE_VALIDATERECT || token == MESSAGE_LOADCURSORA) return 2;
    return 1;
}

static uint32_t cpp_message_call(uint32_t sp, uint32_t token) {
    /* GetForegroundWindow(): the game's window once it is shown (it was the foreground
     * window after ShowWindow in the measurement). Whether the host window really has the
     * focus is not consulted; nothing takes the foreground away yet. */
    if (token == MESSAGE_GETFOREGROUNDWINDOW) return cpp_window_visible ? CPP_GAME_WINDOW : 0u;
    if (!process_access(sp + 4, 4u * cpp_message_arguments(token), 1)) lock_stop_at(8, token);
    const uint32_t a = MEM32(sp + 4);
    if (token == MESSAGE_SHOWWINDOW) return cpp_show_window(a, MEM32(sp + 8));
    if (token == MESSAGE_LOADCURSORA) {
        /* LoadCursorA(NULL, IDC_ARROW): the system arrow. Other cursors are not answered. */
        if (a || MEM32(sp + 8) != 32512u) lock_stop_at(8, token);
        return CPP_CURSOR_ARROW;
    }
    if (token == MESSAGE_SETCURSOR) {
        /* SetCursor(hCursor): NULL removes the cursor. Returns the previous one. */
        if (a && a != CPP_CURSOR_ARROW) lock_stop_at(8, token);
        const uint32_t previous = cpp_cursor;
        cpp_cursor = a;
        return previous;
    }
    if (token == MESSAGE_UPDATEWINDOW) return cpp_update_window(a);
    if (token == MESSAGE_VALIDATERECT) {
        /* ValidateRect(hwnd, NULL): the whole window is painted. */
        if (a != CPP_GAME_WINDOW || MEM32(sp + 8)) lock_stop_at(8, token);
        cpp_window_paint_pending = 0;
        return 1;
    }
    if (token == MESSAGE_PEEKMESSAGEA) return cpp_peek_message(sp);
    if (token == MESSAGE_TRANSLATEMESSAGE) {
        /* Only key messages are translated: a WM_KEYDOWN with a character posts WM_CHAR. */
        if (!process_access(a, 28, 1)) lock_stop_at(8, token);
        const uint32_t message = MEM32(a + 4);
        if (message == 0x104u || message == 0x105u) lock_stop_at(8, token);
#ifdef CPP_KEY_MESSAGES
        if (message == 0x100u) {
            const uint32_t character = cpp_key_character(MEM32(a + 8));
            if (character) cpp_key_push(1, 0x102u, character, MEM32(a + 12));
        }
#else
        if (message == 0x100u || message == 0x101u) lock_stop_at(8, token);
#endif
        return message == 0x100u || message == 0x101u;
    }
    if (token == MESSAGE_DISPATCHMESSAGEA) return cpp_dispatch_message(a);
    /* PostQuitMessage(nExitCode) returns nothing. */
    cpp_quit_posted = 1;
    cpp_quit_code = a;
    return g_eax;
}
