/* IDirectInputDevice8 calls the game makes every frame: Acquire, Unacquire, GetDeviceState,
 * GetDeviceData and Poll, for the system keyboard (object kind 1) and mouse (kind 2).
 *
 * Results were measured on Windows with devices set up as the game's are
 * (tools/windows/capture_dinput_foreground.py, manifests/windows/dinput_foreground_reference.json),
 * and the refusal for a window that is not in the foreground earlier
 * (manifests/windows/phase28_windows_reference.json).
 *
 * The game program's keyboard reads the host window's keys (psych_d9_host_keyboard, which
 * PSYNX_INPUT_SCRIPT can replace for repeatable runs); the harness reports every key up. The
 * game program's mouse delivers the host's motion and buttons as buffered events
 * (psych_d9_host_mouse, or PSYNX_MOUSE_SCRIPT); the harness's reports none.
 *
 * Included only in whole-game builds, after window_message_fixture.h.
 */
#define CPP_DI_OK 0u
#define CPP_DI_NO_EFFECT 1u              /* S_FALSE: already acquired, already released, nothing to poll */
#define CPP_DIERR_NOT_ACQUIRED 0x8007000cu
#define CPP_DIERR_OTHER_APP_HAS_PRIORITY 0x80070005u
#define CPP_DIERR_INVALID_PARAMETER 0x80070057u

static uint8_t cpp_input_acquired[CPP_DI_LIMIT];

#ifdef PSYCH_D3D9_NATIVE
#ifdef SH2_GAME_PROGRAM
static void cpp_register_xinput_controller(void) {
    /* The original startup probe (00402A4E) latches user 0 in this byte. The
     * input update skips all XInput reads until it is set, so a controller
     * recognized later by SDL needs the same registration. */
    const uint32_t registered = 0x782f00u;
    if (process_access(registered, 1, 3) && !MEM8(registered) && psych_d9_host_pad_connected(0))
        MEM8(registered) = 1;
}
#endif

static int cpp_menu_cursor_active(void) {
    if (!psych_d9_host_menu_cursor_enabled()) return 0;

    /* The title brain and its open notebook use the same control handler.
     * Only Journal mode 1 handles mouse input (0x654180). */
    const uint32_t game_global = 0x78bc20u;
    if (!process_access(game_global, 4, 1)) return 0;
    const uint32_t game = MEM32(game_global);
    if (!game || !process_access(game + 0x8c64u, 4, 1)) return 0;
    const uint32_t journal = MEM32(game + 0x8c64u);
    return journal && process_access(journal, 4, 1) && MEM32(journal) == 1u;
}
#endif

/* Returns 1 when the token was one of these device methods and has been answered. */
static int cpp_input_device_call(uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t family = token & 0xffff0000u;
    const unsigned slot = (token & 0xffffu) / 4u;
    if ((family != 0xfd110000u && family != 0xfd120000u) || (token & 3u)) return 0;
    if (slot != 7u && slot != 8u && slot != 9u && slot != 10u && slot != 25u) return 0;
    const uint32_t sp = g_esp;
    const unsigned kind = family == 0xfd120000u ? 2u : 1u;
    const unsigned arity = slot == 9u ? 3u : slot == 10u ? 5u : 1u;
    if (!process_access(sp - 4, 8, 3) || !process_access(sp, 4u * arity, 1)) lock_stop_at(9, site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != kind || MEM32(cpp_di_issued[n].vtable + 4u * slot) != token) lock_stop_at(9, site);
    /* Only a device with its data format and window set, as the game's are by now. */
    if (!cpp_di_issued[n].window || !cpp_di_issued[n].formatted) lock_stop_at(9, site);
    const uint32_t state_bytes = kind == 2u ? 16u : 256u;
    uint32_t result;
    if (slot == 7u) { /* Acquire: both devices are foreground devices */
        if (!cpp_window_visible) {
            result = CPP_DIERR_OTHER_APP_HAS_PRIORITY;
        } else if (cpp_input_acquired[n]) {
            result = CPP_DI_NO_EFFECT;
        } else {
            cpp_input_acquired[n] = 1;
            result = CPP_DI_OK;
        }
    } else if (slot == 8u) { /* Unacquire */
        result = cpp_input_acquired[n] ? CPP_DI_OK : CPP_DI_NO_EFFECT;
        cpp_input_acquired[n] = 0;
    } else if (slot == 9u) { /* GetDeviceState(cbData, lpvData) */
        const uint32_t size = MEM32(sp + 4), data = MEM32(sp + 8);
        if (!cpp_input_acquired[n]) {
            result = CPP_DIERR_NOT_ACQUIRED;
        } else if (size != state_bytes) {
            result = CPP_DIERR_INVALID_PARAMETER;
        } else {
            if (!process_access(data, state_bytes, 3)) lock_stop_at(9, site);
            memset((void *)XBOX_PTR(data), 0, state_bytes);
#ifdef PSYCH_D3D9_NATIVE
            /* The keyboard from the graphics host's window (or its input script). */
            if (kind == 1u) {
#ifdef SH2_GAME_PROGRAM
                cpp_register_xinput_controller();
#endif
                psych_d9_host_keyboard((uint8_t *)XBOX_PTR(data));
            }
#endif
            result = CPP_DI_OK;
        }
    } else if (slot == 10u) { /* GetDeviceData(cbObjectData, rgdod, pdwInOut, dwFlags): no events */
        const uint32_t count = MEM32(sp + 12);
        /* Measured only for a buffered device read without flags. */
        if (!cpp_di_issued[n].buffer_size || MEM32(sp + 4) != 20u || MEM32(sp + 16) || !process_access(count, 4, 3))
            lock_stop_at(9, site);
        if (!cpp_input_acquired[n]) {
            result = CPP_DIERR_NOT_ACQUIRED; /* and the count is left as it was */
        } else {
            uint32_t given = 0;
#ifdef PSYCH_D3D9_NATIVE
            /* The mouse's buffered events from the host (psych_d9_host_mouse), in the
             * DIDEVICEOBJECTDATA layout: offset, data, time stamp (the GetTickCount clock),
             * sequence number, application data 0. */
            const uint32_t wanted = MEM32(count), data = MEM32(sp + 8);
            if (kind == 2u && wanted && data) {
                static uint32_t events[64][2], sequence;
                const uint32_t capacity = wanted < 64u ? wanted : 64u;
                if (!process_access(data, 20u * capacity, 3)) lock_stop_at(9, site);
                given = psych_d9_host_mouse(events, capacity, cpp_menu_cursor_active());
                uint32_t stamp = 0;
#ifdef SH2_GUEST_TIMING
                if (given && timing_valid()) {
                    const uint32_t base = PROCESS_CRT + 0x300;
                    int ok = 1;
                    const uint64_t t = timing_sample(timing_index ? timing_index - 1u : 0u, &ok);
                    const uint64_t epoch = MEM32(base + 16) | ((uint64_t)MEM32(base + 20) << 32);
                    if (ok) stamp = (uint32_t)((uint64_t)((__uint128_t)epoch * 1000u / MEM32(base + 4)) + t / 1000000u);
                }
#endif
                for (uint32_t i = 0; i < given; i++) {
                    const uint32_t row = data + 20u * i;
                    MEM32(row) = events[i][0];
                    MEM32(row + 4) = events[i][1];
                    MEM32(row + 8) = stamp;
                    MEM32(row + 12) = ++sequence;
                    MEM32(row + 16) = 0;
                }
            }
#endif
            MEM32(count) = given;
            result = CPP_DI_OK;
        }
    } else { /* Poll */
        result = cpp_input_acquired[n] ? CPP_DI_NO_EFFECT : CPP_DIERR_NOT_ACQUIRED;
    }
    cpp_di_return(ret, token, arity, result);
    return 1;
}
