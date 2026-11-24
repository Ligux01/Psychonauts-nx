/* Logging d3d9.dll for the M3 graphics reference (roadmap M3 step 4).
 *
 * Placed beside a copy of the unmodified Psychonauts.exe in a build folder, it is loaded in
 * place of the system d3d9.dll. It loads the real one from the system directory, forwards
 * Direct3DCreate9, and records:
 *
 *   - every IDirect3DDevice9 method call before it runs: slot, return address, object and
 *     the arguments, plus the data some arguments point at (rectangles, matrices, viewport,
 *     shader constants, declarations, shader tokens, user-pointer vertices);
 *   - the game's Bink calls (through its import slots), with BINK.FrameNum after each;
 *   - at each Present, before it runs, a copy of the back buffer for chosen presents.
 *
 * Every IDirect3D9 method call is recorded as well.
 *
 * Changes to what the game sees:
 *   - CreateDevice and Reset run windowed (refresh rate 0) so the run does not switch the
 *     display mode; the game's own parameters are logged and written back after the call.
 *   - With PSYNX_D3D9_PROFILE (a file: 1100-byte adapter identifier, 304-byte caps, 16-byte
 *     display mode), the adapter queries get the port's answers instead of this machine's:
 *     GetAdapterIdentifier, GetAdapterModeCount (1), EnumAdapterModes, GetDeviceCaps (on the
 *     Direct3D object and the device) and CheckDeviceMultiSampleType (not available beyond
 *     none). The game then makes the same choices as in the port (display mode,
 *     multisampling, shader paths), and the reference shows how the real Direct3D draws them.
 * Everything else is passed through unchanged.
 *
 * Settings (environment): PSYNX_D3D9_LOG_DIR (Windows path of the output folder),
 * PSYNX_D3D9_FIRST (capture every one of the first N presents), PSYNX_D3D9_MOVIE_FRAMES
 * (capture the first present after each of the first N movie frames copied),
 * PSYNX_D3D9_STOP_PRESENTS (end the process after N presents), PSYNX_D3D9_EVERY (also capture
 * every Nth present), PSYNX_D3D9_KEYS ("PRESENT:SCAN[:COUNT],...": press the key with
 * DirectInput scan code SCAN, as the port's PSYNX_INPUT_SCRIPT names keys, at that present and
 * release it COUNT presents later, default 3).
 *
 * Key presses are synthesised with SendInput, which reaches whatever window has the focus: a
 * press or release is sent only while the game's device window is the foreground window, and
 * otherwise skipped. Each one is recorded (REC_KEY: present, scan code, down, sent).
 *
 * Build: tools/windows/capture_d3d9_reference.py. Freestanding: no C library.
 */
#include <windows.h>

#define SLOTS 119
#define EXPORT __declspec(dllexport)

/* Record kinds (first word, low 16 bits); argument count in bits 16-23. */
enum { REC_DEVICE = 0x0000, REC_D3D = 0x4000, REC_BINK = 0x1000, REC_FRAME = 0x2000, REC_CREATE = 0x3000, REC_RESET = 0x3001,
       REC_PRESENT_DONE = 0x3002, REC_DEVICE_RESULT = 0x3003, REC_KEY = 0x3004, REC_END = 0x3fff };
enum { BINK_OPEN = 1, BINK_CLOSE, BINK_DO_FRAME, BINK_NEXT_FRAME, BINK_WAIT, BINK_COPY, BINK_SET_SOUND_TRACK,
       BINK_GET_TRACK_ID, BINK_SET_VOLUME, BINK_SET_SOUND_SYSTEM, BINK_OPEN_DIRECT_SOUND };

static const unsigned char argument_count[SLOTS] = {
    2, 0, 0, 0, 0, 0, 1, 1, 2, 1, 3, 3, 1, 2, 2, 0, 1, 4, 4, 2,   /* 0-19 */
    1, 3, 2, 8, 9, 7, 6, 6, 8, 8, 4, 2, 2, 2, 5, 3, 6, 2, 2, 1,   /* 20-39 */
    1, 0, 0, 6, 2, 2, 2, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2,   /* 40-59 */
    0, 1, 1, 1, 2, 2, 3, 3, 3, 3, 1, 2, 2, 1, 1, 1, 1, 1, 0, 1,   /* 60-79 */
    0, 3, 6, 4, 8, 6, 2, 1, 1, 1, 1, 2, 1, 1, 3, 3, 3, 3, 3, 3,   /* 80-99 */
    4, 4, 2, 2, 1, 1, 2, 1, 1, 3, 3, 3, 3, 3, 3, 3, 3, 1, 2,      /* 100-118 */
};

#define D3D_SLOTS 17
static const unsigned char d3d_argument_count[D3D_SLOTS] = {2, 0, 0, 1, 0, 3, 2, 4, 2, 5, 6, 6, 5, 4, 3, 1, 6};

typedef void *(WINAPI *create9_fn)(UINT);
typedef HRESULT(WINAPI *create_device_fn)(void *, UINT, DWORD, HWND, DWORD, DWORD *, void **);
typedef HRESULT(WINAPI *present_fn)(void *, const RECT *, const RECT *, HWND, const void *);
typedef HRESULT(WINAPI *reset_fn)(void *, DWORD *);
typedef HRESULT(WINAPI *get_back_buffer_fn)(void *, UINT, UINT, DWORD, void **);
typedef HRESULT(WINAPI *offscreen_fn)(void *, UINT, UINT, DWORD, DWORD, void **, HANDLE *);
typedef HRESULT(WINAPI *two_fn)(void *, void *, void *);
typedef HRESULT(WINAPI *get_desc_fn)(void *, DWORD *);
typedef HRESULT(WINAPI *lock_fn)(void *, int *, const RECT *, DWORD);
typedef HRESULT(WINAPI *one_fn)(void *);

void *originals[SLOTS];            /* read by the thunks */
void *d3d_originals[D3D_SLOTS];
extern unsigned char thunks[];     /* SLOTS thunks of 10 bytes each */
extern unsigned char d3d_thunks[];
static int use_profile;
static unsigned char profile[1100 + 304 + 16];
static create_device_fn real_create_device;
static CRITICAL_SECTION lock;
static HANDLE log_file = INVALID_HANDLE_VALUE;
static unsigned char buffer[1 << 20];
static unsigned used;
static char folder[512];
static unsigned folder_length;
static unsigned presents, copies, captured, first_all, movie_frames, stop_presents, capture_every;
static HWND game_window;
static struct { unsigned present, scan, count; } keys[32];
static unsigned key_count;
typedef UINT(WINAPI *send_input_fn)(UINT, INPUT *, int);
typedef HWND(WINAPI *foreground_fn)(void);
static send_input_fn send_input;
static foreground_fn foreground;
static unsigned capture_next;     /* set by a Bink copy: capture the next present */
static unsigned last_frame_num;
static int stopping;

void *memcpy(void *to, const void *from, unsigned n) {
    unsigned char *t = to; const unsigned char *f = from;
    while (n--) *t++ = *f++;
    return to;
}
void *memset(void *to, int value, unsigned n) {
    unsigned char *t = to;
    while (n--) *t++ = (unsigned char)value;
    return to;
}

static void flush(void) {
    DWORD written;
    if (used && log_file != INVALID_HANDLE_VALUE)
        WriteFile(log_file, buffer, used, &written, NULL);
    used = 0;
}

static void put(const void *data, unsigned size) {
    const unsigned char *bytes = data;
    while (size) {
        unsigned room = sizeof buffer - used, part = size < room ? size : room;
        memcpy(buffer + used, bytes, part);
        used += part; bytes += part; size -= part;
        if (used == sizeof buffer) flush();
    }
}

static void put32(DWORD value) { put(&value, 4); }

static void put_blob(const void *data, unsigned size) {
    if (!data) size = 0;
    put32(size);
    if (size) put(data, size);
}

static unsigned setting(const char *name, unsigned fallback) {
    char text[32];
    DWORD n = GetEnvironmentVariableA(name, text, sizeof text);
    if (!n || n >= sizeof text) return fallback;
    unsigned value = 0;
    for (DWORD i = 0; i < n; ++i) {
        if (text[i] < '0' || text[i] > '9') return fallback;
        value = value * 10 + (unsigned)(text[i] - '0');
    }
    return value;
}

static HANDLE create_in_folder(const char *name) {
    char path[600];
    unsigned n = folder_length, i = 0;
    memcpy(path, folder, n);
    path[n++] = '\\';
    while (name[i] && n < sizeof path - 1) path[n++] = name[i++];
    path[n] = 0;
    return CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void open_log(void) {
    DWORD n = GetEnvironmentVariableA("PSYNX_D3D9_LOG_DIR", folder, sizeof folder);
    if (!n || n >= sizeof folder) ExitProcess(0xD3D9001);
    folder_length = n;
    log_file = create_in_folder("calls.bin");
    if (log_file == INVALID_HANDLE_VALUE) ExitProcess(0xD3D9002);
    first_all = setting("PSYNX_D3D9_FIRST", 4);
    movie_frames = setting("PSYNX_D3D9_MOVIE_FRAMES", 0);
    stop_presents = setting("PSYNX_D3D9_STOP_PRESENTS", 2000);
    capture_every = setting("PSYNX_D3D9_EVERY", 0);
    char script[512];
    n = GetEnvironmentVariableA("PSYNX_D3D9_KEYS", script, sizeof script);
    if (n && n < sizeof script) {
        unsigned field = 0, value = 0, have = 0;
        for (DWORD i = 0; i <= n; ++i) {
            const char c = i < n ? script[i] : ',';
            if (c >= '0' && c <= '9') { value = value * 10 + (unsigned)(c - '0'); have = 1; continue; }
            if (c != ':' && c != ',') ExitProcess(0xD3D9006);
            if (!have || key_count == 32) ExitProcess(0xD3D9006);
            if (field == 0) { keys[key_count].present = value; keys[key_count].count = 3; }
            else if (field == 1) keys[key_count].scan = value;
            else keys[key_count].count = value;
            value = have = 0;
            if (c == ':') { if (++field > 2) ExitProcess(0xD3D9006); continue; }
            if (field < 1 || keys[key_count].scan > 255) ExitProcess(0xD3D9006);
            ++key_count; field = 0;
        }
        HMODULE user32 = LoadLibraryA("user32.dll");
        send_input = user32 ? (send_input_fn)GetProcAddress(user32, "SendInput") : NULL;
        foreground = user32 ? (foreground_fn)GetProcAddress(user32, "GetForegroundWindow") : NULL;
        if (!send_input || !foreground) ExitProcess(0xD3D9007);
    }
    char path[512];
    n = GetEnvironmentVariableA("PSYNX_D3D9_PROFILE", path, sizeof path);
    if (n && n < sizeof path) {
        HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        DWORD got = 0;
        if (file == INVALID_HANDLE_VALUE || !ReadFile(file, profile, sizeof profile, &got, NULL) || got != sizeof profile)
            ExitProcess(0xD3D9005);
        CloseHandle(file);
        use_profile = 1;
    }
    put32(0x39443350); /* "P3D9" */
    put32(2);          /* format version */
    put32((DWORD)use_profile);
}

static unsigned long long now(void) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (unsigned long long)t.QuadPart;
}

/* Length of a shader token stream including its end token. */
static unsigned shader_bytes(const DWORD *tokens) {
    unsigned n = 0;
    if (!tokens) return 0;
    while (tokens[n] != 0x0000FFFFu && n < (1u << 20)) ++n;
    return 4 * (n + 1);
}

static unsigned declaration_bytes(const unsigned short *elements) {
    unsigned n = 0;
    if (!elements) return 0;
    while (elements[4 * n] != 0xFF && n < 64) ++n;
    return 8 * (n + 1);
}

static unsigned up_vertices(DWORD type, DWORD count) {
    switch (type) {
    case 1: return count;          /* point list */
    case 2: return 2 * count;      /* line list */
    case 3: return count + 1;      /* line strip */
    case 4: return 3 * count;      /* triangle list */
    case 5: case 6: return count + 2; /* strip, fan */
    }
    return 0;
}

/* Called by every device thunk before the real method: f[0] slot, f[1] return address,
 * f[2] the device, f[3..] the arguments. */
void log_call(const DWORD *f) {
    const DWORD slot = f[0];
    const DWORD *a = f + 3;
    const unsigned n = argument_count[slot];
    EnterCriticalSection(&lock);
    if (!stopping) {
        put32(REC_DEVICE | slot | (n << 16));
        put32(f[1]);
        put32(f[2]);
        put(a, 4 * n);
        switch (slot) {
        case 43: put_blob((const void *)a[1], a[1] ? 16 * a[0] : 0); break;            /* Clear */
        case 44: put_blob((const void *)a[1], 64); break;                               /* SetTransform */
        case 47: put_blob((const void *)a[0], 24); break;                               /* SetViewport */
        case 75: put_blob((const void *)a[0], 16); break;                               /* SetScissorRect */
        case 94: case 96: case 109: case 111: put_blob((const void *)a[1], 16 * a[2]); break;
        case 98: case 113: put_blob((const void *)a[1], 4 * a[2]); break;
        case 86: put_blob((const void *)a[0], declaration_bytes((const unsigned short *)a[0])); break;
        case 91: case 106: put_blob((const void *)a[0], shader_bytes((const DWORD *)a[0])); break;
        case 83: put_blob((const void *)a[2], up_vertices(a[0], a[1]) * a[3]); break;   /* DrawPrimitiveUP */
        case 84: put_blob((const void *)a[6], a[1] ? (a[0] + a[1]) * a[7] : 0); break;  /* DrawIndexedPrimitiveUP */
        default: break;
        }
    }
    LeaveCriticalSection(&lock);
}

/* IDirect3D9 calls: f[0] slot, f[1] return address, f[2] the object, f[3..] the arguments. */
void log_d3d_call(const DWORD *f) {
    const unsigned n = d3d_argument_count[f[0]];
    EnterCriticalSection(&lock);
    if (!stopping) {
        put32(REC_D3D | f[0] | (n << 16));
        put(f + 1, 4 * (2 + n));
    }
    LeaveCriticalSection(&lock);
}

/* Generic thunks: push the slot, log, then continue in the real method with the stack as
 * the caller left it. Every register except EFLAGS reaches the real method unchanged. */
__asm__(
    ".text\n"
    ".globl _thunks\n"
    "_thunks:\n"
    ".set slot, 0\n"
    ".rept 119\n"
    "  .byte 0x68\n  .long slot\n"
    "  .byte 0xE9\n  .long _common_thunk - . - 4\n"
    "  .set slot, slot + 1\n"
    ".endr\n"
    "_common_thunk:\n"
    "  pushal\n"
    "  leal 32(%esp), %eax\n"
    "  pushl %eax\n"
    "  call _log_call\n"
    "  addl $4, %esp\n"
    "  popal\n"
    "  pushl %eax\n"
    "  movl 4(%esp), %eax\n"
    "  movl _originals(,%eax,4), %eax\n"
    "  movl %eax, 4(%esp)\n"
    "  popl %eax\n"
    "  ret\n"
    ".globl _d3d_thunks\n"
    "_d3d_thunks:\n"
    ".set slot, 0\n"
    ".rept 17\n"
    "  .byte 0x68\n  .long slot\n"
    "  .byte 0xE9\n  .long _d3d_common_thunk - . - 4\n"
    "  .set slot, slot + 1\n"
    ".endr\n"
    "_d3d_common_thunk:\n"
    "  pushal\n"
    "  leal 32(%esp), %eax\n"
    "  pushl %eax\n"
    "  call _log_d3d_call\n"
    "  addl $4, %esp\n"
    "  popal\n"
    "  pushl %eax\n"
    "  movl 4(%esp), %eax\n"
    "  movl _d3d_originals(,%eax,4), %eax\n"
    "  movl %eax, 4(%esp)\n"
    "  popl %eax\n"
    "  ret\n");

static DWORD *vtable_of(void *object) { return *(DWORD **)object; }

static void write_slot(DWORD *vtable, unsigned slot, void *target) {
    DWORD old;
    VirtualProtect(&vtable[slot], 4, PAGE_EXECUTE_READWRITE, &old);
    vtable[slot] = (DWORD)target;
    VirtualProtect(&vtable[slot], 4, old, &old);
}

static void capture(void *device, unsigned present_index) {
    void *back = NULL, *copy = NULL;
    DWORD desc[8];
    int locked[2];
    if (((get_back_buffer_fn)originals[18])(device, 0, 0, 0, &back) < 0 || !back) return;
    if (((get_desc_fn)vtable_of(back)[12])(back, desc) < 0) goto done;
    if (((offscreen_fn)originals[36])(device, desc[6], desc[7], desc[0], 2 /* SYSTEMMEM */, &copy, NULL) < 0) goto done;
    if (((two_fn)originals[32])(device, back, copy) < 0) goto done;
    if (((lock_fn)vtable_of(copy)[13])(copy, locked, NULL, 0x10 /* READONLY */) < 0) goto done;
    {
        char name[32] = "present-000000.bgra";
        unsigned v = present_index;
        for (int i = 13; i >= 8; --i) { name[i] = (char)('0' + v % 10); v /= 10; }
        HANDLE file = create_in_folder(name);
        if (file != INVALID_HANDLE_VALUE) {
            DWORD header[4] = {desc[6], desc[7], desc[0], (DWORD)locked[0]}, written;
            WriteFile(file, header, sizeof header, &written, NULL);
            const unsigned char *row = (const unsigned char *)locked[1];
            for (DWORD y = 0; y < desc[7]; ++y, row += locked[0])
                WriteFile(file, row, desc[6] * 4, &written, NULL);
            CloseHandle(file);
        }
        ((one_fn)vtable_of(copy)[14])(copy);
        put32(REC_FRAME); put32(present_index); put32(last_frame_num); put32(desc[6]); put32(desc[7]); put32(desc[0]);
        ++captured;
    }
done:
    if (copy) ((one_fn)vtable_of(copy)[2])(copy);
    ((one_fn)vtable_of(back)[2])(back);
}

/* Presses and releases due at this present; only while the game window has the focus. */
static void send_keys(unsigned index) {
    for (unsigned i = 0; i < key_count; ++i) {
        const int down = index == keys[i].present, up = index == keys[i].present + keys[i].count;
        if (!down && !up) continue;
        const unsigned scan = keys[i].scan;
        INPUT input;
        memset(&input, 0, sizeof input);
        input.type = INPUT_KEYBOARD;
        input.ki.wScan = (WORD)(scan & 0x7f);
        input.ki.dwFlags = KEYEVENTF_SCANCODE | (scan & 0x80 ? KEYEVENTF_EXTENDEDKEY : 0) | (down ? 0 : KEYEVENTF_KEYUP);
        const int sent = game_window && foreground() == game_window && send_input(1, &input, sizeof input) == 1;
        put32(REC_KEY); put32(index); put32(scan); put32((DWORD)down); put32((DWORD)sent);
    }
}

static HRESULT WINAPI present_hook(void *device, const RECT *source, const RECT *dest, HWND window, const void *dirty) {
    DWORD frame[7] = {17, (DWORD)__builtin_return_address(0), (DWORD)device, (DWORD)source, (DWORD)dest, (DWORD)window, (DWORD)dirty};
    log_call(frame);
    EnterCriticalSection(&lock);
    const unsigned index = presents++;
    unsigned long long t = now();
    put32(REC_PRESENT_DONE); put32(index); put(&t, 8);
    if (!stopping && (index < first_all || capture_next || (capture_every && index % capture_every == 0)))
        capture(device, index);
    capture_next = 0;
    if (key_count) send_keys(index);
    if (index + 1 >= stop_presents) {
        put32(REC_END); put32(presents); put32(copies);
        flush();
        CloseHandle(log_file);
        log_file = INVALID_HANDLE_VALUE;
        stopping = 1;
        TerminateProcess(GetCurrentProcess(), 0);
    }
    flush();
    LeaveCriticalSection(&lock);
    return ((present_fn)originals[17])(device, source, dest, window, dirty);
}

static void log_parameters(DWORD kind, const DWORD *parameters) {
    put32(kind);
    put(parameters, 14 * 4);
}

static HRESULT WINAPI reset_hook(void *device, DWORD *parameters) {
    DWORD frame[4] = {16, (DWORD)__builtin_return_address(0), (DWORD)device, (DWORD)parameters};
    log_call(frame);
    EnterCriticalSection(&lock);
    log_parameters(REC_RESET, parameters);
    LeaveCriticalSection(&lock);
    const DWORD windowed = parameters[8], refresh = parameters[12];
    parameters[8] = 1; parameters[12] = 0;
    HRESULT result = ((reset_fn)originals[16])(device, parameters);
    parameters[8] = windowed; parameters[12] = refresh;
    return result;
}

#define D3DERR_NOTAVAILABLE 0x8876086Au
#define D3DERR_INVALIDCALL 0x8876086Cu

static HRESULT WINAPI device_caps_hook(void *device, void *caps) {
    DWORD frame[4] = {7, (DWORD)__builtin_return_address(0), (DWORD)device, (DWORD)caps};
    log_call(frame);
    if (!caps) return (HRESULT)D3DERR_INVALIDCALL;
    memcpy(caps, profile + 1100, 304);
    return 0;
}

static HRESULT WINAPI identifier_hook(void *d3d, UINT adapter, DWORD flags, void *out) {
    DWORD frame[6] = {5, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, flags, (DWORD)out};
    log_d3d_call(frame);
    if (adapter || !out) return (HRESULT)D3DERR_INVALIDCALL;
    memcpy(out, profile, 1100);
    return 0;
}

static UINT WINAPI mode_count_hook(void *d3d, UINT adapter, DWORD format) {
    DWORD frame[5] = {6, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, format};
    log_d3d_call(frame);
    return !adapter && format == ((DWORD *)(profile + 1404))[3] ? 1 : 0;
}

static HRESULT WINAPI enum_modes_hook(void *d3d, UINT adapter, DWORD format, UINT mode, void *out) {
    DWORD frame[7] = {7, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, format, mode, (DWORD)out};
    log_d3d_call(frame);
    if (adapter || mode || !out || format != ((DWORD *)(profile + 1404))[3]) return (HRESULT)D3DERR_INVALIDCALL;
    memcpy(out, profile + 1404, 16);
    return 0;
}

static HRESULT WINAPI multisample_hook(void *d3d, UINT adapter, DWORD type, DWORD format, BOOL windowed, DWORD samples, DWORD *quality) {
    DWORD frame[9] = {11, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, type, format, (DWORD)windowed, samples, (DWORD)quality};
    log_d3d_call(frame);
    if (samples) return (HRESULT)D3DERR_NOTAVAILABLE;
    if (quality) *quality = 1;
    return 0;
}

static HRESULT WINAPI d3d_caps_hook(void *d3d, UINT adapter, DWORD type, void *caps) {
    DWORD frame[6] = {14, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, type, (DWORD)caps};
    log_d3d_call(frame);
    if (adapter || !caps) return (HRESULT)D3DERR_INVALIDCALL;
    memcpy(caps, profile + 1100, 304);
    return 0;
}

static void hook_device(void *device) {
    DWORD *vtable = vtable_of(device);
    if ((void *)vtable[0] == (void *)thunks) return; /* already hooked */
    for (unsigned slot = 0; slot < SLOTS; ++slot)
        originals[slot] = (void *)vtable[slot];
    for (unsigned slot = 0; slot < SLOTS; ++slot)
        write_slot(vtable, slot, slot == 17 ? (void *)present_hook : slot == 16 ? (void *)reset_hook
                                 : slot == 7 && use_profile ? (void *)device_caps_hook : thunks + 10 * slot);
}

static HRESULT WINAPI create_device_hook(void *d3d, UINT adapter, DWORD type, HWND focus, DWORD behaviour,
                                         DWORD *parameters, void **device) {
    DWORD frame[9] = {16, (DWORD)__builtin_return_address(0), (DWORD)d3d, adapter, type, (DWORD)focus, behaviour,
                      (DWORD)parameters, (DWORD)device};
    log_d3d_call(frame);
    EnterCriticalSection(&lock);
    put32(REC_CREATE); put32(adapter); put32(type); put32((DWORD)focus); put32(behaviour);
    game_window = parameters[7] ? (HWND)parameters[7] : focus; /* hDeviceWindow, else the focus window */
    put(parameters, 14 * 4);
    LeaveCriticalSection(&lock);
    const DWORD windowed = parameters[8], refresh = parameters[12];
    parameters[8] = 1; parameters[12] = 0;
    HRESULT result = real_create_device(d3d, adapter, type, focus, behaviour, parameters, device);
    parameters[8] = windowed; parameters[12] = refresh;
    EnterCriticalSection(&lock);
    put32(REC_DEVICE_RESULT); put32((DWORD)result); put32(result >= 0 && *device ? (DWORD)*device : 0);
    put(parameters, 14 * 4);
    flush();
    LeaveCriticalSection(&lock);
    if (result >= 0 && *device) hook_device(*device);
    return result;
}

/* --- Bink, through the game's import slots (Psychonauts.exe has no relocations) --- */
typedef void *(WINAPI *bink_open_fn)(const char *, DWORD);
typedef DWORD(WINAPI *bink_one_fn)(void *);
typedef DWORD(WINAPI *bink_two_fn)(DWORD, DWORD);
typedef DWORD(WINAPI *bink_three_fn)(DWORD, DWORD, DWORD);
typedef DWORD(WINAPI *bink_copy_fn)(void *, void *, int, DWORD, DWORD, DWORD, DWORD);
static void *bink_real[11];

static void bink_record(DWORD what, unsigned n, const DWORD *values) {
    EnterCriticalSection(&lock);
    if (!stopping) {
        unsigned long long t = now();
        put32(REC_BINK | what | (n << 16));
        put(&t, 8);
        put(values, 4 * n);
    }
    LeaveCriticalSection(&lock);
}

static DWORD frame_num(void *bink) { return bink ? ((DWORD *)bink)[3] : 0; }

static void *WINAPI bink_open(const char *name, DWORD flags) {
    void *bink = ((bink_open_fn)bink_real[2])(name, flags);
    DWORD v[4] = {flags, (DWORD)bink, bink ? ((DWORD *)bink)[2] : 0, frame_num(bink)};
    bink_record(BINK_OPEN, 4, v);
    EnterCriticalSection(&lock);
    unsigned n = 0;
    while (name && name[n] && n < 260) ++n;
    put_blob(name, n);
    LeaveCriticalSection(&lock);
    return bink;
}
static DWORD WINAPI bink_close(void *bink) { DWORD v[1] = {(DWORD)bink}; bink_record(BINK_CLOSE, 1, v); return ((bink_one_fn)bink_real[9])(bink); }
static DWORD WINAPI bink_do_frame(void *bink) {
    DWORD r = ((bink_one_fn)bink_real[6])(bink);
    DWORD v[3] = {(DWORD)bink, r, frame_num(bink)};
    bink_record(BINK_DO_FRAME, 3, v);
    return r;
}
static DWORD WINAPI bink_next_frame(void *bink) {
    DWORD r = ((bink_one_fn)bink_real[10])(bink);
    DWORD v[2] = {(DWORD)bink, frame_num(bink)};
    bink_record(BINK_NEXT_FRAME, 2, v);
    return r;
}
static DWORD WINAPI bink_wait(void *bink) {
    DWORD r = ((bink_one_fn)bink_real[5])(bink);
    DWORD v[3] = {(DWORD)bink, r, frame_num(bink)};
    bink_record(BINK_WAIT, 3, v);
    return r;
}
static DWORD WINAPI bink_copy(void *bink, void *dest, int pitch, DWORD height, DWORD x, DWORD y, DWORD flags) {
    DWORD r = ((bink_copy_fn)bink_real[7])(bink, dest, pitch, height, x, y, flags);
    DWORD hash = 2166136261u;
    const unsigned char *p = dest;
    const unsigned width = bink ? ((DWORD *)bink)[0] * 4 : 0;
    for (DWORD row = 0; dest && row < height; ++row, p += pitch)
        for (unsigned i = 0; i < width; ++i) hash = (hash ^ p[i]) * 16777619u;
    DWORD v[9] = {(DWORD)bink, (DWORD)dest, (DWORD)pitch, height, x, y, flags, r, frame_num(bink)};
    bink_record(BINK_COPY, 9, v);
    EnterCriticalSection(&lock);
    put32(hash);
    ++copies;
    last_frame_num = frame_num(bink);
    if (copies <= movie_frames) capture_next = 1;
    LeaveCriticalSection(&lock);
    return r;
}
static DWORD WINAPI bink_set_sound_track(DWORD a, DWORD b) { DWORD v[2] = {a, b}; bink_record(BINK_SET_SOUND_TRACK, 2, v); return ((bink_two_fn)bink_real[8])(a, b); }
static DWORD WINAPI bink_get_track_id(DWORD a, DWORD b) { DWORD r = ((bink_two_fn)bink_real[3])(a, b); DWORD v[3] = {a, b, r}; bink_record(BINK_GET_TRACK_ID, 3, v); return r; }
static DWORD WINAPI bink_set_volume(DWORD a, DWORD b, DWORD c) { DWORD v[3] = {a, b, c}; bink_record(BINK_SET_VOLUME, 3, v); return ((bink_three_fn)bink_real[4])(a, b, c); }
static DWORD WINAPI bink_set_sound_system(DWORD a, DWORD b) { DWORD r = ((bink_two_fn)bink_real[0])(a, b); DWORD v[3] = {a, b, r}; bink_record(BINK_SET_SOUND_SYSTEM, 3, v); return r; }
static DWORD WINAPI bink_open_direct_sound(DWORD a) { DWORD r = ((bink_one_fn)bink_real[1])((void *)a); DWORD v[2] = {a, r}; bink_record(BINK_OPEN_DIRECT_SOUND, 2, v); return r; }

/* Psychonauts.exe import slots 0x700420..0x700448, in import order. */
static void *const bink_hooks[11] = {
    (void *)bink_set_sound_system, (void *)bink_open_direct_sound, (void *)bink_open, (void *)bink_get_track_id,
    (void *)bink_set_volume, (void *)bink_wait, (void *)bink_do_frame, (void *)bink_copy,
    (void *)bink_set_sound_track, (void *)bink_close, (void *)bink_next_frame,
};

static void hook_bink(void) {
    DWORD *slots = (DWORD *)0x700420;
    if (bink_real[0]) return;
    DWORD old;
    VirtualProtect(slots, 11 * 4, PAGE_READWRITE, &old);
    for (int i = 0; i < 11; ++i) {
        bink_real[i] = (void *)slots[i];
        slots[i] = (DWORD)bink_hooks[i];
    }
    VirtualProtect(slots, 11 * 4, old, &old);
}

EXPORT void *WINAPI Direct3DCreate9(UINT sdk) {
    static create9_fn real;
    if (!real) {
        char path[MAX_PATH + 16];
        UINT n = GetSystemDirectoryA(path, MAX_PATH);
        const char *tail = "\\d3d9.dll";
        for (int i = 0; tail[i]; ++i) path[n++] = tail[i];
        path[n] = 0;
        HMODULE module = LoadLibraryA(path);
        if (!module || module == GetModuleHandleA(NULL)) ExitProcess(0xD3D9003);
        real = (create9_fn)GetProcAddress(module, "Direct3DCreate9");
        if (!real) ExitProcess(0xD3D9004);
        hook_bink();
    }
    void *d3d = real(sdk);
    EnterCriticalSection(&lock);
    put32(REC_CREATE | 0x100); put32(sdk); put32((DWORD)d3d);
    LeaveCriticalSection(&lock);
    if (d3d) {
        DWORD *vtable = vtable_of(d3d);
        if ((void *)vtable[16] != (void *)create_device_hook) {
            for (unsigned slot = 0; slot < D3D_SLOTS; ++slot)
                d3d_originals[slot] = (void *)vtable[slot];
            real_create_device = (create_device_fn)vtable[16];
            for (unsigned slot = 0; slot < D3D_SLOTS; ++slot) {
                void *target = d3d_thunks + 10 * slot;
                if (slot == 16) target = (void *)create_device_hook;
                else if (use_profile && slot == 5) target = (void *)identifier_hook;
                else if (use_profile && slot == 6) target = (void *)mode_count_hook;
                else if (use_profile && slot == 7) target = (void *)enum_modes_hook;
                else if (use_profile && slot == 11) target = (void *)multisample_hook;
                else if (use_profile && slot == 14) target = (void *)d3d_caps_hook;
                write_slot(vtable, slot, target);
            }
        }
    }
    return d3d;
}

BOOL WINAPI entry(HINSTANCE instance, DWORD reason, void *reserved) {
    (void)instance; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&lock);
        open_log();
    } else if (reason == DLL_PROCESS_DETACH && log_file != INVALID_HANDLE_VALUE) {
        put32(REC_END); put32(presents); put32(copies);
        flush();
        CloseHandle(log_file);
    }
    return TRUE;
}
