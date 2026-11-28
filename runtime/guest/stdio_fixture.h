/* C stdio streams for the game (MSVCR90 fopen and friends).
 *
 * The game imports every stdio function, so a FILE is opaque to it: it only passes the
 * pointer back. A stream here is a 32-byte block of guest memory (the size of the VC90
 * FILE, left zero) whose address is the FILE pointer, plus host-side state.
 *
 * Implemented: fopen for reading ("r", "rt", "rb") a file of the game folder, fclose,
 * fgetc, fgets, fread, ungetc, feof, ftell and fseek. A stream holds the whole file in
 * host memory. Text streams translate as the Microsoft library does when reading a disk
 * file: CR LF becomes LF, and the first Ctrl-Z ends the file.
 *
 * Reading takes the user-data overlay's copy of a file when it has one (userdata_fixture.h).
 *
 * Writing ("w", "wt", "wb"; a new profile's .ini, 0x552782): the file is made in the user-data
 * overlay (never in the game folder), created or emptied at fopen like the Microsoft library
 * does. fprintf (the library's formatter as for sprintf, legacy_snprintf.h), fputs, fwrite,
 * fflush and fclose. A text stream writes LF as CR LF. What is written goes to the host file
 * through the host's buffering and reaches the disk by fflush or fclose.
 *
 * Not implemented, and stops the run: appending and update modes, reading from a write
 * stream or writing to a read stream, files over 64 MiB, ftell and fseek on a text stream
 * except a seek to the start, ftell and fseek on a write stream, and a NULL or stale FILE
 * pointer (the Microsoft library calls its invalid-parameter handler there).
 *
 * Included only in whole-game builds, after file_fixture.h.
 */
#define STDIO_STREAMS 16u
#define STDIO_FILE_BYTES 32u
#define STDIO_LARGEST_FILE (64u * 1024u * 1024u)
#define STDIO_EOF_FLAG 0x10u /* _IOEOF: what feof returns once the end was reached */

#ifdef CPP_IMPORT_FCLOSE
#define STDIO_FCLOSE CPP_IMPORT_FCLOSE
#else
#define STDIO_FCLOSE 0u
#endif
#ifdef CPP_IMPORT_FGETC
#define STDIO_FGETC CPP_IMPORT_FGETC
#else
#define STDIO_FGETC 0u
#endif
#ifdef CPP_IMPORT_FGETS
#define STDIO_FGETS CPP_IMPORT_FGETS
#else
#define STDIO_FGETS 0u
#endif
#ifdef CPP_IMPORT_FREAD
#define STDIO_FREAD CPP_IMPORT_FREAD
#else
#define STDIO_FREAD 0u
#endif
#ifdef CPP_IMPORT_UNGETC
#define STDIO_UNGETC CPP_IMPORT_UNGETC
#else
#define STDIO_UNGETC 0u
#endif
#ifdef CPP_IMPORT_FEOF
#define STDIO_FEOF CPP_IMPORT_FEOF
#else
#define STDIO_FEOF 0u
#endif
#ifdef CPP_IMPORT_FTELL
#define STDIO_FTELL CPP_IMPORT_FTELL
#else
#define STDIO_FTELL 0u
#endif
#ifdef CPP_IMPORT_FSEEK
#define STDIO_FSEEK CPP_IMPORT_FSEEK
#else
#define STDIO_FSEEK 0u
#endif
#ifdef CPP_IMPORT_FPRINTF
#define STDIO_FPRINTF CPP_IMPORT_FPRINTF
#else
#define STDIO_FPRINTF 0u
#endif
#ifdef CPP_IMPORT_FPUTS
#define STDIO_FPUTS CPP_IMPORT_FPUTS
#else
#define STDIO_FPUTS 0u
#endif
#ifdef CPP_IMPORT_FWRITE
#define STDIO_FWRITE CPP_IMPORT_FWRITE
#else
#define STDIO_FWRITE 0u
#endif
#ifdef CPP_IMPORT_FFLUSH
#define STDIO_FFLUSH CPP_IMPORT_FFLUSH
#else
#define STDIO_FFLUSH 0u
#endif

typedef struct {
    uint32_t address; /* guest FILE block; allocated once per slot and reused */
    int open;
    int text;
    uint8_t *data;    /* the whole file */
    size_t size;
    size_t position;  /* next byte of data to read */
    int at_end;       /* a read ran into the end of the file */
    int pushed;       /* a character given back by ungetc, or -1 */
    FILE *output;     /* a write stream's host file, else NULL */
} StdioStream;

static StdioStream stdio_streams[STDIO_STREAMS];

/* Host path of a game-folder file named by backslash-separated components, each matched
 * without case. Returns 0 when a component does not exist. */
#include "file_trace.h"
static int stdio_game_path(const char *name, char path[768]) {
    const char *root = getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if (!root) root = "sdmc:/switch/psychonauts-nx";
#else
    if (!root) root = "game";
#endif
    if (!*name || strpbrk(name, "/:")) lock_stop_at(8, process_crt_target);
    file_trace(name);
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 32 || *p >= 128) lock_stop_at(8, process_crt_target);
    }
    size_t used = (size_t)snprintf(path, 768, "%s", root);
    if (used >= 768) lock_stop_at(8, process_crt_target);
    for (const char *cursor = name;;) {
        char part[256], actual[256];
        const char *end = strchr(cursor, '\\');
        const size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        if (!length || length >= sizeof part) lock_stop_at(8, process_crt_target);
        memcpy(part, cursor, length);
        part[length] = 0;
        if (!strcmp(part, ".") || !strcmp(part, "..")) lock_stop_at(8, process_crt_target);
        if (!cpp_ci_component(path, part, actual, sizeof actual)) return 0;
        const int added = snprintf(path + used, 768 - used, "/%s", actual);
        if (added < 0 || (size_t)added >= 768 - used) lock_stop_at(8, process_crt_target);
        used += (size_t)added;
        if (!end) return 1;
        cursor = end + 1;
    }
}

/* fopen fails: NULL with errno and the Windows error set to "not found". */
static uint32_t stdio_not_found(void) {
    cpp_crt_errno = 2;
    cpp_crt_doserrno = 2;
    MEM32(g_fs_base + 0x34) = 2;
    return 0;
}

/* The release default for a missing DisplaySettings.ini: always on Switch; on desktop only
 * with PSYNX_DEFAULT_DISPLAY_PRESET=1 (to check it), so desktop runs keep the game's defaults. */
static int stdio_default_display_settings(const char *name) {
    if (strcasecmp(name, "DisplaySettings.ini")) return 0;
#ifdef __SWITCH__
    return 1;
#else
    const char *on = getenv("PSYNX_DEFAULT_DISPLAY_PRESET");
    return on && !strcmp(on, "1");
#endif
}

static StdioStream *stdio_free_stream(void) {
    for (unsigned i = 0; i < STDIO_STREAMS; i++) {
        if (!stdio_streams[i].open) {
            StdioStream *stream = &stdio_streams[i];
            if (!stream->address) stream->address = galloc(STDIO_FILE_BYTES);
            if (!stream->address) lock_stop_at(8, process_crt_target);
            return stream;
        }
    }
    lock_stop_at(8, process_crt_target);
}

/* fopen for writing: the file in the user-data overlay, created or emptied. */
static uint32_t stdio_fopen_write(uint32_t name_address, int text) {
    char actual[260];
    cpp_userdata_path(name_address, actual);
    if (!*actual) lock_stop_at(8, process_crt_target); /* a sub-folder the game folder does not have */
    if (strchr(actual, '/')) cpp_userdata_make_folders(actual);
    const int fd = cpp_userdata_openat(cpp_userdata_root(), actual, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    FILE *file = fd < 0 ? NULL : fdopen(fd, "wb");
    struct stat st;
    if (!file || fstat(fd, &st) || !S_ISREG(st.st_mode)) lock_stop_at(8, process_crt_target);
    cpp_userdata_undelete(actual);
    StdioStream *stream = stdio_free_stream();
    stream->open = 1;
    stream->text = text;
    stream->data = NULL;
    stream->size = stream->position = 0;
    stream->at_end = 0;
    stream->pushed = -1;
    stream->output = file;
    lock_stop_note = NULL;
    return stream->address;
}

static uint32_t stdio_fopen(uint32_t name_address, uint32_t mode_address) {
    const char *mode = cpp_checked_string(mode_address, 8);
    const char *name = cpp_checked_string(name_address, 260);
    lock_stop_note = name;
    int text;
    /* "r" and "w" are text: the game does not link the binary-mode default. */
    if (!strcmp(mode, "w") || !strcmp(mode, "wt")) return stdio_fopen_write(name_address, 1);
    if (!strcmp(mode, "wb")) return stdio_fopen_write(name_address, 0);
    if (!strcmp(mode, "r") || !strcmp(mode, "rt")) text = 1;
    else if (!strcmp(mode, "rb")) text = 0;
    else lock_stop_at(8, process_crt_target);
    const uint32_t inside = cpp_game_folder_prefix(name_address);
    const char *relative = name + inside;
    char actual[260], path[768];
    FILE *file;
    if (cpp_userdata_path(name_address, actual)) {
        /* The user-data overlay's copy. */
        const int fd = cpp_userdata_openat(cpp_userdata_root(), actual, O_RDONLY | O_NOFOLLOW, 0);
        file = fd < 0 ? NULL : fdopen(fd, "rb");
    } else {
        if (cpp_userdata_deleted(actual) || !stdio_game_path(relative, path)) {
            lock_stop_note = NULL;
            if (!cpp_userdata_deleted(actual) && stdio_default_display_settings(actual)) {
                /* No DisplaySettings.ini anywhere: the release's default, the performance
                 * preset (presets/performance/DisplaySettings.ini). A file the player puts in
                 * userdata, even an empty one (the game's own defaults), takes its place. */
                static const char preset[] = "[Global]\r\nShadows=false\r\nAdvancedShading=false\r\nFSFX=false\r\nFSAA=false\r\n";
                StdioStream *stream = stdio_free_stream();
                uint8_t *data = malloc(sizeof preset - 1u);
                if (!data) lock_stop_at(8, process_crt_target);
                memcpy(data, preset, sizeof preset - 1u);
                stream->open = 1;
                stream->output = NULL;
                stream->text = text;
                stream->data = data;
                stream->size = sizeof preset - 1u;
                stream->position = 0;
                stream->at_end = 0;
                stream->pushed = -1;
                return stream->address;
            }
            return stdio_not_found();
        }
        file = fopen(path, "rb");
    }
    /* Read whole in large pieces: the console's newlib refills 1 KB per file-system request
     * otherwise (file_fixture.h, cpp_open_readonly). */
    if (file) setvbuf(file, NULL, _IOFBF, 64u * 1024u);
    StdioStream *stream = stdio_free_stream();
    struct stat st;
    if (!stream || !file || fstat(fileno(file), &st) || !S_ISREG(st.st_mode) || st.st_size > (off_t)STDIO_LARGEST_FILE)
        lock_stop_at(8, process_crt_target);
    uint8_t *data = malloc((size_t)st.st_size + 1u);
    if (!data || fread(data, 1, (size_t)st.st_size, file) != (size_t)st.st_size) lock_stop_at(8, process_crt_target);
    fclose(file);
    stream->open = 1;
    stream->output = NULL;
    stream->text = text;
    stream->data = data;
    stream->size = (size_t)st.st_size;
    stream->position = 0;
    stream->at_end = 0;
    stream->pushed = -1;
    lock_stop_note = NULL;
    return stream->address;
}

static StdioStream *stdio_any_stream(uint32_t address) {
    for (unsigned i = 0; i < STDIO_STREAMS; i++) {
        if (address && stdio_streams[i].open && stdio_streams[i].address == address) return &stdio_streams[i];
    }
    lock_stop_at(8, process_crt_target);
}
/* A read stream. */
static StdioStream *stdio_stream(uint32_t address) {
    StdioStream *stream = stdio_any_stream(address);
    if (stream->output) lock_stop_at(8, process_crt_target);
    return stream;
}
/* A write stream. */
static StdioStream *stdio_output(uint32_t address) {
    StdioStream *stream = stdio_any_stream(address);
    if (!stream->output) lock_stop_at(8, process_crt_target);
    return stream;
}
/* Writes bytes to a write stream, LF as CR LF on a text stream. */
static void stdio_put(StdioStream *stream, const char *bytes, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (stream->text && bytes[i] == '\n' && fputc('\r', stream->output) == EOF) lock_stop_at(8, process_crt_target);
        if (fputc((unsigned char)bytes[i], stream->output) == EOF) lock_stop_at(8, process_crt_target);
    }
}

/* The next character, or -1 at the end of the file. */
static int stdio_next(StdioStream *stream) {
    if (stream->pushed >= 0) {
        const int value = stream->pushed;
        stream->pushed = -1;
        return value;
    }
    if (stream->position >= stream->size) {
        stream->at_end = 1;
        return -1;
    }
    uint8_t value = stream->data[stream->position];
    if (stream->text) {
        if (value == 0x1au) { /* Ctrl-Z ends a text file */
            stream->at_end = 1;
            return -1;
        }
        if (value == '\r' && stream->position + 1 < stream->size && stream->data[stream->position + 1] == '\n') {
            stream->position++;
            value = '\n';
        }
    }
    stream->position++;
    return value;
}

static uint32_t stdio_fgets(uint32_t buffer, uint32_t count, StdioStream *stream) {
    if ((int32_t)count < 0 || !buffer) lock_stop_at(8, process_crt_target);
    if (!count) return 0;
    uint32_t written = 0;
    while (written + 1u < count) {
        const int value = stdio_next(stream);
        if (value < 0) break;
        if (!process_access(buffer + written, 2, 3)) lock_stop_at(8, process_crt_target);
        MEM8(buffer + written) = (uint8_t)value;
        written++;
        if (value == '\n') break;
    }
    /* The end before any character: NULL, buffer untouched. A one-byte buffer gets "". */
    if (!written && count > 1u) return 0;
    if (!process_access(buffer + written, 1, 3)) lock_stop_at(8, process_crt_target);
    MEM8(buffer + written) = 0;
    return buffer;
}

static uint32_t stdio_fread(uint32_t buffer, uint32_t size, uint32_t count, StdioStream *stream) {
    const uint64_t total = (uint64_t)size * count;
    if (!total) return 0;
    if (!buffer || total > STDIO_LARGEST_FILE) lock_stop_at(8, process_crt_target);
    uint32_t done = 0;
    while (done < total) {
        const int value = stdio_next(stream);
        if (value < 0) break;
        if (!process_access(buffer + done, 1, 3)) lock_stop_at(8, process_crt_target);
        MEM8(buffer + done) = (uint8_t)value;
        done++;
    }
    return done / size;
}

static uint32_t stdio_fseek(StdioStream *stream, int32_t offset, uint32_t origin) {
    int64_t target;
    if (stream->text) {
        /* Only a rewind is exact on a translated stream. */
        if (offset || origin) lock_stop_at(8, process_crt_target);
        target = 0;
    } else {
        if (origin > 2u) lock_stop_at(8, process_crt_target);
        const int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)stream->position - (stream->pushed >= 0) : (int64_t)stream->size;
        target = base + offset;
        if (target < 0 || target > (int64_t)STDIO_LARGEST_FILE) lock_stop_at(8, process_crt_target);
    }
    stream->position = (size_t)target;
    stream->at_end = 0;
    stream->pushed = -1;
    return 0;
}

/* Nonzero when the token is a stdio import answered here. */
static int stdio_token(uint32_t token) {
    if (!token) return 0;
    return token == STDIO_FCLOSE || token == STDIO_FGETC || token == STDIO_FGETS || token == STDIO_FREAD ||
           token == STDIO_UNGETC || token == STDIO_FEOF || token == STDIO_FTELL || token == STDIO_FSEEK ||
           token == STDIO_FPRINTF || token == STDIO_FPUTS || token == STDIO_FWRITE || token == STDIO_FFLUSH;
}

/* All are cdecl; `sp` points at the return address. */
static uint32_t stdio_call(uint32_t sp, uint32_t token) {
    if (!process_access(sp + 4, 16, 1)) lock_stop_at(8, token);
    const uint32_t a = MEM32(sp + 4), b = MEM32(sp + 8), c = MEM32(sp + 12), d = MEM32(sp + 16);
    if (token == STDIO_FCLOSE) {
        StdioStream *stream = stdio_any_stream(a);
        if (stream->output && fclose(stream->output)) lock_stop_at(8, token);
        stream->output = NULL;
        free(stream->data);
        stream->data = NULL;
        stream->open = 0;
        return 0;
    }
    if (token == STDIO_FPRINTF) {
        /* fprintf(stream, format, ...): the number of characters, before LF becomes CR LF. */
        StdioStream *stream = stdio_output(a);
        char out[65537];
        const size_t length = cpp_format_core(b, sp + 12, token, out);
        stdio_put(stream, out, length);
        return (uint32_t)length;
    }
    if (token == STDIO_FPUTS) {
        /* fputs(string, stream): 0 on success, as the Microsoft library returns. */
        StdioStream *stream = stdio_output(b);
        const char *text = cpp_checked_string(a, 65536);
        stdio_put(stream, text, strlen(text));
        return 0;
    }
    if (token == STDIO_FWRITE) {
        /* fwrite(buffer, size, count, stream): the number of whole items. */
        StdioStream *stream = stdio_output(d);
        const uint64_t total = (uint64_t)b * c;
        if (!total) return 0;
        if (total > STDIO_LARGEST_FILE || !process_access(a, (uint32_t)total, 1)) lock_stop_at(8, token);
        stdio_put(stream, (const char *)XBOX_PTR(a), (size_t)total);
        return c;
    }
    if (token == STDIO_FFLUSH) {
        /* fflush(stream): a write stream reaches the disk; a read stream is left as it is.
           fflush(NULL) flushes every write stream. */
        if (!a) {
            for (unsigned i = 0; i < STDIO_STREAMS; i++)
                if (stdio_streams[i].open && stdio_streams[i].output && fflush(stdio_streams[i].output)) lock_stop_at(8, token);
            return 0;
        }
        StdioStream *stream = stdio_any_stream(a);
        if (stream->output && fflush(stream->output)) lock_stop_at(8, token);
        return 0;
    }
    if (token == STDIO_FGETC) return (uint32_t)stdio_next(stdio_stream(a));
    if (token == STDIO_FGETS) return stdio_fgets(a, b, stdio_stream(c));
    if (token == STDIO_FREAD) return stdio_fread(a, b, c, stdio_stream(d));
    if (token == STDIO_FEOF) return stdio_stream(a)->at_end ? STDIO_EOF_FLAG : 0;
    if (token == STDIO_UNGETC) {
        StdioStream *stream = stdio_stream(b);
        if (a == 0xffffffffu) return 0xffffffffu;
        if (stream->pushed >= 0) lock_stop_at(8, token); /* one character of push-back */
        stream->pushed = (int)(a & 0xffu);
        stream->at_end = 0;
        return a & 0xffu;
    }
    if (token == STDIO_FTELL) {
        StdioStream *stream = stdio_stream(a);
        if (stream->text) lock_stop_at(8, token);
        return (uint32_t)(stream->position - (size_t)(stream->pushed >= 0));
    }
    return stdio_fseek(stdio_stream(a), (int32_t)b, c);
}
