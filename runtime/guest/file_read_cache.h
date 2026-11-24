/* Immutable CreateFile inputs. Guest seeks move the logical cursor in the file
 * record; only a cache miss moves the host FILE. Two windows cover the sound
 * banks' alternating reads of the index and payload. Writes use a separate
 * userdata stream. Host buffers also keep kernel reads off recorder-protected
 * guest pages. */
#define CPP_READ_BLOCK (64u * 1024u)

typedef struct {
    uint64_t start;
    size_t valid;
} CppReadWindow;

static struct {
    unsigned char *data;
    uint64_t stream_position;
    CppReadWindow windows[2];
    unsigned recent;
} cpp_read_cache[CPP_FILE_SLOTS];

static uint64_t cpp_readonly_position(unsigned slot) {
    const uint32_t *words = cpp_files[slot].words;
    return (uint64_t)words[2] | (uint64_t)words[3] << 32;
}

static void cpp_readonly_set_position(unsigned slot, uint64_t position) {
    cpp_files[slot].words[2] = (uint32_t)position;
    cpp_files[slot].words[3] = (uint32_t)(position >> 32);
}

static void cpp_readonly_close(unsigned slot) {
    free(cpp_read_cache[slot].data);
    memset(&cpp_read_cache[slot], 0, sizeof cpp_read_cache[slot]);
}

static void cpp_readonly_stream_seek(unsigned slot, uint64_t position) {
    if (cpp_read_cache[slot].stream_position == position) return;
    if (fseeko(cpp_files[slot].file, (off_t)position, SEEK_SET))
        lock_stop_at(8, process_crt_target);
    cpp_read_cache[slot].stream_position = position;
}

static size_t cpp_readonly_bytes(unsigned slot, uint32_t address, size_t count,
                                 uint64_t position, uint64_t size) {
    if (!count) return 0;
    FILE *file = cpp_files[slot].file;
    if (!cpp_read_cache[slot].data)
        cpp_read_cache[slot].data = malloc(2u * CPP_READ_BLOCK);
    unsigned char *data = cpp_read_cache[slot].data;
    if (!data) {
        cpp_readonly_stream_seek(slot, position);
        const size_t got = rt_fread(address, count, file);
        cpp_read_cache[slot].stream_position += got;
        return got;
    }

    size_t done = 0;
    CppReadWindow *windows = cpp_read_cache[slot].windows;
    while (done < count) {
        const uint64_t start = position & ~(uint64_t)(CPP_READ_BLOCK - 1u);
        const size_t offset = (size_t)(position - start);
        unsigned index = cpp_read_cache[slot].recent;
        if (windows[index].start != start || offset >= windows[index].valid) {
            index ^= 1u;
            if (windows[index].start != start || offset >= windows[index].valid) {
                cpp_readonly_stream_seek(slot, start);
                const size_t want = size - start < CPP_READ_BLOCK ? (size_t)(size - start) : CPP_READ_BLOCK;
                const size_t got = fread(data + index * CPP_READ_BLOCK, 1, want, file);
                cpp_read_cache[slot].stream_position += got;
                windows[index] = (CppReadWindow){start, got};
                if (offset >= got) break;
            }
        }
        cpp_read_cache[slot].recent = index;
        size_t copy = windows[index].valid - offset;
        if (copy > count - done) copy = count - done;
        memcpy(XBOX_PTR(address + (uint32_t)done), data + index * CPP_READ_BLOCK + offset, copy);
        position += copy;
        done += copy;
        if (offset + copy == windows[index].valid && windows[index].valid < CPP_READ_BLOCK) break;
    }
    return done;
}
