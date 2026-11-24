#include "guest_strtod.h"

#include <inttypes.h>
#include <stdio.h>

static unsigned hex_digit(unsigned char c)
{
    return c <= '9' ? c - '0' : c - 'a' + 10;
}

int main(void)
{
    char line[32768];
    while (fgets(line, sizeof line, stdin)) {
        size_t length = 0;
        if (line[0] != '-') {
            const char *p = line;
            while (*p && *p != '\n') {
                unsigned high = hex_digit(*p++);
                unsigned low = hex_digit(*p++);
                line[length++] = (char)((high << 4) | low);
            }
        }
        line[length] = 0;
        guest_strtod_result result = guest_strtod(line);
        printf("%016" PRIx64 " %zu %d\n", result.bits, result.end, result.errno_value);
    }
    return ferror(stdin) ? 1 : 0;
}
