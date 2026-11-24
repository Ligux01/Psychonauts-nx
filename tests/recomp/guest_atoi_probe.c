/* Reads hex-encoded inputs ("-" for the empty string), one per line; prints value and errno. */
#include "guest_atoi.h"

#include <stdio.h>

static unsigned hex_digit(unsigned char c)
{
    return c <= '9' ? c - '0' : c - 'a' + 10;
}

int main(void)
{
    char line[4096];
    while (fgets(line, sizeof line, stdin)) {
        size_t length = 0;
        if (line[0] != '-') {
            const char *p = line;
            while (*p && *p != '\n') {
                unsigned high = hex_digit((unsigned char)*p++);
                unsigned low = hex_digit((unsigned char)*p++);
                line[length++] = (char)((high << 4) | low);
            }
        }
        line[length] = 0;
        guest_atoi_result result = guest_atoi(line);
        printf("%08x %d\n", (unsigned)result.value, result.errno_value);
    }
    return ferror(stdin) ? 1 : 0;
}
