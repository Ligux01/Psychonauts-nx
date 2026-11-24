#include <stdio.h>
#include "d3dx_reflect_fixture.h"

int main(void) {
    uint32_t plane[4], matrix[16];
    size_t words;
    while ((words = fread(plane, sizeof *plane, 4, stdin)) != 0) {
        if (words != 4 || !cpp_matrix_reflect(plane, matrix)) return 1;
        if (fwrite(matrix, sizeof *matrix, 16, stdout) != 16) return 2;
    }
    return ferror(stdin) != 0;
}
