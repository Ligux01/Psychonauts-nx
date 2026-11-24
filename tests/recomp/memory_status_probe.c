/* GlobalMemoryStatus words (runtime/guest/memory_status.h).
 *   probe TOTAL AVAIL TOTALPAGE AVAILPAGE AVAILVIRTUAL   the words for these host values
 *   probe --host                                         the host values the runtime reads */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../runtime/guest/memory_status.h"

int main(int argc, char **argv) {
    GuestHostMemory host;
    if (argc == 2) {
        if (!guest_host_memory(&host)) return 2;
        printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", host.total_phys, host.avail_phys, host.total_page,
               host.avail_page);
        return 0;
    }
    if (argc != 6) return 1;
    host = (GuestHostMemory){strtoull(argv[1], NULL, 0), strtoull(argv[2], NULL, 0), strtoull(argv[3], NULL, 0),
                             strtoull(argv[4], NULL, 0)};
    uint32_t words[8];
    guest_memory_status(&host, (uint32_t)strtoul(argv[5], NULL, 0), words);
    for (unsigned i = 0; i < 8; i++) printf("%s0x%08X", i ? " " : "", words[i]);
    putchar('\n');
    return 0;
}
