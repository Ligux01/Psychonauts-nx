#pragma once
#include <stdint.h>
/* One monotonic source, distinct declared guest units. Not an ARM tick rate
   assumption and not a deterministic-oracle substitute. Single worker owner. */
int startup_clock_convert(uint64_t ns,uint64_t *qpc,uint64_t *tsc);
int startup_clock_read(uint64_t *ns,uint64_t *qpc,uint64_t *tsc);
