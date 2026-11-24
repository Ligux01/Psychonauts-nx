/* VC90 qsort over guest memory, with the comparisons in the DLL's order.
 *
 * The algorithm of the VC90 CRT's qsort.c: below nine elements a selection sort that moves the
 * largest (the last of equal maxima) to the end; otherwise the median of the first, middle and
 * last elements, a partition that also passes over elements equal to the pivot, and an explicit
 * stack that sorts the smaller part first. Elements are swapped byte by byte, never with
 * themselves. Every comparison is a call of the game's comparator, so the order of the calls is
 * part of the contract: tests/test_crt_qsort.py compares the sequence of compared positions and
 * the final arrays with the real msvcr90.dll (manifests/windows/crt_qsort_reference.json).
 *
 * `compare` returns the comparator's int result for two guest addresses. Requests the DLL
 * answers through its invalid-parameter handler (a NULL array with elements, width 0, no
 * comparator) are not measured and are refused by the caller.
 */
typedef int32_t (*cpp_qsort_compare)(uint32_t a, uint32_t b, void *context);

static void cpp_qsort_swap(uint32_t a, uint32_t b, uint32_t width) {
    if (a == b) return;
    while (width--) {
        const uint8_t t = MEM8(a);
        MEM8(a) = MEM8(b);
        MEM8(b) = t;
        a++;
        b++;
    }
}

static void cpp_qsort_shortsort(uint32_t lo, uint32_t hi, uint32_t width, cpp_qsort_compare compare, void *context) {
    while (hi > lo) {
        uint32_t max = lo;
        for (uint32_t p = lo + width; p <= hi; p += width) {
            if (compare(p, max, context) > 0) max = p;
        }
        cpp_qsort_swap(max, hi, width);
        hi -= width;
    }
}

static void cpp_qsort(uint32_t base, uint32_t num, uint32_t width, cpp_qsort_compare compare, void *context) {
    enum { CUTOFF = 8, STACK = 8 * 4 - 2 };
    uint32_t lostk[STACK], histk[STACK];
    int stkptr = 0;
    if (num < 2) return;
    uint32_t lo = base, hi = base + width * (num - 1);
    for (;;) {
        const uint32_t size = (hi - lo) / width + 1;
        if (size <= CUTOFF) {
            cpp_qsort_shortsort(lo, hi, width, compare, context);
        } else {
            uint32_t mid = lo + (size / 2) * width;
            if (compare(lo, mid, context) > 0) cpp_qsort_swap(lo, mid, width);
            if (compare(lo, hi, context) > 0) cpp_qsort_swap(lo, hi, width);
            if (compare(mid, hi, context) > 0) cpp_qsort_swap(mid, hi, width);
            uint32_t loguy = lo, higuy = hi;
            for (;;) {
                if (mid > loguy) {
                    do loguy += width;
                    while (loguy < mid && compare(loguy, mid, context) <= 0);
                }
                if (mid <= loguy) {
                    do loguy += width;
                    while (loguy <= hi && compare(loguy, mid, context) <= 0);
                }
                do higuy -= width;
                while (higuy > mid && compare(higuy, mid, context) > 0);
                if (higuy < loguy) break;
                cpp_qsort_swap(loguy, higuy, width);
                if (mid == higuy) mid = loguy;
            }
            higuy += width;
            if (mid < higuy) {
                do higuy -= width;
                while (higuy > mid && compare(higuy, mid, context) == 0);
            }
            if (mid >= higuy) {
                do higuy -= width;
                while (higuy > lo && compare(higuy, mid, context) == 0);
            }
            /* Signed, as the C pointer differences are: higuy can end one element below lo and
               loguy one past hi. */
            if ((int64_t)higuy - (int64_t)lo >= (int64_t)hi - (int64_t)loguy) {
                if (lo < higuy) {
                    lostk[stkptr] = lo;
                    histk[stkptr] = higuy;
                    ++stkptr;
                }
                if (loguy < hi) {
                    lo = loguy;
                    continue;
                }
            } else {
                if (loguy < hi) {
                    lostk[stkptr] = loguy;
                    histk[stkptr] = hi;
                    ++stkptr;
                }
                if (lo < higuy) {
                    hi = higuy;
                    continue;
                }
            }
        }
        if (--stkptr < 0) return;
        lo = lostk[stkptr];
        hi = histk[stkptr];
    }
}
