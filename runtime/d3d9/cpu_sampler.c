/* Desktop CPU profile of the game's thread on x86-64 Linux.
 *
 * PSYNX_CPU_PROFILE=FILE: a timer on the game thread's own CPU time (timer_create with
 * CLOCK_THREAD_CPUTIME_ID, delivered to that thread) fires every millisecond of its CPU time and
 * the signal handler keeps the interrupted instruction address. psych_cpu_sampler_tick(), called
 * by the graphics host at each present the game issues (d3d9_host.c, present_diagnostics), starts
 * the timer on the first call and appends the new addresses to FILE every 600 presents, after a
 * line "base ADDRESS" (where this program's main is, for the symbolizer:
 * tools/perf/read_cpu_profile.py). Debugger attach is not allowed on this machine
 * (ptrace_scope 1), and perf has no hardware counters under WSL.
 * Changes nothing in the run but the time the handler takes. */
#if defined(__linux__) && defined(__x86_64__)
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define CPU_SAMPLES (1u << 20)
static uintptr_t cpu_samples[CPU_SAMPLES];
static volatile uint32_t cpu_written, cpu_flushed;
static int cpu_state = -1; /* -1 unknown, 0 off, 1 on */
static unsigned cpu_presents;

static void cpu_sample(int signal_number, siginfo_t *info, void *context) {
    (void)signal_number;
    (void)info;
    const ucontext_t *uc = context;
    const uint32_t at = cpu_written;
    if (at < CPU_SAMPLES) {
        cpu_samples[at] = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
        cpu_written = at + 1;
    }
}

int main(void);
void psych_cpu_sampler_tick(void) {
    if (cpu_state == 0) return;
    if (cpu_state < 0) {
        cpu_state = getenv("PSYNX_CPU_PROFILE") ? 1 : 0;
        if (!cpu_state) return;
        struct sigaction action;
        memset(&action, 0, sizeof action);
        action.sa_sigaction = cpu_sample;
        action.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&action.sa_mask);
        struct sigevent event;
        memset(&event, 0, sizeof event);
        event.sigev_notify = SIGEV_THREAD_ID;
        event.sigev_signo = SIGPROF;
        event._sigev_un._tid = (pid_t)syscall(SYS_gettid);
        timer_t timer;
        const struct itimerspec every = {{0, 1000000}, {0, 1000000}};
        if (sigaction(SIGPROF, &action, NULL) || timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &timer) ||
            timer_settime(timer, 0, &every, NULL)) {
            fprintf(stderr, "cpu profile: cannot start the timer\n");
            cpu_state = 0;
            return;
        }
        FILE *f = fopen(getenv("PSYNX_CPU_PROFILE"), "w");
        if (f) {
            fprintf(f, "base %lx\n", (unsigned long)(uintptr_t)&main);
            fclose(f);
        }
        return;
    }
    if (++cpu_presents % 600u) return;
    const uint32_t end = cpu_written;
    FILE *f = fopen(getenv("PSYNX_CPU_PROFILE"), "a");
    if (!f) return;
    for (uint32_t i = cpu_flushed; i < end; i++) fprintf(f, "%lx\n", (unsigned long)cpu_samples[i]);
    fclose(f);
    cpu_flushed = end;
}
#else
void psych_cpu_sampler_tick(void) {}
#endif
