/* Starts the game for the M3 graphics reference: PSYNX_EXE (a copy of the unmodified
 * Psychonauts.exe beside the logging d3d9.dll) with the port's command line
 * "Psychonauts.exe -nosound" and PSYNX_CWD (the game folder) as its current directory.
 * Waits up to PSYNX_TIMEOUT_MS, ends the game if it is still running, and prints
 * {"exit_code": N, "timed_out": B}. The environment is passed on to the game.
 * Freestanding: no C library. Build: tools/windows/capture_d3d9_reference.py. */
#include <windows.h>

static void print(const char *text) {
    DWORD n = 0, written;
    while (text[n]) ++n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, n, &written, NULL);
}

static void print_number(DWORD value) {
    char digits[12];
    int i = 11;
    digits[i] = 0;
    do { digits[--i] = (char)('0' + value % 10); value /= 10; } while (value);
    print(digits + i);
}

void launcher_entry(void) {
    static char exe[1024], cwd[1024], timeout_text[16];
    static char command[] = "Psychonauts.exe -nosound";
    if (!GetEnvironmentVariableA("PSYNX_EXE", exe, sizeof exe) || !GetEnvironmentVariableA("PSYNX_CWD", cwd, sizeof cwd))
        ExitProcess(90);
    DWORD timeout = 60000, n = GetEnvironmentVariableA("PSYNX_TIMEOUT_MS", timeout_text, sizeof timeout_text);
    if (n && n < sizeof timeout_text) {
        timeout = 0;
        for (DWORD i = 0; i < n; ++i) timeout = timeout * 10 + (DWORD)(timeout_text[i] - '0');
    }
    /* The game's DLLs live in the game folder, not beside the copied executable, and
     * dependent DLLs (OPENAL32.DLL for the audio driver) are not found through a UNC current
     * directory: put the game folder first on the PATH the game inherits. */
    static char path[32768];
    DWORD c = 0, p = GetEnvironmentVariableA("PATH", 0, 0);
    while (cwd[c]) ++c;
    if (c + 1 + p >= sizeof path) ExitProcess(92);
    for (DWORD i = 0; i < c; ++i) path[i] = cwd[i];
    path[c] = ';';
    GetEnvironmentVariableA("PATH", path + c + 1, sizeof path - c - 1);
    if (!SetEnvironmentVariableA("PATH", path)) ExitProcess(93);
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    for (unsigned i = 0; i < sizeof startup; ++i) ((char *)&startup)[i] = 0;
    startup.cb = sizeof startup;
    if (!CreateProcessA(exe, command, NULL, NULL, FALSE, 0, NULL, cwd, &startup, &process)) {
        print("{\"create_process_error\": ");
        print_number(GetLastError());
        print("}\n");
        ExitProcess(91);
    }
    int timed_out = WaitForSingleObject(process.hProcess, timeout) == WAIT_TIMEOUT;
    if (timed_out) {
        TerminateProcess(process.hProcess, 0xDEAD);
        WaitForSingleObject(process.hProcess, 10000);
    }
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    print("{\"exit_code\": ");
    print_number(code);
    print(timed_out ? ", \"timed_out\": true}\n" : ", \"timed_out\": false}\n");
    ExitProcess(0);
}
