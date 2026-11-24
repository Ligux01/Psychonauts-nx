#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t Handle, Result;
typedef struct {int unused;} PadState;
typedef struct {Handle handle;} Thread;
typedef struct {bool consoleInitialised;} PrintConsole;
typedef struct {uint64_t slots_configured,slots_requested;int cur_slot;unsigned is_connected,width,height,format,usage;} NWindow;
#define R_FAILED(x) ((x)!=0)
#define CUR_THREAD_HANDLE 0xffff8000u
#define Module_Libnx 345
#define LibnxError_IoError 10
#define LibnxError_BadGfxInit 15
#define MAKERESULT(m,d) ((m)|((d)<<9))
#define HidNpadStyleSet_NpadStandard 0
#define HidNpadButton_A 1
#define HidNpadButton_B 4
#define HidNpadButton_Plus 2
PrintConsole *consoleInit(void *);
void consoleExit(void *);
void consoleUpdate(void *);
void padConfigureInput(int,int);
void padInitializeDefault(PadState *);
void padUpdate(PadState *);
u64 padGetButtonsDown(PadState *);
bool appletMainLoop(void);
void svcSleepThread(uint64_t);
Thread *threadGetSelf(void);
Result threadClose(Thread *);
Result threadWaitForExit(Thread *);
Result nwindowReleaseBuffers(NWindow *);
NWindow *nwindowGetDefault(void);
_Noreturn void diagAbortWithResult(Result);
