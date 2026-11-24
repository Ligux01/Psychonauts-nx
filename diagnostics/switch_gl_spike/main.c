#include <GL/glcorearb.h>
#include <SDL2/SDL.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __SWITCH__
#include <switch.h>
#endif
#include "samples.h"

uint32_t sh2_window_create(const char *, uint32_t, uint32_t);
uint32_t sh2_window_destroy(uint32_t);

#define GL_FUNCTIONS(X) \
    X(GETSTRING, GetString) X(GETINTEGERV, GetIntegerv) X(GETERROR, GetError) \
    X(CREATESHADER, CreateShader) X(SHADERSOURCE, ShaderSource) \
    X(COMPILESHADER, CompileShader) X(GETSHADERIV, GetShaderiv) \
    X(GETSHADERINFOLOG, GetShaderInfoLog) X(DELETESHADER, DeleteShader) \
    X(CREATEPROGRAM, CreateProgram) X(ATTACHSHADER, AttachShader) \
    X(LINKPROGRAM, LinkProgram) X(GETPROGRAMIV, GetProgramiv) \
    X(GETPROGRAMINFOLOG, GetProgramInfoLog) X(DELETEPROGRAM, DeleteProgram) \
    X(USEPROGRAM, UseProgram) X(GENVERTEXARRAYS, GenVertexArrays) \
    X(BINDVERTEXARRAY, BindVertexArray) X(DELETEVERTEXARRAYS, DeleteVertexArrays) \
    X(GENBUFFERS, GenBuffers) X(BINDBUFFER, BindBuffer) X(BUFFERDATA, BufferData) \
    X(BINDBUFFERBASE, BindBufferBase) X(DELETEBUFFERS, DeleteBuffers) \
    X(VERTEXATTRIBPOINTER, VertexAttribPointer) X(ENABLEVERTEXATTRIBARRAY, EnableVertexAttribArray) \
    X(VIEWPORT, Viewport) X(CLEARCOLOR, ClearColor) X(CLEAR, Clear) \
    X(DRAWARRAYS, DrawArrays) X(READPIXELS, ReadPixels)

#define DECLARE(type, name) static PFNGL##type##PROC gl##name;
GL_FUNCTIONS(DECLARE)
#undef DECLARE

static FILE *logfile;

static int load_gl(void)
{
#define LOAD(type, name) \
    gl##name = (PFNGL##type##PROC)SDL_GL_GetProcAddress("gl" #name); \
    if (!gl##name) { \
        fprintf(logfile, "missing entry gl%s\n", #name); \
        return 0; \
    }
    GL_FUNCTIONS(LOAD)
#undef LOAD
    return 1;
}

static GLuint compile(GLenum type, const char *source)
{
    GLuint shader = glCreateShader(type);
    GLint ok = GL_FALSE;
    glShaderSource(shader, 1, &source, NULL);
    glCompileShader(shader);
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char info[4096] = {0};
        glGetShaderInfoLog(shader, sizeof(info), NULL, info);
        fprintf(logfile, "compile stage=0x%x: %s\n", type, info);
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

static GLuint link_sample(size_t index)
{
    fprintf(logfile, "compile and link %s\n", samples[index].name);
    fflush(logfile);
    GLuint vs = compile(GL_VERTEX_SHADER, samples[index].vs);
    GLuint ps = compile(GL_FRAGMENT_SHADER, samples[index].ps);
    GLuint program = 0;
    if (vs && ps) {
        GLint ok = GL_FALSE;
        program = glCreateProgram();
        glAttachShader(program, vs);
        glAttachShader(program, ps);
        glLinkProgram(program);
        glGetProgramiv(program, GL_LINK_STATUS, &ok);
        if (!ok) {
            char info[4096] = {0};
            glGetProgramInfoLog(program, sizeof(info), NULL, info);
            fprintf(logfile, "link: %s\n", info);
            glDeleteProgram(program);
            program = 0;
        }
    }
    glDeleteShader(vs);
    glDeleteShader(ps);
    return program;
}

static void uniform_block(GLuint buffer, GLuint binding, size_t size, const void *data)
{
    glBindBuffer(GL_UNIFORM_BUFFER, buffer);
    glBufferData(GL_UNIFORM_BUFFER, size, data, GL_STATIC_DRAW);
    glBindBufferBase(GL_UNIFORM_BUFFER, binding, buffer);
}

static int draw(SDL_Window *window, GLuint program)
{
    const float vertices[][4] = {{-.75f, -.75f, 0, 1}, {.75f, -.75f, 0, 1}, {0, .75f, 0, 1}};
    const struct {
        float half_pixel[4], scale[16][4];
        GLint bgra[4];
    } vs_params = {.scale = {{1, 1, 1, 1}, {1, 1, 1, 1}}};
    const struct {
        float alpha_ref;
        GLint alpha_func, fog_mode, pad;
        float fog[8];
    } ps_params = {.alpha_func = 8};
    GLuint vao, buffers[4];
    glGenVertexArrays(1, &vao);
    glBindVertexArray(vao);
    glGenBuffers(4, buffers);
    glBindBuffer(GL_ARRAY_BUFFER, buffers[0]);
    glBufferData(GL_ARRAY_BUFFER, sizeof(vertices), vertices, GL_STATIC_DRAW);
    glVertexAttribPointer(0, 4, GL_FLOAT, GL_FALSE, 0, NULL);
    glEnableVertexAttribArray(0);
    uniform_block(buffers[1], 1, sizeof(vs_params), &vs_params);
    uniform_block(buffers[2], 2, sizeof(draw_constants), draw_constants);
    uniform_block(buffers[3], 3, sizeof(ps_params), &ps_params);

    int width, height;
    SDL_GL_GetDrawableSize(window, &width, &height);
    glViewport(0, 0, width, height);
    glClearColor(0, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glUseProgram(program);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    unsigned char center[4] = {0}, corner[4] = {0};
    glReadPixels(width / 2, height / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, center);
    glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, corner);
    glUseProgram(0);
    glDeleteVertexArrays(1, &vao);
    glDeleteBuffers(4, buffers);
    GLenum error = glGetError();
    fprintf(logfile, "draw %dx%d center=%u,%u,%u corner=%u,%u,%u gl_error=0x%x\n",
            width, height, center[0], center[1], center[2], corner[0], corner[1], corner[2], error);
    if (width <= 0 || height <= 0 || error != GL_NO_ERROR)
        return 0;
    for (size_t i = 0; i < 3; i++)
        if (abs(center[i] - expected_rgb[i]) > 1 || corner[i] != 0)
            return 0;
    return 1;
}

static int run(SDL_Window *window)
{
    if (!load_gl())
        return 0;
    GLint major = 0, minor = 0, profile = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &major);
    glGetIntegerv(GL_MINOR_VERSION, &minor);
    glGetIntegerv(GL_CONTEXT_PROFILE_MASK, &profile);
    fprintf(logfile, "GL=%s GLSL=%s renderer=%s profile=0x%x\n",
            glGetString(GL_VERSION), glGetString(GL_SHADING_LANGUAGE_VERSION),
            glGetString(GL_RENDERER), (unsigned)profile);
    if ((major < 4 || (major == 4 && minor < 3)) || !(profile & GL_CONTEXT_CORE_PROFILE_BIT))
        return 0;

    int passed = 1;
    for (size_t i = 0; i < sizeof(samples) / sizeof(*samples); i++) {
        GLuint program = link_sample(i);
        if (!program) {
            passed = 0;
            continue;
        }
        if (i == 0 && !draw(window, program))
            passed = 0;
        glDeleteProgram(program);
    }
    if (!passed || glGetError() != GL_NO_ERROR)
        return 0;
    fprintf(logfile, "swap begin\n");
    fflush(logfile);
    SDL_ClearError();
    SDL_GL_SwapWindow(window);
    const char *error = SDL_GetError();
    if (*error) {
        fprintf(logfile, "swap failed: %s\n", error);
        return 0;
    }
    fprintf(logfile, "swap returned; draw readback passed\n");
    fflush(logfile);
    return 1;
}

int main(void)
{
#ifdef __SWITCH__
    char path[128];
    snprintf(path, sizeof(path), "sdmc:/switch/psychonauts-m3-gl-spike/gl-spike-v1-%" PRIu64 ".log",
             armGetSystemTick());
    logfile = fopen(path, "wx");
    if (!logfile)
        diagAbortWithResult(MAKERESULT(Module_Libnx, LibnxError_IoError));
#else
    logfile = stdout;
#endif
    fprintf(logfile, "Psychonauts M3 GL spike v1\nwindow create begin\n");
    fflush(logfile);
    uint32_t id = sh2_window_create("Psychonauts M3 GL spike v1", 1280, 720);
    int passed = 0;
    SDL_GLContext context = NULL;
    if (id) {
        SDL_Window *window = SDL_GetWindowFromID(id);
        fprintf(logfile, "GL 4.3 core context create begin\n");
        fflush(logfile);
        if (SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 4) == 0 &&
            SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3) == 0 &&
            SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE) == 0)
            context = SDL_GL_CreateContext(window);
        if (context)
            passed = run(window);
        else
            fprintf(logfile, "GL context failed: %s\n", SDL_GetError());
    } else {
        fprintf(logfile, "window create failed: %s\n", SDL_GetError());
    }
#ifdef __SWITCH__
    if (passed) {
        PadState pad;
        padConfigureInput(1, HidNpadStyleSet_NpadStandard);
        padInitializeDefault(&pad);
        while (appletMainLoop()) {
            padUpdate(&pad);
            if (padGetButtonsDown(&pad) & HidNpadButton_Plus)
                break;
            svcSleepThread(16000000);
        }
    }
#endif
    fprintf(logfile, "cleanup begin\n");
    fflush(logfile);
    if (context)
        SDL_GL_DeleteContext(context);
    if (id) {
        if (!sh2_window_destroy(id)) {
            fprintf(logfile, "SH2 window cleanup or EGL thread release failed\n");
            passed = 0;
        }
    } else {
        SDL_Quit();
    }
    fprintf(logfile, "probe result=%s; returning to launcher\n", passed ? "PASS" : "FAIL");
#ifdef __SWITCH__
    if (fclose(logfile))
        return 1;
#endif
    return passed ? 0 : 1;
}
