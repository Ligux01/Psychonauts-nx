// Direct3D 9 shader bytecode to OpenGL 4.3 GLSL.
//
// The front end emits Vulkan-flavoured GLSL 4.50. OpenGL needs four changes:
//   1. the version line becomes "#version 430 core";
//   2. descriptor sets do not exist, so "set = 0, " is dropped;
//   3. samplers move from bindings 4.. to texture units 0.., because uniform
//      blocks and texture units are numbered separately in OpenGL;
//   4. the stage's uniform blocks c, P and F get a vs_ or ps_ prefix, so that a
//      vertex and a pixel stage can be linked into one program.
#include "d3d9_shader_glsl.h"
#include <cstdio>
#include <cstring>
#include <string>

// The adjustments are plain scans, not std::regex: on the Switch, regex matching over each of
// the game's ~500 shaders kept the first frame waiting (2026-11-20). Each scan gives what the
// regular expression in its comment gave (ECMAScript \b, \s and \w over ASCII text), which
// tests/test_d3d9_shader_glsl_scan.py checks against std::regex.

namespace {

void explain(char *why, size_t why_size, const char *text) {
    if (why && why_size) std::snprintf(why, why_size, "%s", text);
}

void replace_all(std::string &text, const std::string &from, const std::string &to) {
    for (size_t at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size())) {
        text.replace(at, from.size(), to);
    }
}

bool is_word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}
bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'; }
bool is_digit(char c) { return c >= '0' && c <= '9'; }
size_t skip_spaces(const std::string &text, size_t at) {
    while (at < text.size() && is_space(text[at])) at++;
    return at;
}
// Length of the literal `word` at `at`, or 0.
size_t literal(const std::string &text, size_t at, const char *word) {
    const size_t n = std::strlen(word);
    return text.compare(at, n, word) == 0 ? n : 0;
}

// regex_replace(text, \bset\s*=\s*0\s*,\s*, "")
void drop_descriptor_sets(std::string &text) {
    std::string result;
    size_t copied = 0;
    for (size_t at = text.find("set"); at != std::string::npos; at = text.find("set", at + 1)) {
        if (at < copied || (at > 0 && is_word(text[at - 1]))) continue;
        size_t end = skip_spaces(text, at + 3);
        if (end >= text.size() || text[end] != '=') continue;
        end = skip_spaces(text, end + 1);
        if (end >= text.size() || text[end] != '0') continue;
        end = skip_spaces(text, end + 1);
        if (end >= text.size() || text[end] != ',') continue;
        end = skip_spaces(text, end + 1);
        result.append(text, copied, at - copied);
        copied = end;
    }
    if (!copied) return;
    result.append(text, copied, std::string::npos);
    text.swap(result);
}

// regex_replace(text, \bNAME\b, prefix + NAME) for a one-letter NAME.
void prefix_name(std::string &text, char name, const std::string &prefix) {
    std::string result;
    size_t copied = 0;
    for (size_t at = text.find(name); at != std::string::npos; at = text.find(name, at + 1)) {
        if ((at > 0 && is_word(text[at - 1])) || (at + 1 < text.size() && is_word(text[at + 1]))) continue;
        result.append(text, copied, at - copied);
        result += prefix;
        result += name;
        copied = at + 1;
    }
    if (!copied) return;
    result.append(text, copied, std::string::npos);
    text.swap(result);
}

// Rewrites every sampler declaration to its texture unit. False if one is not at binding 4+index.
// Declarations: layout\(binding\s*=\s*(\d+)\) uniform (sampler\w+) tx(\d+)
bool move_samplers(std::string &text) {
    std::string result;
    size_t copied = 0;
    for (size_t at = text.find("layout(binding"); at != std::string::npos;) {
        size_t end = skip_spaces(text, at + 14);
        size_t binding_at = 0, binding_end = 0, type_at = 0, type_end = 0, index_at = 0, index_end = 0;
        bool match = false;
        if (end < text.size() && text[end] == '=') {
            binding_at = end = skip_spaces(text, end + 1);
            while (end < text.size() && is_digit(text[end])) end++;
            binding_end = end;
            size_t n;
            if (binding_end > binding_at && (n = literal(text, end, ") uniform sampler"))) {
                type_at = end + 10;
                end += n;
                const size_t word_at = end;
                while (end < text.size() && is_word(text[end])) end++;
                type_end = end;
                if (end > word_at && (n = literal(text, end, " tx"))) {
                    index_at = end += n;
                    while (end < text.size() && is_digit(text[end])) end++;
                    index_end = end;
                    match = index_end > index_at;
                }
            }
        }
        if (!match) {
            at = text.find("layout(binding", at + 1);
            continue;
        }
        const unsigned long binding = std::stoul(text.substr(binding_at, binding_end - binding_at));
        const unsigned long index = std::stoul(text.substr(index_at, index_end - index_at));
        if (binding != 4 + index) return false;
        result.append(text, copied, at - copied);
        result += "layout(binding = " + std::to_string(index) + ") uniform " + text.substr(type_at, type_end - type_at) +
                  " tx" + std::to_string(index);
        copied = index_end;
        at = text.find("layout(binding", index_end);
    }
    result.append(text, copied, std::string::npos);
    text.swap(result);
    return true;
}

}  // namespace

extern "C" int psych_d9_shader_glsl(const unsigned char *bytecode, size_t size, char *out, size_t out_size,
                                    ShaderInfo *info, char *why, size_t why_size) noexcept {
    return psych_d9_shader_glsl_variant(bytecode, size, 0, out, out_size, info, why, why_size);
}

extern "C" int psych_d9_shader_glsl_variant(const unsigned char *bytecode, size_t size, uint32_t cube_mask, char *out,
                                            size_t out_size, ShaderInfo *info, char *why, size_t why_size) noexcept {
    try {
        if (!bytecode || !out || !info || size > 65536) {
            explain(why, why_size, "bounded bytecode and output buffers required");
            return 0;
        }
        std::string text(1024 * 1024, '\0');
        if (!psynx_shader_translate_v3(bytecode, size, cube_mask, &text[0], text.size(), info, sizeof *info, why, why_size)) return 0;
        text.resize(std::strlen(text.c_str()));
        replace_all(text, "#version 450", "#version 430 core");
        drop_descriptor_sets(text);
        if (!move_samplers(text)) {
            explain(why, why_size, "Sampler layout drift");
            return 0;
        }
        const std::string prefix = info->pixel ? "ps_" : "vs_";
        for (const char name : {'c', 'P', 'F'}) prefix_name(text, name, prefix);
        if (text.size() + 1 > out_size) {
            explain(why, why_size, "GLSL output buffer too small");
            return 0;
        }
        std::memcpy(out, text.c_str(), text.size() + 1);
        return 1;
    } catch (...) {
        explain(why, why_size, "GLSL adjustment failed");
        return 0;
    }
}
