"""The OpenGL adjustments of runtime/d3d9/d3d9_shader_glsl.cpp are plain scans; each must give
what the std::regex it replaced gave. Checked on generated text full of near misses and on
every shader of the game folder (game/), when it is present."""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROGRAM = r'''
#include "runtime/d3d9/d3d9_shader_glsl.cpp"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <random>
#include <regex>
#include <vector>

static bool reference_move(std::string &text) {
    static const std::regex declaration(R"(layout\(binding\s*=\s*(\d+)\) uniform (sampler\w+) tx(\d+))");
    std::string result;
    size_t copied = 0;
    for (auto match = std::sregex_iterator(text.begin(), text.end(), declaration); match != std::sregex_iterator(); ++match) {
        const unsigned long binding = std::stoul((*match)[1].str()), index = std::stoul((*match)[3].str());
        if (binding != 4 + index) return false;
        result.append(text, copied, static_cast<size_t>(match->position()) - copied);
        result += "layout(binding = " + std::to_string(index) + ") uniform " + (*match)[2].str() + " tx" + std::to_string(index);
        copied = static_cast<size_t>(match->position() + match->length());
    }
    result.append(text, copied, std::string::npos);
    text.swap(result);
    return true;
}

// The whole adjustment both ways; 0 when they agree.
static int compare(const std::string &input, bool pixel) {
    std::string a = input, b = input;
    replace_all(a, "#version 450", "#version 430 core");
    replace_all(b, "#version 450", "#version 430 core");
    a = std::regex_replace(a, std::regex(R"(\bset\s*=\s*0\s*,\s*)"), "");
    drop_descriptor_sets(b);
    if (a != b) return 1;
    const bool ma = reference_move(a), mb = move_samplers(b);
    if (ma != mb) return 2;
    if (!ma) return 0;
    if (a != b) return 3;
    const std::string prefix = pixel ? "ps_" : "vs_";
    for (const char *name : {"c", "P", "F"}) a = std::regex_replace(a, std::regex(std::string("\\b") + name + "\\b"), prefix + name);
    for (const char name : {'c', 'P', 'F'}) prefix_name(b, name, prefix);
    return a != b ? 4 : 0;
}

int main(int argc, char **argv) {
    // Generated text: fragments of the patterns with every near miss, joined at random.
    static const char *const pieces[] = {
        "set", "set ", "set=", " = ", "=", "0", "00", " ,", ",", ", ", "\t", "\n", "\v", "\f", "\r", "x", "_", "9",
        "reset", "set_", "layout(binding", "layout(binding = ", "layout(binding=", "4", "5", "12", "8", ")", ") uniform ",
        "sampler", "sampler2D", "samplerCube", "sampler_", " tx", "tx", "0", "1", "8", " tx0", " tx1", "c", "P", "F", "cc",
        "c.x", "(c)", "c[", "P_", "_F", "vs_c", "a c b", ";", "{", "}", "uniform c", "#version 450", " ", "binding",
    };
    std::mt19937 random(20261120u);
    unsigned checked = 0, failed = 0;
    for (unsigned n = 0; n < 50000; n++) {
        std::string text;
        const unsigned count = 1 + random() % 24;
        for (unsigned k = 0; k < count; k++) text += pieces[random() % (sizeof pieces / sizeof *pieces)];
        const int result = compare(text, random() & 1);
        checked++;
        if (result) {
            if (failed++ < 5) std::printf("generated text differs (%d): [%s]\n", result, text.c_str());
        }
    }
    // The game's shaders, translated as the host translates them.
    for (int i = 1; i < argc; i++) {
        std::ifstream file(argv[i], std::ios::binary);
        std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        for (uint32_t cube_mask : {0u, 1u, 0xfu}) {
            ShaderInfo info{};
            char why[256] = {0};
            std::string text(1024 * 1024, '\0');
            if (!psynx_shader_translate_v3(bytes.data(), bytes.size(), cube_mask, &text[0], text.size(), &info, sizeof info, why, sizeof why))
                continue;
            text.resize(std::strlen(text.c_str()));
            const int result = compare(text, info.pixel);
            checked++;
            if (result) {
                if (failed++ < 5) std::printf("shader %s mask %u differs (%d)\n", argv[i], cube_mask, result);
            }
        }
    }
    std::printf("checked %u, differ %u\n", checked, failed);
    return failed != 0;
}
'''


class GlslScanMatchesRegex(unittest.TestCase):
    def test_scans_match_regex(self):
        sources = [ROOT / "tools/graphics/shaders/frontend.cpp", ROOT / "tools/graphics/shaders/vendor/d3d9_shader.cpp",
                   ROOT / "tools/graphics/shaders/vendor/d3d9_shadergen.cpp"]
        shaders = sorted((ROOT / "game/WorkResource/VertexShaders").rglob("*.vpo")) + \
            sorted((ROOT / "game/WorkResource/PixelShaders").rglob("*.fpo"))
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as folder:
            test = Path(folder) / "scan.cpp"
            test.write_text(PROGRAM)
            binary = Path(folder) / "scan"
            subprocess.run(["g++", "-std=c++17", "-O1", "-I", str(ROOT), "-o", str(binary), str(test), *map(str, sources)],
                           check=True, capture_output=True)
            run = subprocess.run([str(binary), *map(str, shaders)], capture_output=True, text=True, timeout=1200)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("differ 0", run.stdout)


if __name__ == "__main__":
    unittest.main()
