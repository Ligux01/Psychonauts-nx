#!/usr/bin/env python3
"""Identical SD-loader driver, real SDL provider, x86_64 and ARM64/QEMU."""
import sys
from pathlib import Path
if __package__ in(None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch.prepare_switch_application import BUILD
from tools.switch.preflight_switch_startup import run
from tools.graphics.window_host import WindowHost
if __name__=="__main__":
    try:
        with WindowHost():run(destination=BUILD,diagnostic="switch_application")
    except Exception:
        import traceback
        BUILD.mkdir(parents=True,exist_ok=True);(BUILD/"preflight-error.txt").write_text(traceback.format_exc())
        print("Application preflight failed: build/switch-application/preflight-error.txt",file=sys.stderr);sys.exit(1)
