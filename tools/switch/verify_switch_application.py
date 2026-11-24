#!/usr/bin/env python3
"""Check the separate application artifact and retain the physical CRT baseline."""
import json,sys
from pathlib import Path
if __package__ in(None,""):sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from tools.switch.prepare_switch_application import BUILD
from tools.switch.verify_switch_startup import verify
from tools.switch import prepare_switch_startup as S
if __name__=="__main__":
    preparation=json.loads((BUILD/"preparation.json").read_text())
    if preparation.get("window_wire",[])[:4]!=[1,1,4,4]:
        raise ValueError("Missing original window/callback execution evidence")
    old=S.W.V.ROOT/"build/switch-application/psychonauts-application.nro"
    if S.W.V.digest(old)!="6cbe6f13a695a0ba519c6863ffe3df2f43a17933f54ba698bf8e6297ca60ba87":
        raise ValueError("Physically tested application NRO changed")
    verify(destination=BUILD,nro_name="psychonauts-application-display.nro",expected_title="Psychonauts-NX Application")
