# Psychonauts for Nintendo Switch

Play the original **Psychonauts (2005)** on a Nintendo Switch that runs homebrew.

It runs on **your own copy** of the game from Steam: you copy the game's files to the SD card,
add one file from this page, and play. None of the game is included here.

---

## What you need

- ✅ A **Switch with homebrew** (Atmosphère and the Homebrew Menu; [switch.hacks.guide](https://switch.hacks.guide) shows how)
- ✅ **Psychonauts on Steam**, the Windows version, installed on a PC

---

## Install in 3 steps

**1. Download** [**psychonauts-nx.nro**](https://github.com/Ligux01/Psychonauts-nx/releases/latest) from the latest release.

**2. Copy the game.** In Steam, right-click **Psychonauts** → **Manage** → **Browse local files**.
Copy **everything** in the folder that opens into **`switch/psychonauts-nx`** on your SD card
(make that folder if it is not there).

**3. Add the port.** Put **`psychonauts-nx.nro`** in that same folder.

Your SD card now looks like this:

```
SD card
└── switch
    └── psychonauts-nx
        ├── psychonauts-nx.nro    ← from step 1
        ├── Psychonauts.exe       ┐
        ├── WorkResource          │ from your Steam folder (step 2)
        └── …                     ┘
```

## Play

1. Put the SD card in the Switch and start it with Atmosphère as usual.
2. **Hold R** while starting any game: the Homebrew Menu opens.
   *(Not from the Album: from there the game does not get enough memory.)*
3. Choose **Psychonauts-NX**. The first loading screen takes about 15 seconds.

**Controls** are laid out like other Switch ports: the **bottom** button (**B**) jumps and
confirms, the **right** button (**A**) goes back. The game shows Xbox letters, so its "A" means
your B and its "B" means your A. **+** opens the pause menu.
Use the **left stick** to move around the brain on the title screen. Once the notebook opens,
move the **left stick** to point and press it in (**L3**) to click.
For subtitles, open **Options → Sound** and click the subtitles setting.

**Saving** works as in the game. **Quit** with *Exit to Desktop* in the game's menu.

---

## Questions

**My PC saves?** With the game closed, copy the Steam folder's whole `profiles` folder beside
`Psychonauts.exe` on the SD card. Each profile needs its `Profile N- Name` file alongside
its numbered saves (`SavedGame0` through `SavedGame6`). The profile file records which slots
contain saves, so the game lists an individually downloaded checkpoint only after it has
been added to a profile. Switch saves live in `switch/psychonauts-nx/userdata`. An existing
profile file or save there takes precedence over the PC file with the same path. Back up
`userdata` before moving saves. For a separate PC profile, use a profile number that is free
on the Switch.

**How do I update?** Download the new `psychonauts-nx.nro` and replace the old one. Your saves stay.

**Is it safe for my Switch?** Yes. It only uses its own folder on the SD card, runs the Switch at
the speeds Nintendo's own games use (never faster), and writes saves safely: if the battery dies
while saving, your previous save is kept.

**How fast is it?** Since 0.5.6 the camp runs at about 40 FPS (30 in 0.5.5), without overclocking;
the busiest areas can still drop to about 22-25 FPS. The limit is the Switch's
processor running the game's own code, so graphics settings change little; it is being worked on.
If you overclock with sys-clk, the game keeps your higher speed. To save
what it can, the Switch starts with the low [performance preset](presets/performance/DisplaySettings.ini):
shadows, advanced shading, full-screen effects and anti-aliasing are off.

**I want the full graphics.** With the game closed, copy the
[full-effects preset](presets/full-effects/DisplaySettings.ini) to
`switch/psychonauts-nx/userdata/DisplaySettings.ini`. Any `DisplaySettings.ini` there replaces the
low default; delete it to go back.

**It stops at start.** Make sure the whole Steam folder was copied (step 2) and that it is the
Steam version (GOG, disc and Windows Store versions do not work).

**Found a crash or bug?**
1. **Don't start the game again yet.** Starting it again erases the log.
2. Copy **`switch/psychonauts-nx/psychonauts.log`** from your SD card to your computer.
3. [Open an issue](https://github.com/Ligux01/Psychonauts-nx/issues), attach the log, and say
   what you were doing (for example "talking to a guard in Thorney Towers").

If it happens every time at the same spot, also attach your `userdata` folder as a zip (your
saves), so it can be reproduced.

**Where do I get it?** Only from this page: **github.com/Ligux01/Psychonauts-nx**. It is free.
If someone sold it to you, or it came from somewhere else, it may be changed or out of date.

---

## Build it yourself (optional)

You do not need this: the release above is the same code. (The release is also compiled with a
speed profile recorded in test runs, which only fits a build made in the original folder, so a
build of your own runs a little slower.) To make it from your own copy
instead, on a Windows 10/11 PC with Psychonauts in Steam: download this page (green **Code**
button → **Download ZIP**), unzip it and double-click **`Build for Switch.bat`**. It installs
what it needs (Ubuntu inside Windows, about 2 GB), builds in about 25 minutes, and can copy the
result to your SD card. On Linux or WSL: `python3 tools/setup/build_for_switch.py` (`--help`).

## What is in this folder

| Folder | What it is |
|---|---|
| `runtime/` | The port itself: what runs on the Switch next to the game's own code |
| `tools/` | The programs that translate the game and build the Switch version |
| `manifests/` | Fixed data the build uses |
| `docs/`, `tests/`, `diagnostics/` | For developers: [how the port is made and checked](docs/DEVELOPERS.md) |

**Credits:** this port builds on SH2-NX, xboxrecomp, nfsmw-recomp, psychonauts-decomp, devkitPro and
more; see [THIRD_PARTY.md](THIRD_PARTY.md) for who made what. This project is not affiliated with
or endorsed by Double Fine or the makers of Psychonauts. Its own code is under the
[MIT license](LICENSE).
