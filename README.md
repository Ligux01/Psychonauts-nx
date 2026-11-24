# Psychonauts for Nintendo Switch

Play the original **Psychonauts (2005)** on a Nintendo Switch that runs homebrew.

There is no ready-made download: you make the Switch version yourself, from **your own Steam
copy** of the game, with one double-click. Nothing of the game is in this project or downloaded.

---

## What you need

- ✅ **Psychonauts on Steam**, installed on a **Windows 10 or 11** PC
  (only the Steam version works, not GOG, disc or Windows Store)
- ✅ **25 GB free** on the PC, and internet
- ✅ A **Switch with homebrew** (Atmosphère and the Homebrew Menu; set up with
  [switch.hacks.guide](https://switch.hacks.guide) if you do not have it)
- ✅ **6 GB free** on the Switch's SD card

---

## Step 1: Download

On this page, click the green **Code** button, then **Download ZIP**. Unzip it anywhere
(for example in Downloads).

## Step 2: Build

1. Open the unzipped folder and double-click **`Build for Switch.bat`**.
   - If Windows says *"Windows protected your PC"*: click **More info**, then **Run anyway**.
2. **The first time only**, it asks to install **Ubuntu** (a free helper from Microsoft that the
   build runs in). Type **Y**. When Ubuntu's window asks for a user name and password, choose
   any. If Windows asks to restart, restart, then double-click `Build for Switch.bat` again.
3. It asks for your **SD card's drive letter** (for example **E**). Type it if the card is in
   the PC; otherwise just press **Enter**.
4. **Wait** about 15 minutes (longer on a slow PC). It finds the game in Steam by itself.

When it is done, a folder called **`sdcard`** opens. If it stops, it tells you why and what to
do; then double-click `Build for Switch.bat` again and it carries on.

## Step 3: Copy to the SD card

*(Skip this if you typed the drive letter in Step 2.)*

Copy the **`switch`** folder from the `sdcard` folder to the top of your SD card. If the card
already has a `switch` folder, let Windows merge them.

## Step 4: Play

1. Put the SD card in the Switch and start it with Atmosphère as usual.
2. **Hold R** and start any game: the Homebrew Menu opens.
   *(Do not use the Album: from there the game does not get enough memory.)*
3. Choose **Psychonauts-NX**.

**Controls:** laid out like other Switch ports: the **bottom** button (**B**) jumps and confirms,
the **right** button (**A**) goes back. The game shows Xbox letters, so its "A" means your B and
its "B" means your A. **+** opens the pause menu.
**Saving:** as in the original game. **Quitting:** *Exit to Desktop* in the game's menu.

---

## Questions

**Is it safe for my Switch?**
Yes. It only uses the folder `/switch/psychonauts-nx` on the SD card. It runs the Switch at the
same speeds Nintendo's own games use, never faster. Saves are written safely: if the battery
dies while saving, your previous save is kept.

**It is slow in some places.** Busy areas can drop below 30 frames a second. It is being worked on.

**Where are my saves?** In `/switch/psychonauts-nx/userdata` on the SD card. Keep that folder
when you update.

**How do I update to a new version?** Download the new ZIP and do Steps 1-3 again. Your saves
stay.

**Something went wrong.** Report it with the file `/switch/psychonauts-nx/psychonauts.log` from
the SD card (or, if the build stopped, the message it showed).

**Can I build it on Linux?** Yes, if the game is installed on a Windows PC you can reach from
WSL: run `python3 tools/setup/build_for_switch.py` in this folder (`--help` lists the options).

---

## What is in this folder

You only need **`Build for Switch.bat`**. Everything else is used by it:

| Folder | What it is |
|---|---|
| `runtime/` | The port itself: what runs on the Switch next to the game's own code |
| `tools/` | The programs that translate the game and build the Switch version |
| `manifests/` | Fixed data the build uses |
| `docs/`, `tests/`, `diagnostics/` | For developers: [how the port is made and checked](docs/DEVELOPERS.md) |

The build creates `game/` (your copy of the game), `references/` and `build/`; they stay on your PC.

**Credits:** this port builds on SH2-NX, xboxrecomp, nfsmw-recomp, psychonauts-decomp, devkitPro and
more; see [THIRD_PARTY.md](THIRD_PARTY.md) for who made what. This project is not affiliated with
or endorsed by the makers of Psychonauts. Its own code is under the [MIT license](LICENSE).
