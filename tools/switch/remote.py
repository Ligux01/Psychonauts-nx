#!/usr/bin/env python3
"""Test builds on the owner's Switch over the local network, without copying by hand.

Two homebrew tools on the console do the work:
  - the Homebrew Menu's network loader (open it with R held over a game, so the program gets the
    whole memory, then press Y): `send` sends an NRO and it starts at once (devkitPro's nxlink);
  - an FTP server (the sys-ftpd sysmodule, or the ftpd app): `log`, `get` and `put` copy files.

The console's address comes from PSYNX_SWITCH_IP or build/project/switch-remote.json
({"ip": "192.168.1.20", "ftp_port": 5000, "ftp_user": "", "ftp_password": ""}; not tracked).
Every write stays inside sdmc:/switch/psychonauts-nx/, or is the test NRO sdmc:/switch/psychonauts-nx-test.nro
(put refuses anything else): the Homebrew Menu lists one NRO per folder, the one named after it, so a
test build sits beside the folder; the program finds the game folder by its fixed path either way.

usage:
  remote.py send NRO [ARGS...]     start NRO through the network loader
  remote.py log [OUT]              copy psychonauts.log (default build/project/hardware-logs/remote/<time>/)
  remote.py get REMOTE_PATH OUT    copy one file, or a folder recursively (e.g. pgo)
  remote.py put LOCAL REMOTE_PATH  copy a file into the game folder (relative to it)
  remote.py test-nro NRO           copy a test build to sdmc:/switch/psychonauts-nx-test.nro
  remote.py ls [REMOTE_PATH]       list a folder of the game folder
"""
import ftplib, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GAME = '/switch/psychonauts-nx'
TEST_NRO = '/switch/psychonauts-nx-test.nro'
CONFIG = ROOT / 'build/project/switch-remote.json'


def config():
    c = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    if os.environ.get('PSYNX_SWITCH_IP'):
        c['ip'] = os.environ['PSYNX_SWITCH_IP']
    if not c.get('ip'):
        raise SystemExit('no Switch address: set PSYNX_SWITCH_IP or write %s' % CONFIG)
    return c


def ftp():
    c = config()
    f = ftplib.FTP()
    f.connect(c['ip'], int(c.get('ftp_port', 5000)), timeout=30)
    f.login(c.get('ftp_user') or 'anonymous', c.get('ftp_password') or '')
    f.set_pasv(True)
    return f


def inside(remote):
    path = os.path.normpath(GAME + '/' + remote.lstrip('/')) if not remote.startswith(GAME) else os.path.normpath(remote)
    if path != GAME and not path.startswith(GAME + '/'):
        raise SystemExit('%s is outside %s' % (remote, GAME))
    return path


def is_dir(f, path):
    here = f.pwd()
    try:
        f.cwd(path)
        return True
    except ftplib.error_perm:
        return False
    finally:
        f.cwd(here)


def fetch(f, path, out):
    if is_dir(f, path):
        out.mkdir(parents=True, exist_ok=True)
        for name in f.nlst(path):
            name = name.rsplit('/', 1)[-1]
            if name not in ('.', '..'):
                fetch(f, path + '/' + name, out / name)
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'wb') as handle:
        f.retrbinary('RETR ' + path, handle.write)
    print('got', path, '->', out, out.stat().st_size, 'bytes')


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print(__doc__)
        return
    command, rest = sys.argv[1], sys.argv[2:]
    if command == 'send':
        nxlink = ROOT / 'build/devkitpro/tools/bin/nxlink'
        nro = Path(rest[0]).resolve()
        # -a: the console's address (the WSL network does not pass the loader's broadcast search).
        # -p: the loader also saves the NRO on the card; as the test NRO, never over the owner's own.
        subprocess.run([str(nxlink), '-a', config()['ip'], '-p', TEST_NRO, str(nro),
                        *(['--args', ' '.join(rest[1:])] if rest[1:] else [])], check=True)
        return
    f = ftp()
    if command == 'log':
        out = Path(rest[0]) if rest else ROOT / 'build/project/hardware-logs/remote' / time.strftime('%Y%m%d-%H%M%S') / 'psychonauts.log'
        fetch(f, GAME + '/psychonauts.log', out)
    elif command == 'get':
        fetch(f, inside(rest[0]), Path(rest[1]))
    elif command == 'put':
        target = inside(rest[1])
        with open(rest[0], 'rb') as handle:
            f.storbinary('STOR ' + target, handle)
        print('put', rest[0], '->', target)
    elif command == 'test-nro':
        with open(rest[0], 'rb') as handle:
            f.storbinary('STOR ' + TEST_NRO, handle)
        local = Path(rest[0]).stat().st_size
        if f.size(TEST_NRO) != local:
            raise SystemExit('size differs after the copy')
        print('put', rest[0], '->', TEST_NRO, local, 'bytes')
    elif command == 'ls':
        for name in f.nlst(inside(rest[0]) if rest else GAME):
            print(name)
    else:
        raise SystemExit('unknown command ' + command)
    f.quit()


if __name__ == '__main__':
    main()
