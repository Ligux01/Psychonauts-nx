"""DeleteFileA of a save that only the game folder holds (Switch v36 stopped there, 2026-11-21):
the game folder stays unchanged, the overlay lists the file in .nx-deleted, every lookup then
finds it missing, and the game's next write of the file takes it off the list."""
import json, os, struct, subprocess, unittest
from pathlib import Path
from tools.contracts import userdata_contract as U
from tools.validation import validate_recomp as V
from tools.pipeline.arm64_audit import target_settings
from tools.contracts.cpp_startup_contract import PROJECT_SERVICES

SAVE = "Profiles/Profile 1/SavedGame0"

def header(attributes, size=0):
    return [*struct.pack("<I", attributes), *[0] * 24, *struct.pack("<II", 0, size)]

PROBE = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>
#include <limits.h>
#include <setjmp.h>
static unsigned char mem[1048576];
static jmp_buf stopped;
static uint32_t g_fs_base=0x1000,process_crt_target=0;
#define PROCESS_CRT 0x2000u
#define PSYCHONAUTS_BUILD_ROOT BUILD_ROOT
#define XBOX_PTR(a) ((uintptr_t)(mem+(a)))
#define MEM8(a) (*(uint8_t *)XBOX_PTR(a))
#define MEM16(a) (*(uint16_t *)XBOX_PTR(a))
#define MEM32(a) (*(uint32_t *)XBOX_PTR(a))
_Noreturn static void rt_fatal(const char *text,...){(void)text;exit(89);}
static int process_access(uint32_t a,uint32_t n,unsigned flags){(void)flags;return a<sizeof mem&&n<=sizeof mem-a;}
static const char *cpp_checked_string(uint32_t a,unsigned n){if(!process_access(a,n,1)||!memchr(mem+a,0,n))exit(91);return (char *)mem+a;}
_Noreturn static void lock_stop_at(unsigned a,unsigned b){(void)b;longjmp(stopped,(int)a);}
#include <fcntl.h>
#include <unistd.h>
/* The console's SD card refuses a rename onto an existing file (hardware v38): so does this probe. */
static int probe_renameat(int a,const char *from,int b,const char *to){
 struct stat st;if(!fstatat(b,to,&st,AT_SYMLINK_NOFOLLOW)){errno=EEXIST;return -1;}
 return (renameat)(a,from,b,to);}
#define renameat(a,from,b,to) probe_renameat(a,from,b,to)
#define SH2_USERDATA_SERVICES 1
#define SH2_DIRECTORY_SERVICES 1
#include "file_fixture.h"
#include "directory_fixture.h"
static void name(const char *text){snprintf((char *)mem+0x3000,260,"C:\\Psychonauts\\%s",text);for(char *p=(char *)mem+0x3000;*p;p++)if(*p=='/')*p='\\';}
static void row(const char *label,uint32_t value){printf("%s %u %u\n",label,value,MEM32(g_fs_base+0x34));MEM32(g_fs_base+0x34)=1234;}
int main(int argc,char **argv){
 strcpy((char *)mem+PROCESS_CRT+0x600,"C:\\Psychonauts");MEM32(g_fs_base+0x34)=1234;
 const char *step=argv[1];int k=setjmp(stopped);if(k){printf("stop %d\n",k);return 0;}
 uint32_t read[7]={0x3000,0x80000000u,1,0,3,0x80,0},write[7]={0x3000,0x40000000u,0,0,2,0x80,0},one[2]={0,0};
 if(!strcmp(step,"delete")){
  name("%SAVE%");row("attributes",cpp_attributes(0x3000));
  row("delete",cpp_userdata_delete(0x3000));
  row("attributes",cpp_attributes(0x3000));
  row("again",cpp_userdata_delete(0x3000));
  row("open",cpp_open_userdata(read));
  name("Profiles/Profile 1/*");row("find",cpp_find_first(0x3000,0x5000));
 }else if(!strcmp(step,"after")){ /* a new run: the list was kept */
  name("%SAVE%");row("attributes",cpp_attributes(0x3000));row("open",cpp_open_userdata(read));
 }else if(!strcmp(step,"write")){
  name("%SAVE%");uint32_t h=cpp_open_userdata(write);row("create",h!=0xffffffffu);one[0]=h;cpp_userdata_service(3,one);
  row("attributes",cpp_attributes(0x3000));
  name("Profiles/Profile 1/*");row("find",cpp_find_first(0x3000,0x5000));printf("found %s\n",(char *)mem+0x5000+44);
 }else if(!strcmp(step,"update")){ /* OPEN_EXISTING for writing: the game's file, copied in first */
  uint32_t update[7]={0x3000,0x40000000u,0,0,3,0x80,0};
  name("%SAVE%");uint32_t h=cpp_open_userdata(update);row("open",h!=0xffffffffu);
  memcpy(mem+0x4000,"XY",2);uint32_t io[5]={h,0x4000,2,0x5000,0};row("write",cpp_userdata_io(io,1));
  one[0]=h;cpp_userdata_service(3,one);
 }else if(!strcmp(step,"cut")){ /* a save cut off before CloseHandle (power loss, forced close) */
  name("%SAVE%");uint32_t h=cpp_open_userdata(write);row("create",h!=0xffffffffu);
  memcpy(mem+0x4000,"NEW!",4);uint32_t io[5]={h,0x4000,4,0x5000,0};row("write",cpp_userdata_io(io,1));
  name("Profiles/Profile 1/*");row("find",cpp_find_first(0x3000,0x5000));printf("found %s\n",(char *)mem+0x5000+44);
  fflush(stdout);_exit(0);
 }else if(!strcmp(step,"shared")){ /* a second handle while the first still writes sees its bytes */
  uint32_t both[7]={0x3000,0x40000000u,3,0,2,0x80,0},reader[7]={0x3000,0x80000000u,3,0,3,0x80,0};
  name("%SAVE%");uint32_t h=cpp_open_userdata(both);row("create",h!=0xffffffffu);
  memcpy(mem+0x4000,"ABCD",4);uint32_t io[5]={h,0x4000,4,0x5000,0};row("write",cpp_userdata_io(io,1));
  uint32_t r=cpp_open_userdata(reader);row("open",r!=0xffffffffu);
  uint32_t in[5]={r,0x4100,4,0x5000,0};row("read",cpp_userdata_io(in,0));printf("bytes %.4s\n",(char *)mem+0x4100);
  one[0]=h;cpp_userdata_service(3,one);row("still",cpp_userdata_io(in,0));
  one[0]=r;cpp_userdata_service(3,one);
 }else if(!strcmp(step,"live")){ /* PSYNX_LIVE_PROFILES=1: the player's own profile files */
  name("Profiles/Profile 1/*");uint32_t h=cpp_find_first(0x3000,0x5000);row("find",h!=0xffffffffu);
  if(h!=0xffffffffu){printf("found %s\n",(char *)mem+0x5000+44);while(cpp_find_next(h,0x5000))printf("found %s\n",(char *)mem+0x5000+44);}
  name("%SAVE%");row("attributes",cpp_attributes(0x3000));
  name("Profiles/Profile 1/SavedGame3");row("attributes",cpp_attributes(0x3000));
  name("Top.txt");row("attributes",cpp_attributes(0x3000));
  uint32_t update[7]={0x3000,0x40000000u,0,0,3,0x80,0};
  name("Profiles/Profile 1/SavedGame3");uint32_t f=cpp_open_userdata(update);row("open",f!=0xffffffffu);
  memcpy(mem+0x4000,"XY",2);uint32_t io[5]={f,0x4000,2,0x5000,0};row("write",cpp_userdata_io(io,1));
  one[0]=f;cpp_userdata_service(3,one);
 }else if(!strcmp(step,"top")){name("Top.txt");row("delete",cpp_userdata_delete(0x3000));
 }else if(!strcmp(step,"open-read")){
  name("%SAVE%");char path[1200];snprintf(path,sizeof path,"%s/%s",getenv("PSYCHONAUTS_GAME_ROOT"),"%SAVE%");
  unsigned slot=0;cpp_files[slot].file=fopen(path,"rb");cpp_files[slot].userdata=0;snprintf(cpp_files[slot].host,sizeof cpp_files[slot].host,"%s",path);
  row("delete",cpp_userdata_delete(0x3000));
 }
 return 0;}
""".replace("%SAVE%", SAVE)

class UserdataDelete(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = V.ROOT / "build/test-work/userdata-tests/delete"
        d.mkdir(parents=True, exist_ok=True)
        cls.game = d / "game"
        (cls.game / "Profiles/Profile 1").mkdir(parents=True, exist_ok=True)
        (cls.game / SAVE).write_bytes(b"save")
        (cls.game / "Top.txt").write_bytes(b"top")
        rows = [(0, header(16), "Profiles"), (0, header(32, 3), "Top.txt"), (1, header(16), "Profile 1"),
                (2, header(32, 4), "SavedGame0")]
        (d / "directory_data.inc").write_text(
            "struct cpp_find_entry {uint32_t directory;unsigned char header[36];char name[260],alternate[14];};\n"
            'static const char *const cpp_find_directories[]={"","Profiles","Profiles/Profile 1"};\n'
            "static const struct cpp_find_entry cpp_find_entries[]={" +
            ",".join('{%du,{%s},%s,""}' % (i, ",".join(map(str, h)), json.dumps(n)) for i, h, n in rows) + "};\n")
        for include in ("sh2_file_path.inc", "sh2_file_read.inc"):
            (d / include).write_text(PROJECT_SERVICES[include])
        (d / "probe.c").write_text(PROBE)
        cls.binaries = []
        targets = ("native", "aarch64") if os.environ.get("PSYCHONAUTS_RUN_ARM64_TESTS") == "1" else ("native",)
        for target in targets:
            cc, flags, ld, runner = target_settings(target)
            for opt in ("O0", "O2"):
                binary = d / (target + "-" + opt)
                V.command([cc, *flags, "-" + opt, "-std=c11", "-DBUILD_ROOT=" + json.dumps(str(V.ROOT / "build")),
                           "-I", d, "-I", V.ROOT / "tests/recomp", "-I", V.ROOT / "runtime/guest", d / "probe.c",
                           *ld, "-o", binary], d)
                cls.binaries.append([*map(str, runner), str(binary)])

    def run_step(self, binary, root, step, game=None, live=False):
        env = dict(os.environ, PSYCHONAUTS_USERDATA_ROOT=str(root), PSYCHONAUTS_GAME_ROOT=str(game or self.game))
        env.pop("PSYNX_LIVE_PROFILES", None)
        if live:
            env["PSYNX_LIVE_PROFILES"] = "1"
        r = subprocess.run([*binary, step], env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def test_delete_hides_the_game_folder_file_until_written_again(self):
        for binary in self.binaries:
            root = U.new_namespace()
            self.assertEqual(self.run_step(binary, root, "delete"), [
                "attributes 32 1234", "delete 1 1234", "attributes 4294967295 2", "again 0 2",
                "open 4294967295 2", "find 4294967295 2"])
            self.assertEqual((root / ".nx-deleted").read_text(), SAVE + "\n")
            self.assertEqual((self.game / SAVE).read_bytes(), b"save")  # the game folder is untouched
            self.assertEqual(self.run_step(binary, root, "after"), ["attributes 4294967295 2", "open 4294967295 2"])
            self.assertEqual(self.run_step(binary, root, "write"), [
                "create 1 0", "attributes 32 1234", "find 252248320 1234", "found SavedGame0"])
            self.assertEqual((root / ".nx-deleted").read_text(), "")
            self.assertEqual((root / SAVE).read_bytes(), b"")

    def test_an_interrupted_list_save_leaves_a_complete_list(self):
        for binary in self.binaries:
            # Stopped after removing the old list, before the rename: the new one alone.
            root = U.new_namespace()
            (root / ".nx-deleted.new").write_text(SAVE + "\n")
            self.assertEqual(self.run_step(binary, root, "after"), ["attributes 4294967295 2", "open 4294967295 2"])
            # Stopped while writing the new one: the old list wins over a partial new one.
            root = U.new_namespace()
            (root / ".nx-deleted").write_text(SAVE + "\n")
            (root / ".nx-deleted.new").write_text("Profiles/Pro")
            self.assertEqual(self.run_step(binary, root, "after"), ["attributes 4294967295 2", "open 4294967295 2"])
            self.assertEqual(self.run_step(binary, root, "write")[0], "create 1 0")
            self.assertEqual((root / ".nx-deleted").read_text(), "")
            self.assertFalse((root / ".nx-deleted.new").exists())

    def test_opening_a_game_folder_file_for_update_copies_it_in(self):
        for binary in self.binaries:
            root = U.new_namespace()
            self.assertEqual(self.run_step(binary, root, "update"), ["open 1 1234", "write 1 1234"])
            self.assertEqual((root / SAVE).read_bytes(), b"XYve")  # the copy, updated in place
            self.assertEqual((self.game / SAVE).read_bytes(), b"save")  # the game folder is untouched

    def test_a_save_cut_off_before_close_keeps_the_previous_save(self):
        for binary in self.binaries:
            root = U.new_namespace()
            (root / "Profiles/Profile 1").mkdir(parents=True)
            (root / SAVE).write_bytes(b"old!")
            self.assertEqual(self.run_step(binary, root, "cut"), [
                "create 1 183", "write 1 1234", "find 252248320 1234", "found SavedGame0"])
            self.assertEqual((root / SAVE).read_bytes(), b"old!")  # untouched until the close
            self.assertEqual((root / (SAVE + ".nx-new")).read_bytes(), b"NEW!")
            # The next start drops the unfinished copy; the game reads the previous save.
            self.assertEqual(self.run_step(binary, root, "after"), ["attributes 32 1234", "open 252182784 1234"])
            self.assertEqual((root / SAVE).read_bytes(), b"old!")
            self.assertFalse((root / (SAVE + ".nx-new")).exists())

    def test_a_finished_copy_whose_rename_was_cut_off_is_put_in_place(self):
        for binary in self.binaries:
            for previous in (None, b"old!"):
                root = U.new_namespace()
                (root / "Profiles/Profile 1").mkdir(parents=True)
                if previous:
                    (root / SAVE).write_bytes(previous)
                (root / (SAVE + ".nx-done")).write_bytes(b"done")
                self.assertEqual(self.run_step(binary, root, "after"), ["attributes 32 1234", "open 252182784 1234"])
                self.assertEqual((root / SAVE).read_bytes(), b"done")
                self.assertFalse((root / (SAVE + ".nx-done")).exists())

    def test_handles_share_the_copy_until_the_last_closes(self):
        for binary in self.binaries:
            root = U.new_namespace()
            self.assertEqual(self.run_step(binary, root, "shared"), [
                "create 1 0", "write 1 1234", "open 1 1234", "read 1 1234", "bytes ABCD", "still 1 1234"])
            self.assertEqual((root / SAVE).read_bytes(), b"ABCD")
            self.assertEqual([p.name for p in (root / "Profiles/Profile 1").iterdir()], ["SavedGame0"])

    def test_live_profiles_read_the_players_own_folder(self):
        # A released program carries one capture of the game folder; a player's profiles differ.
        # Their folder has a PC save the capture lacks (SavedGame3), lacks the captured SavedGame0,
        # and Explorer left a Thumbs.db: listings show the player's files, nothing stops.
        player = self.game.parent / "player-game"
        if player.exists():
            import shutil
            shutil.rmtree(player)
        (player / "Profiles/Profile 1").mkdir(parents=True)
        (player / "Profiles/Profile 1/SavedGame3").write_bytes(b"pc!!")
        (player / "Top.txt").write_bytes(b"top")
        (player / "Thumbs.db").write_bytes(b"x")
        for binary in self.binaries:
            root = U.new_namespace()
            self.assertEqual(self.run_step(binary, root, "live", game=player, live=True), [
                "find 1 1234", "found SavedGame3", "attributes 4294967295 2", "attributes 32 1234",
                "attributes 32 1234", "open 1 1234", "write 1 1234"])
            # The update started from the player's file and went to the overlay; theirs is untouched.
            self.assertEqual((root / SAVE.replace("SavedGame0", "SavedGame3")).read_bytes(), b"XY!!")
            self.assertEqual((player / "Profiles/Profile 1/SavedGame3").read_bytes(), b"pc!!")
            # Without live profiles the same folder stops at the first difference, as before.
            self.assertEqual(self.run_step(binary, U.new_namespace(), "live", game=player)[-1], "stop 8")

    def test_top_level_and_open_game_files_still_stop(self):
        for binary in self.binaries:
            self.assertEqual(self.run_step(binary, U.new_namespace(), "top"), ["stop 8"])
            self.assertEqual(self.run_step(binary, U.new_namespace(), "open-read"), ["stop 8"])
            self.assertEqual((self.game / "Top.txt").read_bytes(), b"top")

if __name__ == "__main__":
    unittest.main()
