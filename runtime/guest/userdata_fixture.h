/* Explicit owned overlay. Original game paths are never opened for writing.
 *
 * Files in a sub-folder of the game folder (a new profile writes Profiles\Profile 2\...) live
 * in the overlay under the same sub-folder, spelled as the captured game folder spells it
 * (directory_data.inc), so only sub-folders the game folder has can hold overlay files. The
 * overlay's sub-folders are made when a file is first created there. Reads of a sub-folder file
 * take the overlay's copy when there is one, else the game folder's file. */
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
static int cpp_find_path(const char *,char out[260]);
static int cpp_userdata_fd=-1;
#ifdef __SWITCH__
/* Horizon's newlib has no openat, fstatat or fdopendir: the overlay root is kept as a path and
 * each name is joined to it. Names never hold '/' (cpp_userdata_path refuses them). The root
 * "descriptor" is a marker, never a real descriptor. */
#define CPP_USERDATA_ROOT_MARKER INT_MAX
static char cpp_userdata_dir[256];
static int cpp_userdata_join(const char *name,char out[512]){return snprintf(out,512,"%s/%s",cpp_userdata_dir,name)<512;}
static int cpp_userdata_openat(int root,const char *name,int flags,int mode){
    char path[512];if(root!=CPP_USERDATA_ROOT_MARKER||!cpp_userdata_join(name,path))return -1;
    return open(path,flags&~O_NOFOLLOW,mode);
}
static int cpp_userdata_statat(int root,const char *name,struct stat *st){
    char path[512];if(root!=CPP_USERDATA_ROOT_MARKER||!cpp_userdata_join(name,path))return -1;
    return lstat(path,st);
}
static DIR *cpp_userdata_opendir(int root){return root==CPP_USERDATA_ROOT_MARKER?opendir(cpp_userdata_dir):NULL;}
static DIR *cpp_userdata_opendir_sub(int root,const char *sub){
    char path[512];if(root!=CPP_USERDATA_ROOT_MARKER||!cpp_userdata_join(sub,path))return NULL;
    return opendir(path);
}
static int cpp_userdata_mkdirat(int root,const char *sub){
    char path[512];if(root!=CPP_USERDATA_ROOT_MARKER||!cpp_userdata_join(sub,path))return -1;
    return mkdir(path,0700);
}
#define cpp_userdata_close_root(fd) ((void)(fd))
#else
#define cpp_userdata_openat(root,name,flags,mode) openat((root),(name),(flags),(mode))
#define cpp_userdata_statat(root,name,st) fstatat((root),(name),(st),AT_SYMLINK_NOFOLLOW)
#define cpp_userdata_opendir(root) fdopendir(dup(root))
static DIR *cpp_userdata_opendir_sub(int root,const char *sub){
    int fd=openat(root,sub,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(fd<0)return NULL;
    DIR *dir=fdopendir(fd);if(!dir)close(fd);return dir;
}
#define cpp_userdata_mkdirat(root,sub) mkdirat((root),(sub),0700)
#define cpp_userdata_close_root(fd) close(fd)
#endif
static uint32_t cpp_userdata_error(uint32_t value,unsigned error){MEM32(g_fs_base+0x34)=error;return value;}
static void cpp_userdata_recover(const char *sub,int depth);
static int cpp_userdata_root(void){
    if(cpp_userdata_fd>=0)return cpp_userdata_fd;
    const char *root=getenv("PSYCHONAUTS_USERDATA_ROOT");char resolved[PATH_MAX];
#ifdef __SWITCH__
    if(root&&strcmp(root,"sdmc:/switch/psychonauts-nx/userdata"))lock_stop_at(8,process_crt_target);
    if(!root)root="sdmc:/switch/psychonauts-nx/userdata";
    struct stat original;
    if(lstat(root,&original)){
        if(errno!=ENOENT||mkdir(root,0700))lock_stop_at(8,process_crt_target);
        char path[512];if(snprintf(path,sizeof path,"%s/.nx-owner",root)>=(int)sizeof path)lock_stop_at(8,process_crt_target);
        int marker=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);const char owner[]="Psychonauts-NX isolated userdata v1\n";
        if(marker<0||write(marker,owner,sizeof owner-1)!=(ssize_t)(sizeof owner-1)||close(marker))lock_stop_at(8,process_crt_target);
    }else if(!S_ISDIR(original.st_mode)||S_ISLNK(original.st_mode))lock_stop_at(8,process_crt_target);
    /* Existing unmarked directories are refused, never adopted or reset. */
#else
    struct stat original;
    if(!root||lstat(root,&original)||S_ISLNK(original.st_mode)||!realpath(root,resolved))lock_stop_at(8,process_crt_target);
    size_t n=strlen(PSYCHONAUTS_BUILD_ROOT);
    if(strncmp(resolved,PSYCHONAUTS_BUILD_ROOT,n)||resolved[n]!='/')lock_stop_at(8,process_crt_target);
    root=resolved;
#endif
#ifdef __SWITCH__
    if(strlen(root)>=sizeof cpp_userdata_dir)lock_stop_at(8,process_crt_target);
    strcpy(cpp_userdata_dir,root);int fd=CPP_USERDATA_ROOT_MARKER;
#else
    int fd=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(fd<0)lock_stop_at(8,process_crt_target);
#endif
    int marker=cpp_userdata_openat(fd,".nx-owner",O_RDONLY|O_NOFOLLOW,0);char bytes[64]={0};ssize_t got=marker<0?-1:read(marker,bytes,sizeof bytes);
    if(marker>=0)close(marker);
    const char expected[]="Psychonauts-NX isolated userdata v1\n";
    if(got!=(ssize_t)(sizeof expected-1)||memcmp(bytes,expected,sizeof expected-1)){cpp_userdata_close_root(fd);lock_stop_at(8,process_crt_target);}
    cpp_userdata_fd=fd;
    cpp_userdata_recover("",0);
    return fd;
}
/* Crash-safe writes. A handle with write access works on "NAME.nx-new", a copy of NAME (empty
 * for CREATE_ALWAYS); while that copy exists every handle to NAME uses it, so the game sees its
 * own writes as on Windows. When the last of them closes, the copy is flushed to the card and
 * replaces NAME, so a save cut off by a power loss or a forced close leaves the previous NAME.
 * Horizon cannot rename onto an existing file, so the finished copy is first renamed to
 * "NAME.nx-done", then NAME is removed and the copy renamed to NAME. At the next start a
 * leftover ".nx-new" is unfinished (removed) and a leftover ".nx-done" finished (put in place).
 * The game never sees these names: lookups refuse them and listings skip them. */
#define CPP_USERDATA_PENDING ".nx-new"
#define CPP_USERDATA_DONE ".nx-done"
static int cpp_userdata_has_suffix(const char *name,const char *suffix){
    const size_t n=strlen(name),k=strlen(suffix);
    return n>k&&!strcasecmp(name+n-k,suffix);
}
static int cpp_userdata_is_pending(const char *name){
    return cpp_userdata_has_suffix(name,CPP_USERDATA_PENDING)||cpp_userdata_has_suffix(name,CPP_USERDATA_DONE);
}
static void cpp_userdata_pending_name(const char *path,char out[260]){
    if(snprintf(out,260,"%s" CPP_USERDATA_PENDING,path)>=260)lock_stop_at(8,process_crt_target);
}
static int cpp_userdata_unlink(const char *name){
#ifdef __SWITCH__
    char path[512];if(!cpp_userdata_join(name,path)){errno=ENAMETOOLONG;return -1;}
    return unlink(path);
#else
    return unlinkat(cpp_userdata_fd,name,0);
#endif
}
static int cpp_userdata_rename(const char *from,const char *to){ /* `to` must not exist */
#ifdef __SWITCH__
    char a[512],b[512];if(!cpp_userdata_join(from,a)||!cpp_userdata_join(to,b)){errno=ENAMETOOLONG;return -1;}
    return rename(a,b);
#else
    return renameat(cpp_userdata_fd,from,cpp_userdata_fd,to);
#endif
}
/* `done` (NAME.nx-done, finished) becomes `to` (NAME). */
static void cpp_userdata_finish(const char *done,const char *to){
    if(cpp_userdata_unlink(to)&&errno!=ENOENT)lock_stop_at(8,process_crt_target);
    if(cpp_userdata_rename(done,to))lock_stop_at(8,process_crt_target);
}
/* `from` (NAME.nx-new, flushed) replaces `to` (NAME). The same steps on every system, so the
 * desktop tests cover the console's (no rename onto an existing file there). */
static void cpp_userdata_rename_over(const char *from,const char *to){
    char done[260];
    if(snprintf(done,sizeof done,"%s" CPP_USERDATA_DONE,to)>=(int)sizeof done)lock_stop_at(8,process_crt_target);
    if(cpp_userdata_rename(from,done))lock_stop_at(8,process_crt_target);
    cpp_userdata_finish(done,to);
}
static void cpp_userdata_recover(const char *sub,int depth){
    DIR *dir=*sub?cpp_userdata_opendir_sub(cpp_userdata_fd,sub):cpp_userdata_opendir(cpp_userdata_fd);
    if(!dir)lock_stop_at(8,process_crt_target);
    char names[32][260],folders[16][260];unsigned count=0,nested=0;struct dirent *e;errno=0;
    while((e=readdir(dir))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char path[260];if(snprintf(path,sizeof path,"%s%s%s",sub,*sub?"/":"",e->d_name)>=(int)sizeof path)lock_stop_at(8,process_crt_target);
        struct stat st;if(cpp_userdata_statat(cpp_userdata_fd,path,&st))lock_stop_at(8,process_crt_target);
        if(S_ISDIR(st.st_mode)&&depth<3){if(nested==16)lock_stop_at(8,process_crt_target);strcpy(folders[nested++],path);}
        else if(S_ISREG(st.st_mode)&&cpp_userdata_is_pending(e->d_name)){if(count==32)lock_stop_at(8,process_crt_target);strcpy(names[count++],path);}
    }
    const int error=errno;if(closedir(dir)||error)lock_stop_at(8,process_crt_target);
    for(unsigned i=0;i<count;i++){
        if(cpp_userdata_has_suffix(names[i],CPP_USERDATA_PENDING)){
            if(cpp_userdata_unlink(names[i]))lock_stop_at(8,process_crt_target);
            continue;
        }
        char final[260];strcpy(final,names[i]);final[strlen(final)-strlen(CPP_USERDATA_DONE)]=0;
        cpp_userdata_finish(names[i],final);
    }
    for(unsigned i=0;i<nested;i++)cpp_userdata_recover(folders[i],depth+1);
}
/* Game-folder files the game deleted. The game folder is never changed, so DeleteFileA of a
 * sub-folder file only it holds (the old save, before a new one is written: Switch v36 stopped
 * there, 2026-11-21) lists the file's path in the overlay's ".nx-deleted", one per line. Every
 * lookup then treats the file as missing, until the game creates it again in the overlay. */
#define CPP_DELETED_LIMIT 64u
static char cpp_deleted[CPP_DELETED_LIMIT][260];
static unsigned cpp_deleted_count,cpp_deleted_loaded;
static void cpp_deleted_load(void){
    if(cpp_deleted_loaded)return;
    /* ".nx-deleted.new" alone: the last save stopped between removing the old list and renaming
     * the new one (cpp_deleted_save), so the new one is complete. */
    int fd=cpp_userdata_openat(cpp_userdata_root(),".nx-deleted",O_RDONLY|O_NOFOLLOW,0);
    if(fd<0&&errno==ENOENT)fd=cpp_userdata_openat(cpp_userdata_root(),".nx-deleted.new",O_RDONLY|O_NOFOLLOW,0);
    if(fd<0){if(errno!=ENOENT)lock_stop_at(8,process_crt_target);cpp_deleted_loaded=1;return;}
    FILE *file=fdopen(fd,"rb");if(!file)lock_stop_at(8,process_crt_target);
    char line[300];
    while(fgets(line,sizeof line,file)){
        const size_t n=strlen(line);
        if(!n||line[n-1]!='\n'||n-1>=260||n==1||!memchr(line,'/',n)||cpp_deleted_count==CPP_DELETED_LIMIT)lock_stop_at(8,process_crt_target);
        line[n-1]=0;strcpy(cpp_deleted[cpp_deleted_count++],line);
    }
    if(ferror(file)||fclose(file))lock_stop_at(8,process_crt_target);
    cpp_deleted_loaded=1;
}
/* The list is written whole to ".nx-deleted.new"; then the old ".nx-deleted" is removed and the new
 * one renamed to it. The console's SD card refuses a rename onto an existing file (hardware v38,
 * 2026-11-21: the second save stopped), so both platforms remove first. An interruption leaves the
 * old list (with or without a partial new one) or the complete new one alone: cpp_deleted_load
 * reads either. */
static void cpp_deleted_save(void){
    const int root=cpp_userdata_root();
    const int fd=cpp_userdata_openat(root,".nx-deleted.new",O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
    FILE *file=fd<0?NULL:fdopen(fd,"wb");if(!file)lock_stop_at(8,process_crt_target);
    for(unsigned i=0;i<cpp_deleted_count;i++)if(fprintf(file,"%s\n",cpp_deleted[i])<0)lock_stop_at(8,process_crt_target);
    if(fflush(file)||fsync(fileno(file))||fclose(file))lock_stop_at(8,process_crt_target);
#ifdef __SWITCH__
    char from[512],to[512];
    if(!cpp_userdata_join(".nx-deleted.new",from)||!cpp_userdata_join(".nx-deleted",to))lock_stop_at(8,process_crt_target);
    if(unlink(to)&&errno!=ENOENT)lock_stop_at(8,process_crt_target);
    if(rename(from,to))lock_stop_at(8,process_crt_target);
#else
    if(unlinkat(root,".nx-deleted",0)&&errno!=ENOENT)lock_stop_at(8,process_crt_target);
    if(renameat(root,".nx-deleted.new",root,".nx-deleted"))lock_stop_at(8,process_crt_target);
#endif
}
/* Whether the game deleted the game folder's file at overlay path `actual` (sub-folders only). */
static int cpp_userdata_deleted(const char *actual){
    if(!*actual||!strchr(actual,'/'))return 0;
    cpp_deleted_load();
    for(unsigned i=0;i<cpp_deleted_count;i++)if(!strcasecmp(cpp_deleted[i],actual))return 1;
    return 0;
}
static void cpp_userdata_mark_deleted(const char *actual){
    cpp_deleted_load();if(cpp_deleted_count==CPP_DELETED_LIMIT)lock_stop_at(8,process_crt_target);
    strcpy(cpp_deleted[cpp_deleted_count++],actual);cpp_deleted_save();
}
/* The game created `actual` in the overlay: it is no longer deleted. */
static void cpp_userdata_undelete(const char *actual){
    if(!cpp_userdata_deleted(actual))return;
    unsigned kept=0;
    for(unsigned i=0;i<cpp_deleted_count;i++)if(strcasecmp(cpp_deleted[i],actual))memmove(cpp_deleted[kept++],cpp_deleted[i],260);
    cpp_deleted_count=kept;cpp_deleted_save();
}
#ifdef SH2_DIRECTORY_SERVICES
static const char *cpp_find_directory_spelling(const char *directory); /* directory_fixture.h */
static int cpp_game_has_file(const char *path); /* directory_fixture.h */
/* The overlay path of a sub-folder file: "" when the game folder has no such sub-folder.
   Returns 1 when the overlay holds the file. */
static int cpp_userdata_subpath(const char *path,char actual[260]){
    const char *slash=strrchr(path,'/');char directory[260];memcpy(directory,path,(size_t)(slash-path));directory[slash-path]=0;
    const char *leaf=slash+1;actual[0]=0;
    if(!*leaf||strpbrk(leaf,"*?")||leaf[strlen(leaf)-1]=='.'||leaf[strlen(leaf)-1]==' '||cpp_userdata_is_pending(leaf))lock_stop_at(8,process_crt_target);
    const char *spelling=cpp_find_directory_spelling(directory);if(!spelling)return 0;
    if(strlen(spelling)+1+strlen(leaf)>=260)lock_stop_at(8,process_crt_target);
    snprintf(actual,260,"%s/%s",spelling,leaf);
    int root=cpp_userdata_root();DIR *dir=cpp_userdata_opendir_sub(root,spelling);
    if(!dir){if(errno==ENOENT)return 0;lock_stop_at(8,process_crt_target);}
    unsigned found=0;struct dirent *entry;errno=0;
    while((entry=readdir(dir)))if(!strcasecmp(entry->d_name,leaf)){if(strlen(spelling)+1+strlen(entry->d_name)>=260)lock_stop_at(8,process_crt_target);snprintf(actual,260,"%s/%s",spelling,entry->d_name);++found;}
    int error=errno;if(closedir(dir)||error||found>1)lock_stop_at(8,process_crt_target);
    if(found){struct stat st;if(cpp_userdata_statat(root,actual,&st)||!S_ISREG(st.st_mode))lock_stop_at(8,process_crt_target);}
    return found!=0;
}
#endif
#ifdef SH2_DIRECTORY_SERVICES
/* Makes the overlay's copy of the sub-folder of `actual` (an overlay path), one level at a time. */
static void cpp_userdata_make_folders(const char *actual){
    char part[260];int root=cpp_userdata_root();
    for(const char *p=strchr(actual,'/');p;p=strchr(p+1,'/')){
        memcpy(part,actual,(size_t)(p-actual));part[p-actual]=0;struct stat st;
        if(!cpp_userdata_statat(root,part,&st)){if(!S_ISDIR(st.st_mode)||S_ISLNK(st.st_mode))lock_stop_at(8,process_crt_target);continue;}
        if(errno!=ENOENT||cpp_userdata_mkdirat(root,part))lock_stop_at(8,process_crt_target);
    }
}
#endif
static int cpp_userdata_path(uint32_t address,char actual[260]){
    char name[260];const char *raw=cpp_checked_string(address,260);
    if(!cpp_find_path(raw,name)||!*name)lock_stop_at(8,process_crt_target);
#ifdef SH2_DIRECTORY_SERVICES
    if(strchr(name,'/'))return cpp_userdata_subpath(name,actual);
#else
    if(strchr(name,'/'))lock_stop_at(8,process_crt_target); /* sub-folders need the captured game folder */
#endif
    if(strpbrk(name,"*?")||name[strlen(name)-1]=='.'||name[strlen(name)-1]==' '||cpp_userdata_is_pending(name)||!strcasecmp(name,".nx-owner")||!strcasecmp(name,".nx-deleted")||!strcasecmp(name,".nx-deleted.new"))lock_stop_at(8,process_crt_target);
    char stem[260];strcpy(stem,name);char *dot=strchr(stem,'.');if(dot)*dot=0;
    if(!strcasecmp(stem,"CON")||!strcasecmp(stem,"PRN")||!strcasecmp(stem,"AUX")||!strcasecmp(stem,"NUL")||((!strncasecmp(stem,"COM",3)||!strncasecmp(stem,"LPT",3))&&strlen(stem)==4&&stem[3]>='1'&&stem[3]<='9'))lock_stop_at(8,process_crt_target);
    int root=cpp_userdata_root();DIR *dir=cpp_userdata_opendir(root);if(!dir)lock_stop_at(8,process_crt_target);
    rewinddir(dir);unsigned found=0;struct dirent *entry;strcpy(actual,name);errno=0;
    while((entry=readdir(dir)))if(!strcasecmp(entry->d_name,name)){if(strlen(entry->d_name)>=260)lock_stop_at(8,process_crt_target);strcpy(actual,entry->d_name);++found;}
    int error=errno;if(closedir(dir)||error||found>1)lock_stop_at(8,process_crt_target);
    if(found){struct stat st;if(cpp_userdata_statat(root,actual,&st)||!S_ISREG(st.st_mode))lock_stop_at(8,process_crt_target);}
    return found!=0;
}
/* Replay owns this overlay and supplies a fixed epoch newer than any starting save.
 * Advance by one FILETIME tick per mutation so both file handles and directory listings
 * see stable write times in the same order. Call only after buffered writes are flushed. */
#ifndef __SWITCH__
static void cpp_userdata_stamp(FILE *file) {
    const char *epoch = getenv("PSYCHONAUTS_RECORD_USERDATA_EPOCH");
    if (!epoch) return;
    char *end;
    const uint64_t seconds = strtoull(epoch, &end, 10);
    if (end == epoch || *end || seconds > INT64_MAX / 1000000000u)
        lock_stop_at(8, process_crt_target);
    static uint64_t ticks;
    const struct timespec times[2] = {
        {.tv_nsec = UTIME_OMIT},
        {.tv_sec = (time_t)(seconds + ticks / 10000000u),
         .tv_nsec = (long)(ticks % 10000000u) * 100},
    };
    if (futimens(fileno(file), times)) lock_stop_at(8, process_crt_target);
    ticks++;
}
#else
static inline void cpp_userdata_stamp(FILE *file) { (void)file; }
#endif
#ifdef SH2_DIRECTORY_SERVICES
static int cpp_game_file_host_path(const char *path,char out[1024]); /* directory_fixture.h */
/* Copies the game folder's file at sub-folder path `path` into the overlay (which must not have
 * it), with its bytes and, off the console, its modification time: the overlay's copy stands for
 * the same file. */
static void cpp_userdata_copy_in(const char *path){
    char source[1024];
    if(!cpp_game_file_host_path(path,source))lock_stop_at(8,process_crt_target);
    FILE *in=fopen(source,"rb");struct stat st;
    if(!in||fstat(fileno(in),&st)||!S_ISREG(st.st_mode))lock_stop_at(8,process_crt_target);
    cpp_userdata_make_folders(path);
    char copy[260];cpp_userdata_pending_name(path,copy); /* whole, then renamed: never a partial NAME */
    const int fd=cpp_userdata_openat(cpp_userdata_root(),copy,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    FILE *out=fd<0?NULL:fdopen(fd,"wb");if(!out)lock_stop_at(8,process_crt_target);
    char buffer[8192];size_t got;
    while((got=fread(buffer,1,sizeof buffer,in))>0)if(fwrite(buffer,1,got,out)!=got)lock_stop_at(8,process_crt_target);
    if(ferror(in)||fclose(in)||fflush(out)||fsync(fileno(out)))lock_stop_at(8,process_crt_target);
#ifndef __SWITCH__
    const struct timespec times[2]={st.st_atim,st.st_mtim};
    if(futimens(fileno(out),times))lock_stop_at(8,process_crt_target);
#endif
    if(fclose(out))lock_stop_at(8,process_crt_target);
    cpp_userdata_rename_over(copy,path);
}
#endif
/* FILE_FLAG_OVERLAPPED|FILE_FLAG_NO_BUFFERING|FILE_ATTRIBUTE_NORMAL: the game's file copy creates
   its destination so (0x6A7BBD); such a file is only written, by overlapped WriteFile. */
#define CPP_USERDATA_OVERLAPPED 0x60000080u
static uint32_t cpp_open_userdata(const uint32_t *a){
    if((a[1]!=0x40000000u&&a[1]!=0x80000000u&&a[1]!=0xc0000000u)||(a[2]&~3u)||a[3]||(a[4]!=2&&a[4]!=3)||a[6]||(a[4]==2&&!(a[1]&0x40000000u))||
       (a[5]!=0x80&&(a[5]!=CPP_USERDATA_OVERLAPPED||a[1]!=0x40000000u||a[4]!=2)))lock_stop_at(8,process_crt_target);
    char path[260];int exists=cpp_userdata_path(a[0],path);unsigned slot=CPP_FILE_SLOTS;
    for(unsigned i=0;i<CPP_FILE_SLOTS;i++){
        if(!cpp_files[i].file&&slot==CPP_FILE_SLOTS)slot=i;
        if(!cpp_files[i].file||!cpp_files[i].userdata||strcasecmp(cpp_files[i].path,path))continue;
        uint32_t old=cpp_files[i].words[6],share=cpp_files[i].share;
        if(((a[1]&0x80000000u)&&!(share&1))||((a[1]&0x40000000u)&&!(share&2))||((old&0x80000000u)&&!(a[2]&1))||((old&0x40000000u)&&!(a[2]&2))){cpp_file_totals[1]++;return cpp_userdata_error(0xffffffffu,32);}
    }
    if(slot==CPP_FILE_SLOTS)lock_stop_at(8,process_crt_target);
    /* A handle still writing NAME's copy: this one uses the copy too (and NAME exists for it). */
    int pending=0;
    for(unsigned i=0;i<CPP_FILE_SLOTS;i++)if(cpp_files[i].file&&cpp_files[i].userdata&&cpp_files[i].pending&&!strcasecmp(cpp_files[i].path,path))pending=1;
    if(pending)exists=1;
    /* An existing sub-folder file that only the game folder has, opened for writing (the profile's
       settings after a save, desktop 2026-11-22): copied into the overlay first, so the game
       updates its own copy while the game folder stays as it is. Reads of such files do not come
       here (CreateFileA). A file neither has: not found, as on Windows. */
#ifdef SH2_DIRECTORY_SERVICES
    if(!exists&&a[4]==3&&strchr(path,'/')&&cpp_game_has_file(path)&&!cpp_userdata_deleted(path)){
        cpp_userdata_copy_in(path);
        exists=1;
    }
#endif
    if(!exists&&a[4]==3){cpp_file_totals[1]++;return cpp_userdata_error(0xffffffffu,*path?2:3);}
    if(!*path)lock_stop_at(8,process_crt_target); /* creating in a sub-folder the game folder does not have */
#ifdef SH2_DIRECTORY_SERVICES
    if(strchr(path,'/'))cpp_userdata_make_folders(path);
#endif
    /* Writing goes to NAME's copy (crash-safe writes, above); access rights stay in words[6].
     * A reader that opened NAME itself before a writer started keeps NAME's old bytes (the game
     * reads and writes its files one handle at a time). */
    const int root=cpp_userdata_root();char copy[260];cpp_userdata_pending_name(path,copy);int fd;
    if(pending){
        fd=cpp_userdata_openat(root,copy,O_RDWR|O_NOFOLLOW,0);
        if(fd>=0&&a[4]==2&&ftruncate(fd,0))lock_stop_at(8,process_crt_target);
    }else if(a[1]&0x40000000u){
        fd=cpp_userdata_openat(root,copy,O_RDWR|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
        if(fd>=0&&exists&&a[4]==3){ /* an update starts from NAME's bytes */
            const int in=cpp_userdata_openat(root,path,O_RDONLY|O_NOFOLLOW,0);if(in<0)lock_stop_at(8,process_crt_target);
            char buffer[8192];ssize_t got;
            while((got=read(in,buffer,sizeof buffer))>0)if(write(fd,buffer,(size_t)got)!=got)lock_stop_at(8,process_crt_target);
            if(got<0||close(in)||lseek(fd,0,SEEK_SET))lock_stop_at(8,process_crt_target);
        }
        pending=1;
    }else fd=cpp_userdata_openat(root,path,O_RDONLY|O_NOFOLLOW,0);
    if(fd<0)lock_stop_at(8,process_crt_target);
    FILE *file=fdopen(fd,pending?"r+b":"rb");
    struct stat st;if(!file||fstat(fd,&st)||!S_ISREG(st.st_mode))lock_stop_at(8,process_crt_target);
    if(a[4]==2){cpp_userdata_stamp(file);cpp_userdata_undelete(path);}
    cpp_files[slot].file=file;cpp_files[slot].userdata=1;cpp_files[slot].pending=(uint32_t)pending;cpp_files[slot].share=a[2];strcpy(cpp_files[slot].path,path);
#ifdef SH2_GAME_PROGRAM
    /* PSYNX_TRACE_USERDATA=1: name each user-data file opened and the frame, so a windowed
     * check can be placed around a save (roadmap F5.4) and a reload shows which save it read
     * (overlay files are not in PSYNX_TRACE_FILES, which names game-folder opens). */
    if(getenv("PSYNX_TRACE_USERDATA")){
        extern uint32_t psych_d9_host_frames(void);
        fprintf(stderr,"userdata %s-open %s at frame %u\n",a[1]==0x80000000u?"read":"write",path,psych_d9_host_frames());
    }
#endif
    uint32_t *w=cpp_files[slot].words;uint32_t h=0x0f080100u+16*slot;
    w[0]=1;w[1]=h;w[2]=w[3]=0;w[4]=(uint32_t)st.st_size;w[5]=(uint32_t)((uint64_t)st.st_size>>32);w[6]=a[1];w[7]=a[5];cpp_file_totals[0]++;
    if(a[4]==2)MEM32(g_fs_base+0x34)=exists?183:0;
    return h;
}
static unsigned cpp_userdata_slot(uint32_t h){
    unsigned slot=(h-0x0f080100u)/16;
    if(h<0x0f080100u||(h-0x0f080100u)%16||slot>=CPP_FILE_SLOTS||!cpp_files[slot].file)return CPP_FILE_SLOTS;
    if(!cpp_files[slot].userdata)lock_stop_at(8,process_crt_target);
    return slot;
}
static void cpp_userdata_position(unsigned slot){
    FILE *file=cpp_files[slot].file;off_t pos=ftello(file);struct stat st;
    if(pos<0||fflush(file)||fstat(fileno(file),&st))lock_stop_at(8,process_crt_target);
    uint32_t *w=cpp_files[slot].words;w[2]=(uint32_t)pos;w[3]=(uint32_t)((uint64_t)pos>>32);w[4]=(uint32_t)st.st_size;w[5]=(uint32_t)((uint64_t)st.st_size>>32);
}
#ifdef SH2_WHOLE_GAME
static int cpp_event_slot(uint32_t handle); /* file_fixture.h */
static void cpp_event_signal(int slot);
/* WriteFile with an OVERLAPPED block on a file created with CPP_USERDATA_OVERLAPPED: like the
   game files' overlapped reads (file_fixture.h), the write completes before WriteFile returns,
   which Windows allows: TRUE, the block's status and byte count set, its event signaled.
   Unbuffered writes need a sector-aligned offset, length and buffer (512 bytes). */
static uint32_t cpp_userdata_write_overlapped(unsigned slot,const uint32_t *a){
    const uint32_t block=a[4];
    if(!a[2]||a[2]>8u*1024u*1024u||(a[3]&&!process_access(a[3],4,3))||!process_access(block,20,3)||!process_access(a[1],a[2],1))lock_stop_at(8,process_crt_target);
    const uint32_t event=MEM32(block+16);const int signal=event?cpp_event_slot(event):-2;
    const uint64_t offset=(uint64_t)MEM32(block+8)|((uint64_t)MEM32(block+12)<<32);
    if(signal==-1||((offset|a[1]|a[2])&511u)||offset>INT64_MAX)lock_stop_at(8,process_crt_target);
    FILE *file=cpp_files[slot].file;
    if(fseeko(file,(off_t)offset,SEEK_SET))lock_stop_at(8,process_crt_target);
    unsigned char buffer[65536];size_t count=0;
    while(count<a[2]){size_t n=a[2]-count;if(n>sizeof buffer)n=sizeof buffer;memcpy(buffer,(void *)XBOX_PTR(a[1]+count),n);if(fwrite(buffer,1,n,file)!=n)lock_stop_at(8,process_crt_target);count+=n;}
    cpp_file_totals[7]+=(uint32_t)count;
    MEM32(block)=0;MEM32(block+4)=(uint32_t)count; /* Internal=STATUS_SUCCESS, InternalHigh=bytes */
    if(a[3])MEM32(a[3])=(uint32_t)count;
    if(signal>=0)cpp_event_signal(signal);
    cpp_userdata_position(slot);
    if(count)cpp_userdata_stamp(file);
    return 1;
}
#endif
static uint32_t cpp_userdata_io(const uint32_t *a,int writing){
    unsigned slot=cpp_userdata_slot(a[0]);if(slot==CPP_FILE_SLOTS)return cpp_userdata_error(0,6);
#ifdef SH2_WHOLE_GAME
    if(cpp_files[slot].words[7]==CPP_USERDATA_OVERLAPPED){if(!writing||!a[4])lock_stop_at(8,process_crt_target);return cpp_userdata_write_overlapped(slot,a);}
#endif
    if(a[4]||a[2]>8u*1024u*1024u)lock_stop_at(8,process_crt_target);
    if(!a[3]||!process_access(a[3],4,3)||(a[2]&&!process_access(a[1],a[2],writing?1:3)))exit(91);
    MEM32(a[3])=0;
    if(!(cpp_files[slot].words[6]&(writing?0x40000000u:0x80000000u)))return cpp_userdata_error(0,5);
    FILE *file=cpp_files[slot].file;size_t count=0;
    if(writing){
        /* Host-owned bounce storage keeps Horizon IPC off guest arena pages. */
        unsigned char buffer[65536];
        while(count<a[2]){size_t n=a[2]-count;if(n>sizeof buffer)n=sizeof buffer;memcpy(buffer,(void *)XBOX_PTR(a[1]+count),n);size_t got=fwrite(buffer,1,n,file);count+=got;if(got!=n)break;}
        cpp_file_totals[7]+=(uint32_t)count;
    }else{count=rt_fread(a[1],a[2],file);uint64_t n=(uint64_t)cpp_file_totals[4]|((uint64_t)cpp_file_totals[5]<<32);n+=count;cpp_file_totals[4]=(uint32_t)n;cpp_file_totals[5]=(uint32_t)(n>>32);cpp_file_totals[3]++;}
    MEM32(a[3])=(uint32_t)count;cpp_userdata_position(slot);
    if(ferror(file))return cpp_userdata_error(0,writing?29:30);
    if(writing&&count)cpp_userdata_stamp(file);
    return 1;
}
#ifdef SH2_DIRECTORY_SERVICES
/* DeleteFileA(name): a file the overlay holds is deleted there; a sub-folder file only the game
 * folder has is listed as deleted (game files are never changed; a top-level one stops); one
 * neither has, or one already deleted, fails with ERROR_FILE_NOT_FOUND, or ERROR_PATH_NOT_FOUND
 * in a sub-folder the game folder lacks. An open file stops (Windows would refuse or defer it). */
static uint32_t cpp_userdata_delete(uint32_t address){
    char actual[260];
    const int exists=cpp_userdata_path(address,actual);
    if(!*actual)return cpp_userdata_error(0,3);
    if(!exists){
        if(!cpp_game_has_file(actual)||cpp_userdata_deleted(actual))return cpp_userdata_error(0,2);
        if(!strchr(actual,'/'))lock_stop_at(8,process_crt_target);
        const size_t n=strlen(actual);
        for(unsigned i=0;i<CPP_FILE_SLOTS;i++){ /* the game folder's copy open for reading */
            const size_t h=strlen(cpp_files[i].host);
            if(cpp_files[i].file&&!cpp_files[i].userdata&&h>n&&cpp_files[i].host[h-n-1]=='/'&&!strcasecmp(cpp_files[i].host+h-n,actual))lock_stop_at(8,process_crt_target);
        }
        cpp_userdata_mark_deleted(actual);
        return 1;
    }
    for(unsigned i=0;i<CPP_FILE_SLOTS;i++)if(cpp_files[i].file&&cpp_files[i].userdata&&!strcasecmp(cpp_files[i].path,actual))lock_stop_at(8,process_crt_target);
#ifdef __SWITCH__
    char path[512];if(!cpp_userdata_join(actual,path)||unlink(path))lock_stop_at(8,process_crt_target);
#else
    if(unlinkat(cpp_userdata_root(),actual,0))lock_stop_at(8,process_crt_target);
#endif
    return 1;
}
#endif
static uint32_t cpp_userdata_service(unsigned operation,const uint32_t *a){
    unsigned slot=cpp_userdata_slot(a[0]);if(slot==CPP_FILE_SLOTS)return cpp_userdata_error(operation==2?0xffffffffu:0,6);
    FILE *file=cpp_files[slot].file;uint32_t *w=cpp_files[slot].words;
    if(operation==0){if(!(w[6]&0x40000000u))return cpp_userdata_error(0,5);if(fflush(file)||fsync(fileno(file)))lock_stop_at(8,process_crt_target);return 1;}
    if(operation==1){
        if(!(w[6]&0x40000000u))return cpp_userdata_error(0,5);
        if(fflush(file)||ftruncate(fileno(file),ftello(file)))lock_stop_at(8,process_crt_target);
        cpp_userdata_position(slot);
        cpp_userdata_stamp(file);
        return 1;
    }
    if(operation==2){if(a[1]&&!process_access(a[1],4,3))exit(91);cpp_userdata_position(slot);if(a[1])MEM32(a[1])=w[5];return w[4];}
    if(operation==3){
        const int was_pending=(int)cpp_files[slot].pending;
        if(was_pending&&(fflush(file)||fsync(fileno(file))))lock_stop_at(8,process_crt_target);
        if(fclose(file))lock_stop_at(8,process_crt_target);
        cpp_files[slot].file=NULL;cpp_files[slot].pending=0;w[0]=0;cpp_file_totals[2]++;
        if(was_pending){ /* the last handle on the copy: it replaces NAME */
            int others=0;
            for(unsigned i=0;i<CPP_FILE_SLOTS;i++)if(cpp_files[i].file&&cpp_files[i].userdata&&cpp_files[i].pending&&!strcasecmp(cpp_files[i].path,cpp_files[slot].path))others=1;
            if(!others){char copy[260];cpp_userdata_pending_name(cpp_files[slot].path,copy);cpp_userdata_rename_over(copy,cpp_files[slot].path);}
        }
        return 1;
    }
    lock_stop_at(8,process_crt_target);return 0;
}
