#ifdef CPP_LOCK_STOP_NOTE
#define CPP_NOTE(text) (lock_stop_note=(text))
#else
#define CPP_NOTE(text) ((void)(text))
#endif
/* Same readonly root/case policy as SH2 file bridges. Metadata is real captured
   Windows input, kept immutable just like the diagnostic clock and PE image. */
#include "directory_data.inc"
static struct {uint32_t handle,cursor,directory,used;char pattern[260];} cpp_searches[8];
#ifdef SH2_USERDATA_SERVICES
/* Files the user-data overlay holds in a searched sub-folder (userdata_fixture.h), read when the
   search starts. A listing gives the captured entries first, each replaced by the overlay's file
   of the same name when there is one, then the overlay's other files in the order the host
   lists them. An overlay file's attributes are FILE_ATTRIBUTE_ARCHIVE (Windows sets it on a new
   file) and its three times are the host's modification time; no short name. */
#define CPP_FIND_OVERLAY 64u
static struct {unsigned count;uint8_t taken[CPP_FIND_OVERLAY];struct cpp_find_entry entry[CPP_FIND_OVERLAY];} cpp_search_overlay[8];
static void cpp_find_overlay_load(unsigned slot,unsigned directory);
#endif
static uint32_t cpp_search_serial;
static int cpp_dos_match(const char *pattern,const char *name){
    char p[261];unsigned pn=0,sn=(unsigned)strlen(name);const char *s=name;
    if(!strcmp(s,".")||!strcmp(s,".."))s="",sn=0;
    unsigned len=(unsigned)strlen(pattern);if(len>259||sn>259)exit(91);
    if(!strcasecmp(pattern,"*.*"))pattern="*",len=1;
    if(!(len>1&&pattern[len-1]=='.'&&pattern[len-2]=='*'))while(len&&pattern[len-1]=='.')--len;
    for(unsigned i=0;i<len;i++){
        char c=pattern[i];
        if(c=='.'&&i==len-1&&i&&pattern[i-1]=='*')p[pn-1]='<';
        else if(c=='.'&&i+1<len&&(pattern[i+1]=='*'||pattern[i+1]=='?'))p[pn++]='"';
        else if(c=='?')p[pn++]='>';
        else if(c=='*'&&i+1<len&&pattern[i+1]=='.')p[pn++]='<';
        else p[pn++]=c;
    }
    unsigned char next[261]={0},row[261];next[sn]=1;
    const char *dot=strrchr(s,'.');unsigned last_dot=dot?(unsigned)(dot-s):sn;
    for(unsigned k=pn;k>0;){char c=p[--k];memset(row,0,sizeof row);
        for(unsigned n=sn+1;n>0;){unsigned j=--n;
            if(c=='*')row[j]=next[j]||(j<sn&&row[j+1]);
            else if(c=='<')row[j]=next[j]||(j<sn&&(s[j]!='.'||j<last_dot)&&row[j+1]);
            else if(c=='>')row[j]=next[j+(j<sn&&s[j]!='.')];
            else if(c=='"')row[j]=(j==sn&&next[j])||(j<sn&&s[j]=='.'&&next[j+1]);
            else if(j<sn)row[j]=tolower((unsigned char)c)==tolower((unsigned char)s[j])&&next[j+1];
        }memcpy(next,row,sizeof row);
    }return next[0];
}
/* The captured spelling of a game sub-folder (any case), NULL when the game folder has none. */
static const char *cpp_find_directory_spelling(const char *directory){
    for(unsigned i=0;i<sizeof cpp_find_directories/sizeof *cpp_find_directories;i++)
        if(*cpp_find_directories[i]&&!strcasecmp(directory,cpp_find_directories[i]))return cpp_find_directories[i];
    return NULL;
}
/* Live profiles (always on the Switch; PSYNX_LIVE_PROFILES=1 elsewhere). Every player's game folder
 * is the same Steam install except `profiles/`: their PC saves, Steam Cloud's files, the profiles
 * they made. A released program carries one capture of the game folder, so the profile slots
 * (`profiles/profile 1` to `3`, as the capture names them) keep their place, but what is in them is
 * read from the player's folder when the game asks (each folder once per run, file_fixture.h's
 * listing cache), merged with the user-data overlay as before, and never compared with the capture.
 * Elsewhere a folder on the card may hold files the capture lacks (Explorer's Thumbs.db, a
 * desktop.ini): the game never sees them, so they no longer stop the run; a missing one still does. */
#ifdef SH2_USERDATA_SERVICES
static int cpp_live_profiles(void){
#ifdef __SWITCH__
    return 1;
#else
    static int on=-1;
    if(on<0){const char *v=getenv("PSYNX_LIVE_PROFILES");on=v&&*v=='1';}
    return on;
#endif
}
#else
#define cpp_live_profiles() 0
#endif
/* A profile slot whose files are read live (`profiles/<slot>`), or `profiles` itself. */
static int cpp_live_folder(const char *directory){return cpp_live_profiles()&&!strncasecmp(directory,"profiles/",9);}
static int cpp_live_tree(const char *directory){return cpp_live_folder(directory)||(cpp_live_profiles()&&!strcasecmp(directory,"profiles"));}
#ifdef SH2_USERDATA_SERVICES
/* The host path of `relative` (sub-folder path, '/') in the player's game folder, each part
 * matched without case; 0 when a part is not there. */
static int cpp_live_host_path(const char *relative,char out[1024]){
    const char *root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if(!root)root="sdmc:/switch/psychonauts-nx";
#else
    if(!root)root="game";
#endif
    if(snprintf(out,1024,"%s",root)>=1024)return 0;
    for(const char *p=relative;*p;){
        const char *e=strchr(p,'/');const size_t n=e?(size_t)(e-p):strlen(p);
        char part[260],actual[260];if(!n||n>=sizeof part)return 0;
        memcpy(part,p,n);part[n]=0;
        if(cpp_ci_component(out,part,actual,sizeof actual)!=1)return 0;
        const size_t used=strlen(out);if(used+1+strlen(actual)>=1024)return 0;
        out[used]='/';strcpy(out+used+1,actual);
        p=e?e+1:p+n;
    }
    return 1;
}
#endif
/* Whether the captured game folder has the file at `path` (a sub-folder path, captured spelling).
 * In a live profile slot: whether the player's folder has it. */
static int cpp_game_has_file(const char *path){
    const char *slash=strrchr(path,'/');
    if(!slash){ /* the game folder itself */
        for(unsigned n=0;n<sizeof cpp_find_entries/sizeof *cpp_find_entries;n++)
            if(!*cpp_find_directories[cpp_find_entries[n].directory]&&!strcasecmp(cpp_find_entries[n].name,path))return 1;
        return 0;
    }
#ifdef SH2_USERDATA_SERVICES
    {char directory[260];memcpy(directory,path,(size_t)(slash-path));directory[slash-path]=0;
     if(cpp_live_folder(directory)){char host[1024];struct stat st;return cpp_live_host_path(path,host)&&!stat(host,&st)&&S_ISREG(st.st_mode);}}
#endif
    for(unsigned i=0;i<sizeof cpp_find_directories/sizeof *cpp_find_directories;i++){
        if(strlen(cpp_find_directories[i])!=(size_t)(slash-path)||strncmp(cpp_find_directories[i],path,(size_t)(slash-path)))continue;
        for(unsigned n=0;n<sizeof cpp_find_entries/sizeof *cpp_find_entries;n++)
            if(cpp_find_entries[n].directory==i&&!strcasecmp(cpp_find_entries[n].name,slash+1))return 1;
    }
    return 0;
}
/* The host path of the captured game folder's file at sub-folder path `path` (any case), checked
 * against the SD card like every captured entry; 0 when the game folder has no such file. */
static void cpp_find_verify(unsigned directory,const struct cpp_find_entry *entry);
static int cpp_game_file_host_path(const char *path,char out[1024]){
    const char *slash=strrchr(path,'/');if(!slash)return 0;
#ifdef SH2_USERDATA_SERVICES
    {char directory[260];memcpy(directory,path,(size_t)(slash-path));directory[slash-path]=0;
     if(cpp_live_folder(directory))return cpp_game_has_file(path)&&cpp_live_host_path(path,out);}
#endif
    const char *root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if(!root)root="sdmc:/switch/psychonauts-nx";
#else
    if(!root)root="game";
#endif
    for(unsigned i=0;i<sizeof cpp_find_directories/sizeof *cpp_find_directories;i++){
        if(strlen(cpp_find_directories[i])!=(size_t)(slash-path)||strncasecmp(cpp_find_directories[i],path,(size_t)(slash-path)))continue;
        for(unsigned n=0;n<sizeof cpp_find_entries/sizeof *cpp_find_entries;n++){
            const struct cpp_find_entry *e=&cpp_find_entries[n];
            if(e->directory!=i||strcasecmp(e->name,slash+1))continue;
            cpp_find_verify(i,e);
            return snprintf(out,1024,"%s/%s/%s",root,cpp_find_directories[i],e->name)<1024;
        }
    }
    return 0;
}
static int cpp_find_matches(const char *pattern,const struct cpp_find_entry *e){return cpp_dos_match(pattern,e->name)||(e->alternate[0]&&cpp_dos_match(pattern,e->alternate));}
static int cpp_find_path(const char *text,char out[260]){
    char input[260];size_t n=strlen(text);if(n>=sizeof input)return 0;
    memcpy(input,text,n+1);for(char *p=input;*p;p++){if(*p==92)*p='/';if((unsigned char)*p<32||(unsigned char)*p>=128||strchr("\"<>|",*p))return 0;}
    char *p=input;
    if(strchr(p,':')){const char *cwd=cpp_checked_string(PROCESS_CRT+0x600,260);char base[260];strcpy(base,cwd);for(char *q=base;*q;q++)if(*q==92)*q='/';size_t b=strlen(base);if(strncasecmp(p,base,b)||(p[b]&&p[b]!='/'))return 0;p+=b;}
    else if(*p=='/')return 0;
    if(strchr(p,':'))return 0;
    out[0]=0;unsigned used=0;
    while(*p){while(*p=='/')++p;if(!*p)break;char *end=strchr(p,'/');size_t len=end?(size_t)(end-p):strlen(p);
        if(len==1&&*p=='.'){}
        else if(len==2&&p[0]=='.'&&p[1]=='.'){if(!used)return 0;while(used&&out[used-1]!='/')--used;if(used)--used;out[used]=0;}
        else{if(used)out[used++]='/';if(used+len>=260)return 0;memcpy(out+used,p,len);used+=(unsigned)len;out[used]=0;}
        p+=len;
    }return 1;
}
#ifdef __SWITCH__
/* The port's own files beside the game's in sdmc:/switch/psychonauts-nx (runtime/switch/switch_main.c):
 * not part of the captured game folder, so the check of its top directory leaves them out. Found
 * on hardware (v10, 2026-11-20): GetFileAttributesA stopped on the NRO and the logs. */
static int cpp_find_port_file(unsigned directory,const char *name){
    /* render-thread (v33-v37) and no-render-thread (v38 on): empty switch files the owner adds;
     * profile.txt and profile-all.txt: the hardware profile (runtime/switch/profile_sampler.c). */
    static const char *const own[]={"psychonauts-nx.nro","psychonauts.log","psychonauts-stdout.log","stage.txt","early.txt","frames","userdata","sound",
                                     "render-thread","no-render-thread","profile.txt","profile-all.txt","capture-frames","profile-performance"};
    if(cpp_find_directories[directory][0])return 0;
    for(unsigned i=0;i<sizeof own/sizeof *own;i++)if(!strcasecmp(name,own[i]))return 1;
    return 0;
}
#endif
/* Why the captured game folder check stopped, for the stop report (lock_stop_note). */
static char cpp_find_why[600];
static _Noreturn void cpp_find_refuse(const char *why,const char *path){
    snprintf(cpp_find_why,sizeof cpp_find_why,"game folder check: %s: %s",why,path);
#ifdef CPP_LOCK_STOP_NOTE /* crt_lock_fixture.h; the contract tests include this file alone */
    lock_stop_note=cpp_find_why;
#endif
    lock_stop_at(8,process_crt_target);
}
/* Each captured folder and entry is checked against the SD card once per run, at its first
 * use: the game folder is immutable input, so a second check finds what the first did. Checking
 * again on every GetFileAttributesA (each a full listing of the folder, compared with every
 * captured entry) kept the Switch from its first frame for minutes: the 910-entry shader cache
 * folder was listed twice for each of its ~450 files (2026-11-20). */
static unsigned char cpp_find_checked_directory[sizeof cpp_find_directories/sizeof *cpp_find_directories];
static unsigned char cpp_find_checked_entry[sizeof cpp_find_entries/sizeof *cpp_find_entries];
static void cpp_find_verify_now(unsigned directory,const struct cpp_find_entry *entry);
static void cpp_find_verify(unsigned directory,const struct cpp_find_entry *entry){
    if(cpp_live_tree(cpp_find_directories[directory]))return; /* read live, never compared */
    const size_t captured=sizeof cpp_find_entries/sizeof *cpp_find_entries;
    if(entry&&(entry<cpp_find_entries||entry>=cpp_find_entries+captured)){cpp_find_verify_now(directory,entry);return;} /* not a captured row: no memory */
    unsigned char *checked=entry?&cpp_find_checked_entry[entry-cpp_find_entries]:&cpp_find_checked_directory[directory];
    if(*checked)return;
    cpp_find_verify_now(directory,entry); /* returns only when the check passed */
    *checked=1;
}
static void cpp_find_verify_now(unsigned directory,const struct cpp_find_entry *entry){
    const char *root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
    if(!root)root="sdmc:/switch/psychonauts-nx";
#else
    if(!root)root="game";
#endif
    char path[1024],relative[540];snprintf(path,sizeof path,"%s",root);snprintf(relative,sizeof relative,"%s/%s",cpp_find_directories[directory],entry?entry->name:"");
    char *s=relative;
    while(*s){while(*s=='/')++s;if(!*s)break;char *e=strchr(s,'/');if(e)*e=0;
        if(strcmp(s,".")&&strcmp(s,"..")){
            char actual[260]={0};unsigned found=0;
#ifdef CPP_LISTING_LIMIT
            const int k=cpp_listing(path); /* file_fixture.h: each folder listed once per run */
            if(k>=0){
                for(unsigned i=0;i<cpp_listings[k].count;i++)if(!strcasecmp(cpp_listings[k].names[i],s)){if(strlen(cpp_listings[k].names[i])>=260)exit(91);strcpy(actual,cpp_listings[k].names[i]);++found;}
            }else
#endif
            { /* without file_fixture.h (the contract tests) or with its table full: read the folder */
                DIR *d=opendir(path);if(!d)cpp_find_refuse("cannot open the folder",path);struct dirent *de;
                while((de=readdir(d)))if(!strcasecmp(de->d_name,s)){if(strlen(de->d_name)>=260){closedir(d);exit(91);}strcpy(actual,de->d_name);++found;}
                if(closedir(d))found=0;
            }
            if(found!=1){snprintf(actual,sizeof actual,"%s/%s",path,s);cpp_find_refuse(found?"two names that differ only in case":"missing",actual);}
            size_t used=strlen(path);if(used+1+strlen(actual)>=sizeof path)exit(91);path[used++]='/';strcpy(path+used,actual);
        }s=e?e+1:s+strlen(s);
    }
    struct stat st;if(lstat(path,&st)||S_ISLNK(st.st_mode))cpp_find_refuse("cannot stat",path);
    if(entry){uint32_t attr;memcpy(&attr,entry->header,4);uint32_t hi,lo;memcpy(&hi,entry->header+28,4);memcpy(&lo,entry->header+32,4);
        if(!!S_ISDIR(st.st_mode)!=!!(attr&16)||(!(attr&16)&&(!S_ISREG(st.st_mode)||(uint64_t)st.st_size!=((uint64_t)hi<<32|lo))))cpp_find_refuse("kind or size differs from the captured folder",path);
    }else{
        if(!S_ISDIR(st.st_mode))cpp_find_refuse("not a folder",path);
        /* The captured namespace is explicit immutable input. Reject a changed
           SD directory rather than silently omit added files or invent absence. */
        unsigned char seen[sizeof cpp_find_entries/sizeof *cpp_find_entries];memset(seen,0,sizeof seen);
        DIR *d=opendir(path);if(!d)cpp_find_refuse("cannot open the folder",path);
        struct dirent *de;int invalid=0;errno=0;
        while((de=readdir(d))){
            if(!strcmp(de->d_name,".")||!strcmp(de->d_name,".."))continue;
#ifdef __SWITCH__
            if(cpp_find_port_file(directory,de->d_name))continue;
#endif
            unsigned match=(unsigned)-1;
            for(unsigned i=0;i<sizeof cpp_find_entries/sizeof *cpp_find_entries;i++)if(cpp_find_entries[i].directory==directory&&!strcasecmp(cpp_find_entries[i].name,de->d_name)){
                if(match!=(unsigned)-1){invalid=1;break;}match=i;
            }
            if(match==(unsigned)-1&&cpp_live_profiles())continue; /* an extra file the game never sees */
            if(match==(unsigned)-1||seen[match]){invalid=1;snprintf(cpp_find_why,sizeof cpp_find_why,"%s/%s",path,de->d_name);break;}seen[match]=1;
        }
        if(errno)invalid=1;if(closedir(d))invalid=1;
        for(unsigned i=0;i<sizeof cpp_find_entries/sizeof *cpp_find_entries;i++)if(cpp_find_entries[i].directory==directory&&strcmp(cpp_find_entries[i].name,".")&&strcmp(cpp_find_entries[i].name,"..")&&!seen[i]&&!invalid){
            /* The top folder's extras (manual, redist, Steam's files) differ between installs and the
               game reads none of them by listing: with live profiles a missing one is only logged. */
            if(cpp_live_profiles()&&!*cpp_find_directories[directory]){fprintf(stderr,"game folder: %s is not on the card (not needed)\n",cpp_find_entries[i].name);continue;}
            invalid=1;snprintf(cpp_find_why,sizeof cpp_find_why,"%s/%s",path,cpp_find_entries[i].name);}
        if(invalid){char what[600];snprintf(what,sizeof what,"%s",cpp_find_why);cpp_find_refuse("an entry not in the captured folder, or one missing from the SD card",what);}
    }
}
#include "file_trace.h"
static uint32_t cpp_attributes(uint32_t address){
    file_trace(cpp_checked_string(address,260)); /* PSYNX_TRACE_FILES: GetFileAttributesA's paths too */
    char path[260];if(!cpp_find_path(cpp_checked_string(address,260),path)||!*path||strpbrk(path,"*?"))cpp_find_refuse("a path the port cannot place",cpp_checked_string(address,260));
    for(char *p=path;*p;p++)if((*p=='/'||!p[1]) && p>path){char last=*p=='/'?p[-1]:p[0];if(last=='.'||last==' ')lock_stop_at(8,process_crt_target);}
    char *slash=strrchr(path,'/');char *name=slash?slash+1:path;char directory[260]={0};if(slash)memcpy(directory,path,(size_t)(slash-path));
#ifdef SH2_USERDATA_SERVICES
    {char overlay[260];if(cpp_userdata_path(address,overlay))return 0x20; /* a file the overlay holds */
     if(cpp_userdata_deleted(overlay)){MEM32(g_fs_base+0x34)=2;return 0xffffffffu;}} /* one the game deleted */
#endif
    unsigned id=(unsigned)-1,ancestor=(unsigned)-1;size_t longest=0;
    for(unsigned i=0;i<sizeof cpp_find_directories/sizeof *cpp_find_directories;i++){
        const char *d=cpp_find_directories[i];size_t n=strlen(d);
        if(!strcasecmp(d,directory)){id=i;break;}
        if(!n)ancestor=i;
        if(n>longest && !strncasecmp(d,directory,n) && directory[n]=='/'){ancestor=i;longest=n;}
    }
    if(id==(unsigned)-1){if(ancestor==(unsigned)-1)cpp_find_refuse("a folder outside the captured game folder",path);cpp_find_verify(ancestor,NULL);MEM32(g_fs_base+0x34)=3;return 0xffffffffu;}
#ifdef SH2_USERDATA_SERVICES
    if(cpp_live_folder(cpp_find_directories[id])){ /* the player's own file in a live profile slot */
        char relative[540],host[1024];struct stat st;snprintf(relative,sizeof relative,"%s/%s",cpp_find_directories[id],name);
        if(cpp_live_host_path(relative,host)&&!stat(host,&st)&&S_ISREG(st.st_mode))return 0x20u;
        MEM32(g_fs_base+0x34)=2;return 0xffffffffu;
    }
#endif
    cpp_find_verify(id,NULL);const struct cpp_find_entry *found=NULL;
    for(unsigned i=0;i<sizeof cpp_find_entries/sizeof *cpp_find_entries;i++){
        const struct cpp_find_entry *e=&cpp_find_entries[i];if(e->directory==id && (!strcasecmp(name,e->name)||(e->alternate[0]&&!strcasecmp(name,e->alternate)))){if(found)lock_stop_at(8,process_crt_target);found=e;}
    }
    if(!found){MEM32(g_fs_base+0x34)=2;return 0xffffffffu;}
    cpp_find_verify(id,found);uint32_t attr;memcpy(&attr,found->header,4);return attr;
}
static void cpp_find_write(uint32_t dest,const struct cpp_find_entry *entry){
    if(!process_access(dest,320,3))exit(91);
    memcpy((void *)XBOX_PTR(dest),entry->header,36);
    memcpy((void *)XBOX_PTR(dest+44),entry->name,strlen(entry->name)+1);
    memcpy((void *)XBOX_PTR(dest+304),entry->alternate,strlen(entry->alternate)+1);
}
/* The next entry of search `slot` from its cursor, NULL at the end. */
static const struct cpp_find_entry *cpp_find_step(unsigned slot){
    const unsigned captured=sizeof cpp_find_entries/sizeof *cpp_find_entries;
    for(;;){
        const unsigned n=cpp_searches[slot].cursor;
        if(n<captured){
            cpp_searches[slot].cursor=n+1;const struct cpp_find_entry *e=&cpp_find_entries[n];
            if(e->directory!=cpp_searches[slot].directory||!cpp_find_matches(cpp_searches[slot].pattern,e))continue;
            if(cpp_live_folder(cpp_find_directories[e->directory]))continue; /* the slot's files come live (overlay load) */
#ifdef SH2_USERDATA_SERVICES
            if(*cpp_find_directories[e->directory]){ /* a game-folder file the game deleted */
                char path[520];snprintf(path,sizeof path,"%s/%s",cpp_find_directories[e->directory],e->name);
                if(strlen(path)<260&&cpp_userdata_deleted(path))continue;
            }
            for(unsigned k=0;k<cpp_search_overlay[slot].count;k++)
                if(!strcasecmp(cpp_search_overlay[slot].entry[k].name,e->name)){cpp_search_overlay[slot].taken[k]=1;return &cpp_search_overlay[slot].entry[k];}
#endif
            cpp_find_verify(e->directory,e);return e;
        }
#ifdef SH2_USERDATA_SERVICES
        const unsigned k=n-captured;if(k>=cpp_search_overlay[slot].count)return NULL;
        cpp_searches[slot].cursor=n+1;
        if(cpp_search_overlay[slot].taken[k]||!cpp_find_matches(cpp_searches[slot].pattern,&cpp_search_overlay[slot].entry[k]))continue;
        return &cpp_search_overlay[slot].entry[k];
#else
        return NULL;
#endif
    }
}
static uint32_t cpp_find_next(uint32_t h,uint32_t dest){
    unsigned index=8;for(unsigned i=0;i<8;i++)if(cpp_searches[i].used&&cpp_searches[i].handle==h){index=i;break;}
    if(index==8){MEM32(g_fs_base+0x34)=6;return 0;}
    if(!process_access(dest,320,3))exit(91);
    const struct cpp_find_entry *e=cpp_find_step(index);
    if(e){cpp_find_write(dest,e);return 1;}
    MEM32(g_fs_base+0x34)=18;return 0;
}
static uint32_t cpp_find_first(uint32_t name,uint32_t dest){
    const char *input=cpp_checked_string(name,260);char path[260];CPP_NOTE(input);if(!cpp_find_path(input,path))lock_stop_at(8,process_crt_target);
    if(!process_access(dest,320,3))exit(91);
    char *slash=strrchr(path,'/'),*mask=slash?slash+1:path;char directory[260]={0};if(slash){memcpy(directory,path,(size_t)(slash-path));}
#ifdef SH2_USERDATA_SERVICES
    if(!*directory){
        DIR *overlay=cpp_userdata_opendir(cpp_userdata_root());if(!overlay)lock_stop_at(8,process_crt_target);rewinddir(overlay);struct dirent *e;int affected=0;errno=0;
        /* Overlay files in the root are not listed yet; the overlay's copies of captured
           sub-folders are (the captured entries stand for them). */
        while((e=readdir(overlay)))if(strcmp(e->d_name,".")&&strcmp(e->d_name,"..")&&strcmp(e->d_name,".nx-owner")&&strcmp(e->d_name,".nx-deleted")&&strcmp(e->d_name,".nx-deleted.new")&&!cpp_userdata_is_pending(e->d_name)&&cpp_dos_match(mask,e->d_name)&&
                                      !(cpp_find_directory_spelling(e->d_name)&&!strcmp(cpp_find_directory_spelling(e->d_name),e->d_name)))affected=1;
        int err=errno;if(closedir(overlay)||err||affected)lock_stop_at(8,process_crt_target);
    }
#endif
    unsigned id=(unsigned)-1;for(unsigned i=0;i<sizeof cpp_find_directories/sizeof *cpp_find_directories;i++)if(!strcasecmp(directory,cpp_find_directories[i])){id=i;break;}
    if(id==(unsigned)-1){CPP_NOTE(NULL);MEM32(g_fs_base+0x34)=3;return 0xffffffffu;}
    cpp_find_verify(id,NULL);
    unsigned slot=8;for(unsigned i=0;i<8;i++)if(!cpp_searches[i].used){slot=i;break;}if(slot==8||cpp_search_serial>0x100000)lock_stop_at(8,process_crt_target);
    if(strlen(mask)>=sizeof cpp_searches[slot].pattern)lock_stop_at(8,process_crt_target);
    cpp_searches[slot].directory=id;cpp_searches[slot].cursor=0;strcpy(cpp_searches[slot].pattern,mask);
#ifdef SH2_USERDATA_SERVICES
    cpp_find_overlay_load(slot,id);
#endif
    const struct cpp_find_entry *first=cpp_find_step(slot);
    if(!first){CPP_NOTE(NULL);MEM32(g_fs_base+0x34)=2;return 0xffffffffu;}
    uint32_t h=0x0f090100u+16u*cpp_search_serial++;cpp_searches[slot].used=1;cpp_searches[slot].handle=h;cpp_find_write(dest,first);CPP_NOTE(NULL);return h;
}
#ifdef SH2_USERDATA_SERVICES
/* A live profile slot: after the overlay's files, the player's own files there (file_fixture.h's
 * listing cache, once per run), unless the overlay has one of the same name or the game deleted
 * it. Times are the host's modification time, attributes FILE_ATTRIBUTE_ARCHIVE, no short name,
 * as for the overlay's files. */
static void cpp_find_live_load(unsigned slot,unsigned directory){
    const char *folder=cpp_find_directories[directory];
    if(!cpp_live_folder(folder))return;
    char host[1024];if(!cpp_live_host_path(folder,host))return; /* the player has no such slot */
    const int k=cpp_listing(host);if(k<0)lock_stop_at(8,process_crt_target);
    for(unsigned i=0;i<cpp_listings[k].count;i++){
        const char *name=cpp_listings[k].names[i];
        if(!strcmp(name,".")||!strcmp(name,"..")||strlen(name)>=260||strpbrk(name,":*?\"<>|"))continue;
        int shadowed=0;
        for(unsigned j=0;j<cpp_search_overlay[slot].count;j++)if(!strcasecmp(cpp_search_overlay[slot].entry[j].name,name))shadowed=1;
        char path[520];snprintf(path,sizeof path,"%s/%s",folder,name);
        if(shadowed||strlen(path)>=260||cpp_userdata_deleted(path))continue;
        char file[1300];struct stat st;
        if(snprintf(file,sizeof file,"%s/%s",host,name)>=(int)sizeof file||stat(file,&st)||!S_ISREG(st.st_mode)||st.st_mtim.tv_sec<0)continue;
        if(cpp_search_overlay[slot].count==CPP_FIND_OVERLAY)lock_stop_at(8,process_crt_target);
        struct cpp_find_entry *e=&cpp_search_overlay[slot].entry[cpp_search_overlay[slot].count++];
        memset(e,0,sizeof *e);e->directory=directory;strcpy(e->name,name);
        const uint64_t when=((uint64_t)st.st_mtim.tv_sec*1000000000u+(uint64_t)st.st_mtim.tv_nsec)/100u+116444736000000000ull;
        const uint32_t attr=0x20u,low=(uint32_t)when,high=(uint32_t)(when>>32),size_high=(uint32_t)((uint64_t)st.st_size>>32),size_low=(uint32_t)st.st_size;
        memcpy(e->header,&attr,4);for(unsigned t=0;t<3;t++){memcpy(e->header+4+8*t,&low,4);memcpy(e->header+8+8*t,&high,4);}
        memcpy(e->header+28,&size_high,4);memcpy(e->header+32,&size_low,4);
    }
}
static void cpp_find_overlay_load(unsigned slot,unsigned directory){
    cpp_search_overlay[slot].count=0;memset(cpp_search_overlay[slot].taken,0,sizeof cpp_search_overlay[slot].taken);
    if(!*cpp_find_directories[directory])return; /* the root: handled by cpp_find_first */
    const int root=cpp_userdata_root();DIR *dir=cpp_userdata_opendir_sub(root,cpp_find_directories[directory]);
    if(!dir){if(errno==ENOENT){cpp_find_live_load(slot,directory);return;}lock_stop_at(8,process_crt_target);}
    struct dirent *de;errno=0;
    while((de=readdir(dir))){
        if(!strcmp(de->d_name,".")||!strcmp(de->d_name,"..")||cpp_userdata_is_pending(de->d_name))continue;
        if(cpp_search_overlay[slot].count==CPP_FIND_OVERLAY||strlen(de->d_name)>=260)lock_stop_at(8,process_crt_target);
        char path[520];snprintf(path,sizeof path,"%s/%s",cpp_find_directories[directory],de->d_name);
        struct stat st;if(cpp_userdata_statat(root,path,&st))lock_stop_at(8,process_crt_target);
        /* The overlay's copy of a captured sub-folder: the captured entry stands for it. */
        if(S_ISDIR(st.st_mode)&&!S_ISLNK(st.st_mode)&&cpp_find_directory_spelling(path)&&!strcmp(cpp_find_directory_spelling(path),path))continue;
        if(!S_ISREG(st.st_mode))lock_stop_at(8,process_crt_target);
        struct cpp_find_entry *e=&cpp_search_overlay[slot].entry[cpp_search_overlay[slot].count++];
        memset(e,0,sizeof *e);e->directory=directory;strcpy(e->name,de->d_name);
        if(st.st_mtim.tv_sec<0)lock_stop_at(8,process_crt_target);
        const uint64_t when=((uint64_t)st.st_mtim.tv_sec*1000000000u+(uint64_t)st.st_mtim.tv_nsec)/100u+116444736000000000ull; /* as GetFileTime */
        const uint32_t attr=0x20u,low=(uint32_t)when,high=(uint32_t)(when>>32),size_high=(uint32_t)((uint64_t)st.st_size>>32),size_low=(uint32_t)st.st_size;
        memcpy(e->header,&attr,4);for(unsigned t=0;t<3;t++){memcpy(e->header+4+8*t,&low,4);memcpy(e->header+8+8*t,&high,4);}
        memcpy(e->header+28,&size_high,4);memcpy(e->header+32,&size_low,4);
    }
    const int error=errno;if(closedir(dir)||error)lock_stop_at(8,process_crt_target);
    cpp_find_live_load(slot,directory);
}
#endif
static uint32_t cpp_find_close(uint32_t h){
    for(unsigned i=0;i<8;i++)if(cpp_searches[i].used&&cpp_searches[i].handle==h){cpp_searches[i].used=0;return 1;}
    MEM32(g_fs_base+0x34)=6;return 0;
}

static uint32_t cpp_ascii_stricmp(uint32_t a,uint32_t b){
    const unsigned char *x=(const unsigned char *)cpp_checked_string(a,260),*y=(const unsigned char *)cpp_checked_string(b,260);
    for(unsigned i=0;i<260;i++){
        unsigned l=x[i],r=y[i];if(l>=128||r>=128)lock_stop_at(8,process_crt_target);
        unsigned lc=(l>='A'&&l<='Z')?l+32:l,rc=(r>='A'&&r<='Z')?r+32:r;
        if(lc!=rc||!l||!r)return lc-rc;
    }lock_stop_at(8,process_crt_target);return 0;
}
