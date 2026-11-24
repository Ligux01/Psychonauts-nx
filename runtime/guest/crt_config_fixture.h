/* Only the reached VC90 read-mode missing configuration contract is admitted. */
static uint32_t cpp_crt_errno,cpp_crt_doserrno;
static uint32_t cpp_crt_config_open(uint32_t address,uint32_t mode){
 if(g_fs_base!=PROCESS_TIB || strcmp(cpp_checked_string(mode,8),"r"))lock_stop_at(8,process_crt_target);
 char actual[260];if(cpp_userdata_path(address,actual))lock_stop_at(8,process_crt_target);
 const char *root=getenv("PSYCHONAUTS_GAME_ROOT");
#ifdef __SWITCH__
 if(!root)root="sdmc:/switch/psychonauts-nx";
#else
 if(!root)root="game";
#endif
 struct stat st;if(lstat(root,&st)||!S_ISDIR(st.st_mode)||S_ISLNK(st.st_mode))lock_stop_at(8,process_crt_target);
 DIR *directory=opendir(root);if(!directory)lock_stop_at(8,process_crt_target);
 unsigned found=0;struct dirent *entry;errno=0;
 while((entry=readdir(directory)))if(!strcasecmp(entry->d_name,actual))++found;
 int error=errno;if(closedir(directory)||error||found)lock_stop_at(8,process_crt_target);
 cpp_crt_errno=cpp_crt_doserrno=2;MEM32(g_fs_base+0x34)=2;return 0;
}
