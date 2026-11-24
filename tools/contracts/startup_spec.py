"""Audited metadata for one unnamed original startup helper; not recovered symbol names."""
ENTRY=0x006EDE5E
SIZE=150
DIGEST="84c52e7c7618b9106536ac3582ab8190619765276d052def0b0675713903d122"
RETURN=0x006ED7A4
COOKIE=0x00781F90
COMPLEMENT=COOKIE+4
DEFAULT_COOKIE=0xBB40E64E
STACK=0x01000000
STACK_SIZE=0x10000
ESP=STACK+STACK_SIZE-0x100
SEED=0x50535937
IMPORTS={}
for index,(name,iat,site,argc) in enumerate((
    ("GetSystemTimeAsFileTime",0x700078,0x6EDE95,1),
    ("GetCurrentProcessId",0x700054,0x6EDEA1,0),
    ("GetCurrentThreadId",0x700034,0x6EDEA9,0),
    ("GetTickCount",0x700090,0x6EDEB1,0),
    ("QueryPerformanceCounter",0x70011C,0x6EDEBD,1))):
    IMPORTS[name]={"dll":"KERNEL32.dll","iat":hex(iat),"site":hex(site),
                   "token":hex(0xFE000000+index*16),"stack_arguments":argc}

PE_ENTRY=0x006ED79F
PE_ENTRY_SIZE=10
PE_ENTRY_DIGEST="ea4a1fdd30066cc3e802eaca508bbfb1e2cb469174886aa370c92d13d7281825"
CRT_HANDOFF=0x006ED480
BOUNDARIES={"crt_handoff":{"site":hex(RETURN),"target":hex(CRT_HANDOFF),
                           "evidence":"Original PE entry terminal JMP; breakpoint before first CRT instruction, not a translated CRT function."}}

FILTER_ENTRY=0x006EDC0C
FILTER_SIZE=14
FILTER_DIGEST="ff5dcdcdcd587807a549330fda9499590549bb907ec3e00b94144ace3077901e"
FILTER_CALLBACK=0x006EDBCA
FILTER_POINTER_SLOT=0x00701EB0
FILTER_IMPORTS={"SetUnhandledExceptionFilter":{"dll":"KERNEL32.dll","iat":"0x700018","site":"0x6edc11",
                                              "token":"0xfe000050","stack_arguments":1}}

# One page with guard pages on either side; no general TEB implementation.
TIB=0x02001000

SEH_PROLOG=0x006EDB4C
SEH_EPILOG=0x006EDB91
SEH_HANDLER=0x006EDBA5
SEH_SCOPE=0x0077BB08
CRT_PREFIX_END=0x006ED49E
CRT_PREFIX_SIZE=CRT_PREFIX_END-CRT_HANDOFF
CRT_PREFIX_IMPORTS={"GetStartupInfoA":{"dll":"KERNEL32.dll","iat":"0x70001c","site":"0x6ed498",
                                      "token":"0xfe000060","stack_arguments":1}}
CRT_PREFIX_REVIEW={"crt_prefix":{"full_size":479,
    "full_sha256":"cbb4c6a40279476df2f2670e4abd63a213851c19f69de4f015c26758ab5d15a0",
    "end":CRT_PREFIX_END,"site":0x6ED498,"iat":0x70001C}}

# Exact reviewed native-probe ranges; these labels are not recovered symbols.
SEH_RANGES={'seh_prolog': (7265100, 69, 'bd8a1ba7d914de51af6d95bb915bdc23e14f0896f731eb88b91b7334d9d2bbc6'), 'seh_epilog': (7265169, 20, '39142b8d79823b8b3c0dd534ee99caf6c8cce4347b7608cfc004a14c873f7411'), 'crt_prefix': (7263360, 30, '7dbe579fa9ad0e8aaee93d56fa0f8022fb8bff69789dcc33b84ac8d634bd0ebc')}

# Continued CRT: return from startup-info API, stop at first CAS import entry.
CRT_STARTUP_END=0x006ED4C4
CRT_STARTUP_RANGE=(CRT_HANDOFF,68,"db14f2ba22901d98fd018af12946fa0c9362196879911fa5c62cb6031e171314")
CRT_STARTUP_IMPORTS={
 "GetStartupInfoA":{"dll":"KERNEL32.dll","iat":"0x70001c","site":"0x6ed498","token":"0xfe000060","stack_arguments":1},
 "InterlockedCompareExchange":{"dll":"KERNEL32.dll","iat":"0x700020","site":"0x6ed4be","token":"0xfe000070","stack_arguments":3}}
CRT_STARTUP_REVIEW={"crt_startup":{"full_size":479,
 "full_sha256":"cbb4c6a40279476df2f2670e4abd63a213851c19f69de4f015c26758ab5d15a0",
 "end":CRT_STARTUP_END,"site":0x6ED4BE,"iat":0x700020}}

# Phase 11: bounded lock/state prefix. Imported CRT bodies remain unsupported.
CRT_LOCK_END=0x006ED555
CRT_LOCK_RANGE=(CRT_HANDOFF,213,"59107faac4360da6343b3a81a2569e69de8110b88de93ddee11f55ad2a1b6e70")
CRT_LOCK_THUNKS={
 "crt_amsg_exit":(0x006EDC1A,6,"386491f7d983f004d70485a2ed74a35ca59031c0b7af3d37a5652dd1afcefd66"),
 "crt_initterm_e":(0x006EDDE4,6,"83af8cf0a61dc1bd8680c5b9b475eedeeffe9daac2a9cad004fd8864e18b02d7"),
 "crt_initterm":(0x006EDDDE,6,"fb6de1387578e2fb1d7ddccd08d6b759ddd5878e8c5d5b1b2b0daa1fc06c6f03")}
CRT_LOCK_IMPORTS={
 **CRT_STARTUP_IMPORTS,
 "Sleep":{"dll":"KERNEL32.dll","iat":"0x7000a4","site":"0x6ed4d8","token":"0xfe000080","stack_arguments":1},
 "InterlockedExchange":{"dll":"KERNEL32.dll","iat":"0x700024","site":"0x6ed54f","token":"0xfe000090","stack_arguments":2},
 "_amsg_exit":{"dll":"MSVCR90.dll","iat":"0x70017c","site":"0x6edc1a","token":"0xfe0000a0","stack_arguments":1},
 "_initterm_e":{"dll":"MSVCR90.dll","iat":"0x70015c","site":"0x6edde4","token":"0xfe0000b0","stack_arguments":2},
 "_initterm":{"dll":"MSVCR90.dll","iat":"0x700160","site":"0x6eddde","token":"0xfe0000c0","stack_arguments":2}}
CRT_LOCK_BOUNDARIES={
 "post_lock":{"site":"0x6ed54b","target":"0x6ed555","evidence":"Original same-owner branch skips release; checked pre-next-stage breakpoint."},
 "init_failure":{"site":"0x6ed51a","target":"0x6ed64d","evidence":"Static nonzero initializer-result exit; unreachable while _initterm_e stops at import entry."}}
CRT_LOCK_REVIEW={"crt_lock":{**CRT_STARTUP_REVIEW["crt_startup"],"end":CRT_LOCK_END,"site":0x6ED54F,"iat":0x700024,
    "branches":{0x6ED54B:0x6ED555,0x6ED51A:0x6ED64D}}}
CRT_LOCK_TAILS={"crt_amsg_exit":0x70017C,"crt_initterm_e":0x70015C,"crt_initterm":0x700160}
