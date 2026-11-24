"""Pinned original first-C-initializer closure and bounded service frontier."""
from tools.contracts import startup_spec as K
ROOT=0x6ED6BE
NEXT=0x6EDA45
CRT=0x02003000
DATA_IAT=0x700150
RANGES={
 "first_initializer":(ROOT,225,"ffe090128c3ccf3b0baddfa399c078cd6dbccdd005a9c04fbe211d2f5cbb9024"),
 "internal_empty_walk":(0x6EDC26,38,"aac940712c781f9374f57bad53f752d6eb34e550db885243b32d6051f38e23e5"),
 "initializer_zero":(0x6EDE49,3,"4bc724f3b1d0caf4fe369c18cba3102e6c4ea057f63fe1587e3973134a7f755e"),
 "initializer_fp":(0x6EDE14,43,"a315fd5c2183c99805299b6fa5bfe02ec2899966ae353e062511185f8a988c93"),
 "controlfp_tail":(0x6EE012,6,"591a4fbb00364709be9d5b289883d183df884378d62b9ad0163e5807800d383b"),
 "watson_tail":(0x6EE00C,6,"628c949236a0321407ec5ab1cf0cc9d6459577b13b9ebe70fb93ca1d8d862c6b")}
CALL_SOURCES={"internal_empty_walk":0x6ED766,"initializer_zero":0x6ED76B,
 "initializer_fp":0x6ED785,"controlfp_tail":0x6EDE24,"watson_tail":0x6EDE35}
IMPORTS=dict(K.CRT_LOCK_IMPORTS)
for name,slot,site,token,args in (
 ("__set_app_type",0x700140,0x6ED724,0xFE000100,1),
 ("_encode_pointer",0x70018C,0x6ED72C,0xFE000110,1),
 ("__p__fmode",0x700144,0x6ED73E,0xFE000120,0),
 ("__p__commode",0x700148,0x6ED74C,0xFE000130,0),
 ("__setusermatherr",0x700154,0x6ED77E,0xFE000140,1),
 ("_configthreadlocale",0x700158,0x6ED795,0xFE000150,1),
 ("_controlfp_s",0x700350,0x6EE012,0xFE000160,3),
 ("_invoke_watson",0x700130,0x6EE00C,0xFE000170,5)):
 IMPORTS[name]={"dll":"MSVCR90.dll","iat":hex(slot),"site":hex(site),"token":hex(token),"stack_arguments":args}
TAILS={**K.CRT_LOCK_TAILS,"controlfp_tail":0x700350,"watson_tail":0x700130}
