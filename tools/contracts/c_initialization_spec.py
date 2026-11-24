"""Reviewed normal C-initialization continuation; labels are project metadata."""
from tools.contracts import initializer_spec as J;from tools.contracts import startup_spec as K
RANGES={
 "second_initializer":(0x6EDA45,13,"b96daa2e0e19da4a44d98ba812dbfaef5deb1c896c490abbbbfbfc95f3847f6c"),
 "cpu_probe":(0x6ED9E3,98,"61ca70bde51cfae8fb59959cd5c3d6840cb00422212ba4f3b635aaf24eb354aa"),
 "sse_probe":(0x6ED993,80,"dd5c2f22095d2780d10581241093f79597d8d76c7062e1edbede78495d508d81"),
 "seh_epilog":K.SEH_RANGES["seh_epilog"],
 "filter_initializer":(K.FILTER_ENTRY,K.FILTER_SIZE,K.FILTER_DIGEST)}
IMPORTS={**J.IMPORTS,**K.FILTER_IMPORTS}
CALL_SOURCES={**J.CALL_SOURCES,"cpu_probe":0x6EDA45,"sse_probe":0x6EDA32}
EXCEPTION_ENTRIES={"sse_probe":[0x6ED9B0,0x6ED9CC]}
