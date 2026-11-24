"""Independent byte/integer VC90 narrow formatter for the x86 oracle.

This deliberately does not use the native implementation or libc formatting.
Unreviewed formats raise Unsupported before the caller writes guest memory.
"""
class Unsupported(ValueError):pass
def signed(n):return n if n<0x80000000 else n-0x100000000
def render(fmt,argument,read_byte):
    output=bytearray();at=0;used=0
    def arg():
        nonlocal used
        if used==32:raise Unsupported('vararg budget')
        used+=1;return argument()
    def append(raw):
        output.extend(raw)
        if len(output)>65536:raise Unsupported('output budget')
    while at<len(fmt):
        if fmt[at]!=37:append(fmt[at:at+1]);at+=1;continue
        at+=1
        if fmt[at:at+1]==b'%':append(b'%');at+=1;continue
        flags=set()
        while at<len(fmt) and fmt[at] in b'-+ #0':flags.add(fmt[at]);at+=1
        width=0;precision=None
        if fmt[at:at+1]==b'*':width=signed(arg());at+=1
        else:
            while at<len(fmt) and 48<=fmt[at]<=57:
                width=width*10+fmt[at]-48;at+=1
                if width>4096:raise Unsupported('width')
        if width<0:flags.add(45);width=-width
        if width>4096:raise Unsupported('width')
        if fmt[at:at+1]==b'.':
            at+=1;precision=0
            if fmt[at:at+1]==b'*':precision=signed(arg());at+=1;precision=None if precision<0 else precision
            else:
                while at<len(fmt) and 48<=fmt[at]<=57:
                    precision=precision*10+fmt[at]-48;at+=1
                    if precision>4096:raise Unsupported('precision')
            if precision is not None and precision>4096:raise Unsupported('precision')
        size=fmt[at:at+1]
        if size in (b'h',b'l'):at+=1
        else:size=b''
        conv=fmt[at:at+1];at+=1
        if conv not in (b'd',b'i',b'u',b'o',b'x',b'X',b's',b'c',b'p') or (size and conv in (b's',b'c',b'p')):raise Unsupported('conversion')
        value=arg()
        if conv==b's':
            raw=bytearray();limit=4096 if precision is None else precision
            for i in range(limit):
                c=(b'(null)'[i] if i<6 else 0) if value==0 else read_byte(value+i)
                if not c:break
                raw.append(c)
            else:
                if precision is None:raise Unsupported('string budget')
            raw=bytes(raw)
        elif conv==b'c':
            if precision is not None:raise Unsupported('char precision')
            raw=bytes([value&255])
        else:
            prefix=b''
            if conv==b'p':
                if precision is not None:raise Unsupported('pointer precision')
                raw=(b'0X'if 35 in flags and value else b'')+f'{value:08X}'.encode();flags.discard(48)
            else:
                if size==b'h':value&=65535
                if conv in (b'd',b'i'):
                    if size==b'h':value=value if value<32768 else value-65536
                    else:value=signed(value)
                    if value<0:prefix=b'-';value=-value
                    elif 43 in flags:prefix=b'+'
                    elif 32 in flags:prefix=b' '
                raw=(str(value) if conv in (b'd',b'i',b'u') else format(value,'o' if conv==b'o' else 'x' if conv==b'x' else 'X')).encode()
                if precision==0 and value==0:raw=b''
                if precision is not None:raw=b'0'*max(0,precision-len(raw))+raw
                if 35 in flags:
                    if conv==b'o' and not raw.startswith(b'0'):raw=b'0'+raw
                    elif conv in (b'x',b'X') and value:prefix=b'0x' if conv==b'x' else b'0X'
                if 48 in flags and 45 not in flags and precision is None:raw=b'0'*max(0,width-len(prefix)-len(raw))+raw
                raw=prefix+raw
        pad=b'0'if conv in (b's',b'c') and 48 in flags and 45 not in flags else b' '
        padding=pad*max(0,width-len(raw))
        append(raw+padding if 45 in flags else padding+raw)
    return bytes(output)
def bounded(raw,count,*,query=False):
    if not 0<=count<=65536:raise Unsupported('count')
    if query:
        if count:raise Unsupported('query count')
        return len(raw),b''
    emitted=(raw+b'\0') if len(raw)<count else raw[:count]
    return (-1 if len(raw)>count else len(raw)),emitted

def secure(raw,count):
    if not 0<count<=65536 or len(raw)>=count:raise Unsupported('secure invalid-parameter path')
    return len(raw),raw+b'\0'
