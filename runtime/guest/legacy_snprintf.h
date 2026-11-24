#include <math.h>
/* Narrow MSVCR90 _snprintf over checked x86 stack slots. SH2's rt_format
   supplies the typed-per-conversion model; legacy count/NUL semantics differ.
   Format and all inputs are validated into owned storage before any guest write. */
static uint32_t cpp_format_arg(uint32_t *args,unsigned *used,uint32_t token) {
    if((*used)++>=32)lock_stop_at(8,token);
    if(!process_access(*args,4,1) || *args>UINT32_MAX-4)exit(91);
    uint32_t value=MEM32(*args);*args+=4;return value;
}
/* VC90 "%.<precision>g" of a finite double, as measured for precision 16 under the game's x87
   control word (manifests/windows/crt_sprintf_g_reference.json, 300,000 values, all equal):
   the value's 17 significant digits, correctly rounded, are rounded again to `precision`
   digits with ties going up; then %g's layout (exponent form below 1e-4 or from 10^precision,
   trailing zeros removed) with an exponent of at least three digits. Returns the length. */
static int cpp_format_vc90_g(double value,int precision,char *out,size_t size) {
    char e17[40],digits[24];
    const int negative=signbit(value)!=0;
    if(value==0.0)return snprintf(out,size,negative?"-0":"0");
    const int e17_length=snprintf(e17,sizeof e17,"%.16e",fabs(value));   /* d.dddddddddddddddde±XX[X] */
    if((e17_length!=22 && e17_length!=23) || e17[1]!='.' || e17[18]!='e')return -1;
    digits[0]=e17[0];memcpy(digits+1,e17+2,16);digits[17]=0;
    int exponent=atoi(e17+19);
    char kept[24];memcpy(kept,digits,(size_t)precision);kept[precision]=0;
    if(digits[precision]>='5') {
        int at=precision-1;
        while(at>=0 && kept[at]=='9'){kept[at]='0';at--;}
        if(at>=0)kept[at]++;
        else {memmove(kept+1,kept,(size_t)precision);kept[0]='1';kept[precision]=0;exponent++;}
    }
    int length=precision;while(length>1 && kept[length-1]=='0')length--;kept[length]=0;
    const char *sign=negative?"-":"";
    if(exponent< -4 || exponent>=precision)
        return snprintf(out,size,"%s%c%s%se%c%03d",sign,kept[0],length>1?".":"",kept+1,exponent<0?'-':'+',exponent<0?-exponent:exponent);
    if(exponent>=0) {
        char whole[24],fraction[24];
        for(int i=0;i<=exponent;i++)whole[i]=i<length?kept[i]:'0';
        whole[exponent+1]=0;
        snprintf(fraction,sizeof fraction,"%s",length>exponent+1?kept+exponent+1:"");
        return snprintf(out,size,"%s%s%s%s",sign,whole,*fraction?".":"",fraction);
    }
    return snprintf(out,size,"%s0.%.*s%s",sign,-exponent-1,"00000",kept);
}
/* VC90 "%f" (six places) of a finite double with |value| < 1e10, as measured under the game's x87
   control word (manifests/windows/crt_sprintf_f_reference.json: 263,482 such values, all equal):
   the value's 17 significant digits, correctly rounded, rounded again at the sixth place with
   ties going up; a negative value keeps its sign even when it prints as zero. From 1e10 up the
   17th digit is printed and VC90's can differ from correct rounding (measured), so the caller
   refuses those. Returns the length. */
static int cpp_format_vc90_f(double value,char *out,size_t size) {
    enum {PLACES=6};
    char digits[24],e17[40];int exponent=0;
    if(value==0.0)memset(digits,'0',17);
    else {
        const int e17_length=snprintf(e17,sizeof e17,"%.16e",fabs(value));
        if((e17_length!=22 && e17_length!=23) || e17[1]!='.' || e17[18]!='e')return -1;
        digits[0]=e17[0];memcpy(digits+1,e17+2,16);exponent=atoi(e17+19);
    }
    digits[17]=0;
    const int keep=PLACES+exponent+1; /* digits that stay: at most 16 below 1e10 */
    if(keep>16)return -1;
    char number[24]={0};int length=keep>0?keep:0;memcpy(number,digits,(size_t)length);
    if(keep>=0 && digits[keep]>='5') {
        int at=length-1;
        while(at>=0 && number[at]=='9'){number[at]='0';at--;}
        if(at>=0)number[at]++;
        else {memmove(number+1,number,(size_t)length);number[0]='1';length++;}
    }
    char padded[32];int pad=length<PLACES+1?PLACES+1-length:0;
    memset(padded,'0',(size_t)pad);memcpy(padded+pad,number,(size_t)length);length+=pad;padded[length]=0;
    return snprintf(out,size,"%s%.*s.%s",signbit(value)?"-":"",length-PLACES,padded,padded+length-PLACES);
}
/* Formats into `out` (65,537 bytes) and returns the length; the caller places the result. */
static size_t cpp_format_core(uint32_t format,uint32_t args,uint32_t token,char *out) {
    const unsigned char *fmt=(const unsigned char *)cpp_checked_string(format,1024);
    char field[16385],spec[48];size_t len=0;unsigned used=0;
#ifdef CPP_LOCK_STOP_NOTE
    const char *outer_note=lock_stop_note;lock_stop_note=(const char *)fmt; /* named if formatting stops */
#endif
    for(size_t at=0;fmt[at];) {
        if(fmt[at]!='%'){if(len==65536)lock_stop_at(8,token);out[len++]=(char)fmt[at++];continue;}
        ++at;if(fmt[at]=='%'){if(len==65536)lock_stop_at(8,token);out[len++]='%';++at;continue;}
        char flags[6]={0};unsigned nf=0;
        while(fmt[at] && strchr("-+ #0",fmt[at])) {
            if(!strchr(flags,fmt[at])){if(nf==5)lock_stop_at(8,token);flags[nf++]=(char)fmt[at];}
            ++at;
        }
        int width=0,precision=-1;
        if(fmt[at]=='*') {
            width=(int32_t)cpp_format_arg(&args,&used,token);++at;
            if(width<0){if(width< -4096)lock_stop_at(8,token);width=-width;if(!strchr(flags,'-'))flags[nf++]='-';}
        } else while(fmt[at]>='0'&&fmt[at]<='9'){width=width*10+fmt[at++]-'0';if(width>4096)lock_stop_at(8,token);}
        if(width>4096)lock_stop_at(8,token);
        if(fmt[at]=='.') {
            ++at;precision=0;
            if(fmt[at]=='*'){precision=(int32_t)cpp_format_arg(&args,&used,token);++at;if(precision<0)precision=-1;}
            else while(fmt[at]>='0'&&fmt[at]<='9'){precision=precision*10+fmt[at++]-'0';if(precision>4096)lock_stop_at(8,token);}
            if(precision>4096)lock_stop_at(8,token);
        }
        char size=0;if(fmt[at]=='h'||fmt[at]=='l'){size=(char)fmt[at++];}
        char conversion=(char)fmt[at++];
        if(conversion=='g') {
            /* Only the measured form: "%.16g", no flags, width or size. */
            if(nf || width || size || precision!=16)lock_stop_at(8,token);
            const uint32_t low=cpp_format_arg(&args,&used,token),high=cpp_format_arg(&args,&used,token);
            const uint64_t bits=(uint64_t)high<<32|low;double value;memcpy(&value,&bits,sizeof value);
            if(!isfinite(value))lock_stop_at(8,token);
            const int produced=cpp_format_vc90_g(value,precision,field,sizeof field);
            if(produced<0 || (unsigned)produced>=sizeof field || len+(unsigned)produced>65536)lock_stop_at(8,token);
            memcpy(out+len,field,(unsigned)produced);len+=(unsigned)produced;
            continue;
        }
        if(conversion=='f') {
            /* Only the measured form: "%f", no flags, width, precision or size, below 1e10. */
            if(nf || width || size || precision!=-1)lock_stop_at(8,token);
            const uint32_t low=cpp_format_arg(&args,&used,token),high=cpp_format_arg(&args,&used,token);
            const uint64_t bits=(uint64_t)high<<32|low;double value;memcpy(&value,&bits,sizeof value);
            if(!isfinite(value) || !(fabs(value)<1e10))lock_stop_at(8,token);
            const int produced=cpp_format_vc90_f(value,field,sizeof field);
            if(produced<0 || (unsigned)produced>=sizeof field || len+(unsigned)produced>65536)lock_stop_at(8,token);
            memcpy(out+len,field,(unsigned)produced);len+=(unsigned)produced;
            continue;
        }
        if(!conversion || !strchr("diuoxXscp",conversion) || (size && !strchr("diuoxX",conversion)))lock_stop_at(8,token);
        uint32_t value=cpp_format_arg(&args,&used,token);int written=0;
        if(conversion=='s') {
            char string[4097];unsigned n=0;unsigned limit=precision<0?4096u:(unsigned)precision;
            if(!value){const char *null="(null)";while(n<limit && null[n]){string[n]=null[n];++n;}}
            else {
                while(n<limit){if((uint64_t)value+n>UINT32_MAX||!process_access(value+n,1,1))exit(91);unsigned char c=MEM8(value+n);if(!c)break;string[n++]=(char)c;}
                if(precision<0 && n==limit)lock_stop_at(8,token);
            }
            string[n]=0;
            /* VC90 zero-pads narrow strings too; '-' still selects spaces. */
            unsigned padded=(unsigned)width>n?(unsigned)width:n;
            memset(field,strchr(flags,'0')&&!strchr(flags,'-')?'0':' ',padded);memcpy(field+(strchr(flags,'-')?0:padded-n),string,n);written=(int)padded;
        } else if(conversion=='c') {
            if(precision>=0)lock_stop_at(8,token);
            unsigned padded=width>1?(unsigned)width:1u;
            memset(field,strchr(flags,'0')&&!strchr(flags,'-')?'0':' ',padded);
            field[strchr(flags,'-')?0:padded-1]=(char)(value&255);written=(int)padded;
        } else if(conversion=='p') {
            if(precision>=0)lock_stop_at(8,token);
            snprintf(spec,sizeof spec,"%%%s%s%d.8X",strchr(flags,'-')?"-":"",strchr(flags,'#')?"#":"",width);
            written=snprintf(field,sizeof field,spec,(unsigned)value);
        } else {
            if(conversion=='c' && precision>=0)lock_stop_at(8,token);
            char prec[16]={0};if(precision>=0)snprintf(prec,sizeof prec,".%d",precision);
            snprintf(spec,sizeof spec,"%%%s%d%s%c",flags,width,prec,conversion);
            if(conversion=='d'||conversion=='i')written=snprintf(field,sizeof field,spec,size=='h'?(int)(int16_t)value:(int32_t)value);
            else if(conversion=='c')written=snprintf(field,sizeof field,spec,(int)(value&255));
            else written=snprintf(field,sizeof field,spec,size=='h'?(unsigned)(uint16_t)value:(unsigned)value);
        }
        if(written<0 || (unsigned)written>=sizeof field || len+(unsigned)written>65536)lock_stop_at(8,token);
        memcpy(out+len,field,(unsigned)written);len+=(unsigned)written;
    }
#ifdef CPP_LOCK_STOP_NOTE
    lock_stop_note=outer_note;
#endif
    return len;
}
static uint32_t cpp_format_checked(uint32_t dest,uint32_t count,uint32_t format,uint32_t args,uint32_t token,int secure) {
    if(count>65536)lock_stop_at(8,token);
    char out[65537];
    const size_t len=cpp_format_core(format,args,token,out);
    if(secure && (!count || len>=count))lock_stop_at(8,token);
    if(!secure && !dest && !count)return (uint32_t)len; /* VC90 sizing query */
    size_t emitted=len<count?len+1:count;
    if(emitted && !process_access(dest,(uint32_t)emitted,3))exit(91);
    out[len]=0;if(emitted)memcpy((void *)XBOX_PTR(dest),out,emitted);
    /* VC90 sets ERANGE even for an exact fit (and empty/count=0).
       The bounded process has one owned guest CRT thread, separate from the
       host libc errno and the Win32 TIB LastError cell. */
    if(!secure && len>=count)MEM32(PROCESS_CRT+0xf80u)=34;
    return len>count?UINT32_MAX:(uint32_t)len;
}
static uint32_t cpp_legacy_snprintf(uint32_t d,uint32_t n,uint32_t f,uint32_t a,uint32_t t){return cpp_format_checked(d,n,f,a,t,0);}
static uint32_t cpp_secure_vsprintf(uint32_t d,uint32_t n,uint32_t f,uint32_t a,uint32_t t){return cpp_format_checked(d,n,f,a,t,1);}
