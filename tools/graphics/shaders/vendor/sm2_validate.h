// Project-owned admission validator. This is deliberately a subset, not SM2 conformance.
#pragma once
#include <set>
#include "sm2_limits.h"
namespace d9sh {
inline bool validate_sm2(const std::vector<uint8_t>& bytes, std::string& why,bool model_limits=true) {
    auto fail=[&](const char* s){why=s;return false;};
    if(bytes.size()<8 || bytes.size()%4 || bytes.size()>65536) return fail("bytecode size/alignment");
    auto word=[&](size_t n){uint32_t v;memcpy(&v,bytes.data()+n*4,4);return v;};
    const auto version=word(0); const bool ps=version==0xffff0200u;
    if(!ps && version!=0xfffe0200u)return fail("only exact vs_2_0/ps_2_0 admitted");
    const size_t words=bytes.size()/4;size_t at=1;unsigned count=0,arithmetic_slots=0,texture_slots=0;
    std::set<uint32_t> declared, defined;std::map<uint32_t,std::array<uint32_t,4>> def_words;bool code_started=false;
    std::vector<uint32_t> blocks;bool seen_else=false,subroutine=false;std::set<uint32_t> idefined,bdefined;
    std::set<uint32_t> invalid_scratch,block_entry,then_scratch;
    auto bool_source=[](uint32_t w){return (w&~15u)==0xe0e40800u||(w&~15u)==0xede40800u;};
    auto type=[](uint32_t w){return ((w>>28)&7)|((w&0x1800)>>8);};
    auto index=[](uint32_t w){return w&0x7ff;};
    auto valid_token=[](uint32_t w){return (w&0x80000000u) && !(w&0xc000u);};
    auto readable=[&](uint32_t w){auto t=type(w),i=index(w);
        if(t==0)return i<12;
        if(t==1)return i<(ps?2u:16u) && declared.count((t<<16)|i);
        if(t==2)return i<(ps?32u:256u);
        if(ps && t==3)return i<8 && declared.count((t<<16)|i);
        return false;
    };
    while(at<words){
        uint32_t tok=word(at),op=tok&0xffff;
        if(op==0xffff){if(tok!=0xffff || at+1!=words)return fail("END/trailing tokens");if(!blocks.empty())return fail("unclosed static block");return true;}
        if(op==0xfffe){size_t n=(tok>>16)&0x7fff;if(tok&0x80000000u || n>words-at-1)return fail("truncated/reserved comment");at+=1+n;continue;}
        if(++count>512)return fail("instruction budget");
        if(tok&0xf0000000u)return fail("predication/coissue/reserved instruction bits");
        unsigned ctrl=(tok>>16)&255;
        if(ctrl && !(op==66 && ps && ctrl<=2))return fail("unsupported instruction control");
        int operands=-1;
        switch(op){
        case 0:case 28:operands=0;break;
        case 25:case 30:if(!ps)operands=1;break;
        case 26:case 27:case 47:if(!ps)operands=2;break;
        case 38:case 40:if(!ps)operands=1;break;
        case 29:case 39:case 42:case 43:if(!ps)operands=0;break;
        case 48:if(!ps)operands=5;break;
        case 1:case 6:case 7:case 14:case 15:case 16:case 19:case 35:case 36:case 46:operands=2;break;
        case 2:case 3:case 5:case 8:case 9:case 10:case 11:case 12:case 13:case 17:case 20:case 21:case 22:case 23:case 24:case 32:case 33:operands=3;break;
        case 4:case 18:case 34:case 37:case 88:case 90:operands=4;break;
        case 31:operands=2;break;
        case 81:operands=5;break;
        case 65:if(ps)operands=1;break;
        case 66:if(ps)operands=3;break;
        default:break;
        }
        if(ps&&op==28)return fail("RET is not ps_2_0");
        if(model_limits){
            if(ps&&op==66)texture_slots+=sm2_slot_cost(op);else arithmetic_slots+=sm2_slot_cost(op);
            if((ps&&(arithmetic_slots>64||texture_slots>32))||(!ps&&arithmetic_slots>256))return fail("model2_0 instruction-slot budget exceeded");
        }
        if(operands<0)return fail("unsupported opcode/stage (including flow control/legacy)");
        if(ps && (op==12 || op==13 || op==16 || op==17 || op==34 || op==46))return fail("vertex-only instruction");
        if(!ps && (op==88 || op==90))return fail("pixel-only instruction");
        size_t length=(tok>>24)&15;
        if(length>words-at-1 || length<size_t(operands))return fail("truncated/short instruction");
        const size_t end=at+1+length;size_t pos=at+1;
        if(op==27||op==38||op==40){
            code_started=true;
            if(subroutine||!blocks.empty())return fail("static block nesting exceeds depth one");
            if(length!=(op==27?2u:1u))return fail("static block source length");
            if(op==27&&word(pos++)!=0xf0e40800u)return fail("LOOP requires canonical aL source");
            uint32_t source=word(pos++);
            if(op==40?!bool_source(source):(source&~15u)!=0xf0e40000u)return fail("static block source register");
            blocks.push_back(op);seen_else=false;block_entry=invalid_scratch;then_scratch.clear();
        }else if(op==29||op==39||op==42||op==43){
            code_started=true;
            if(length||blocks.empty())return fail("unbalanced static block");
            if(op==42){if(blocks.back()!=40||seen_else)return fail("ELSE outside IF or duplicate");seen_else=true;then_scratch=invalid_scratch;invalid_scratch=block_entry;}
            else {if(blocks.back()!=(op==29?27u:op==39?38u:40u))return fail("mismatched static block end");
                const auto& alternate=(op==43&&seen_else)?then_scratch:block_entry;invalid_scratch.insert(alternate.begin(),alternate.end());blocks.pop_back();}
        }else if(op==25||op==26||op==30||op==28){
            code_started=true;
            if(!blocks.empty())return fail("CALL/LABEL/RET inside static block exceeds depth one");
            if(length!=size_t(operands))return fail("CALL/LABEL/RET length");
            if(operands){uint32_t label=word(pos++);if((label&~15u)!=0xa0e41000u)return fail("CALL/LABEL register/token bounds");}
            if(op==26&&!bool_source(word(pos++)))return fail("CALLNZ bool source");
            if(op==30){subroutine=true;invalid_scratch.clear();}
        }else if(op==47||op==48){
            if(code_started||length!=size_t(operands))return fail("late/malformed DEFI/DEFB");
            uint32_t dst=word(pos++),expected=op==47?14:7;
            if(!valid_token(dst)||type(dst)!=expected||index(dst)>=16||(dst&0x0ff0e000u)||((dst>>16)&15)!=15)return fail("DEFI/DEFB destination");
            auto& set=op==47?bdefined:idefined;
            if(!set.insert(index(dst)).second)return fail("duplicate DEFI/DEFB");
            if(op==47){if(word(pos++)>1)return fail("noncanonical DEFB literal");}
            else pos+=4;
        }else if(op==31){
            if(code_started || length!=2)return fail("late/malformed declaration");
            uint32_t decl=word(pos++),dst=word(pos++),t=type(dst),i=index(dst);
            if(!valid_token(dst) || (dst&0x0ff0e000u) || !(dst&0xf0000u))return fail("declaration destination");
            if(!(decl&0x80000000u))return fail("declaration marker");
            if(t==10){if(!ps || i>=16 || (decl!=0x90000000u&&decl!=0x98000000u) || ((dst>>16)&15)!=15)return fail("only 2D or cube sampler declaration admitted");}
            else {
                if(t!=1 && !(ps&&t==3))return fail("declaration register");
                if(i>=(t==3?8u:ps?2u:16u))return fail("declaration register range");
                if(!ps){if(decl&0x7ff0ffe0u || (decl&31)>13)return fail("vertex declaration usage");}
                else if(decl!=0x80000000u)return fail("pixel declaration bits");
            }
            if(!declared.insert((t<<16)|i).second)return fail("duplicate declaration");
        }else if(op==81){
            if(code_started || length!=5)return fail("late/malformed DEF");
            uint32_t dst=word(pos++);
            if(!valid_token(dst)||type(dst)!=2||index(dst)>=(ps?32u:256u)||(dst&0x0ff0e000u)||((dst>>16)&15)!=15)return fail("DEF destination");
            if(!defined.insert(index(dst)).second)return fail("duplicate DEF");
            for(unsigned k=0;k<4;k++)def_words[index(dst)][k]=word(pos++);
        }else if(op==65){
            code_started=true;
            if(length!=1)return fail("TEXKILL operand length");
            uint32_t reg=word(pos++),t=type(reg),i=index(reg);
            if(t==0&&invalid_scratch.count(i))return fail("undefined SGN scratch TEXKILL read");
            if(!valid_token(reg)||(reg&0x0ff0e000u)||((reg>>16)&15)!=15 || !((t==0&&i<12)||(t==3&&i<8&&declared.count((t<<16)|i))))return fail("TEXKILL requires unmodified temp/declared texture register");
        }else if(operands){
            code_started=true;
            uint32_t dst=word(pos++),dt=type(dst),di=index(dst),mask=(dst>>16)&15;
            if(!valid_token(dst)||(dst&0x0fe0e000u)||!mask)return fail("destination modifiers/addressing");
            bool valid=dt==0&&di<12;
            if(!ps){valid|=(dt==4&&di<3&&(di==0||mask==1||mask==15))||(dt==5&&di<2)||(dt==6&&di<8)||(dt==3&&di==0&&mask==1&&op==46);}
            else valid|=(dt==8&&di==0)||(dt==9&&di==0&&(mask==1||mask==15));
            if(ps&&(dt==8||dt==9)&&op!=1)return fail("PS2 output registers require MOV");
            if(!valid || (op==46&&dt!=3))return fail("destination register/stage");
            if(op==34&&(dt!=0||mask!=15||(dst&0x00100000u)))return fail("SGN requires full unmodified temp destination");
            if(op==37&&(dt!=0||(mask!=1&&mask!=2&&mask!=3)))return fail("SINCOS temp destination mask");
            if(op==33&&mask!=7)return fail("CRS requires xyz write mask");
            if(op>=20&&op<=24){unsigned expected=op==20||op==22?15:op==24?3:7;if(mask!=expected)return fail("matrix write mask");}
            std::set<uint32_t> constant_reads;std::vector<uint32_t> scratch;uint32_t sign_input=0;
            for(int source=1;source<operands;source++){
                if(pos>=end)return fail("missing source");uint32_t src=word(pos++),st=type(src),si=index(src),mod=(src>>24)&15;
                if(!valid_token(src)||(mod!=0&&mod!=1&&mod!=11&&mod!=12))return fail("source token/modifier");
                if(op==66&&source==2){
                    if(st!=10 || si>=16 || !declared.count((st<<16)|si) || mod || ((src>>16)&255)!=0xe4 || (src&8192))return fail("texture sampler operand");
                }else if(!readable(src))return fail("source register/stage/declaration");
                if(op==34){
                    if(source==1)sign_input=si;
                    else {
                        if(st!=0||si>=12||mod||(src&8192)||((src>>16)&255)!=0xe4||si==di||(source==3&&si==scratch[0]))return fail("SGN scratch operands must be distinct unmodified temps");
                        if(type(word(at+2))==0&&si==sign_input)return fail("SGN scratch aliases input");
                        scratch.push_back(si);
                    }
                }
                if(st==0&&invalid_scratch.count(si)&&!(op==34&&source>=2))return fail("undefined SGN scratch read before full reassignment");
                if(op==37){
                    if(source==1){unsigned swizzle=(src>>16)&255;if(swizzle!=0&&swizzle!=0x55&&swizzle!=0xaa&&swizzle!=0xff)return fail("SINCOS requires scalar angle");}
                    else {
                        // Canonical SM2 polynomial coefficients captured from native D3DX.
                        const std::array<uint32_t,4> a={0xb5d00d01u,0xb7b60b61u,0x3b2aaaabu,0x39888889u};
                        const std::array<uint32_t,4> b={0xbcaaaaabu,0xbe000000u,0x3f800000u,0x3f000000u};
                        auto def=def_words.find(si);
                        if(st!=2 || mod || (src&8192) || ((src>>16)&255)!=0xe4 || def==def_words.end() || def->second!=(source==2?a:b))return fail("SINCOS requires captured local coefficient DEFs");
                    }
                }
                if(st==2)constant_reads.insert(si|(src&8192));
                if(src&8192){
                    if(ps||st!=2||pos>=end)return fail("VS relative constant operand bounds");
                    uint32_t relative=word(pos++);
                    if(relative!=0xb0000000u && !(relative==0xf0e40800u&&!blocks.empty()&&blocks.back()==27))return fail("relative address must be a0.x or in-scope aL");
                }
                if(op>=20&&op<=24 && source==2){
                    unsigned rows=op==20||op==22?4:op==24?2:3;
                    if(st!=2 || si+rows>(ps?32u:256u) || ((src>>16)&255)!=0xe4)return fail("matrix row bank/swizzle");
                }
            }
            if(dt==0&&mask==15)invalid_scratch.erase(di);
            for(auto reg:scratch)invalid_scratch.insert(reg);
            if(op!=37&&constant_reads.size()>1)return fail("multiple constant read ports unadmitted");
        }else{code_started=true;if(length)return fail("NOP length");}
        if(pos!=end)return fail("instruction operand length mismatch");at=end;
    }
    return fail("missing END");
}
}
