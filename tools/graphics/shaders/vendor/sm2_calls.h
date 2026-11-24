// Project-owned compile-time expansion of one-level static VS2 subroutines.
// No shader instruction is executed on the CPU. Recursion/nesting fail closed.
#pragma once
namespace d9sh {
inline bool expand_sm2_calls(const std::vector<uint8_t>& bytes,std::vector<uint8_t>& out,std::string& why){
    struct Token {uint32_t op;std::vector<uint32_t> words;};
    auto fail=[&](const char* reason){why=reason;return false;};
    auto word=[&](size_t at){uint32_t value;memcpy(&value,bytes.data()+at*4,4);return value;};
    // validate_sm2 has already checked every bound/token shape.
    std::vector<Token> main;std::map<uint32_t,std::vector<Token>> functions;
    std::vector<Token>* current=&main;bool returned=false,main_returned=false;bool has_flow=false;
    for(size_t at=1;at<bytes.size()/4;){
        uint32_t token=word(at),op=token&0xffff;
        if(op==0xffff)break;
        size_t n=op==0xfffe?(token>>16)&0x7fff:(token>>24)&15;
        Token item{op,{}};for(size_t k=0;k<=n;k++)item.words.push_back(word(at+k));at+=n+1;
        if(op==0xfffe){if(!returned)current->push_back(std::move(item));continue;}
        if(op==30){
            has_flow=true;
            if(!returned)return fail("LABEL before terminating RET");
            if(current==&main)main_returned=true;
            uint32_t label=item.words[1]&0x7ff;
            if(functions.count(label))return fail("duplicate LABEL");
            current=&functions[label];returned=false;continue;
        }
        if(returned)return fail("instructions after RET before LABEL");
        if(op==28){has_flow=true;returned=true;continue;}
        if(op==25||op==26){
            has_flow=true;
            if(current!=&main)return fail("nested/recursive CALL unsupported (depth one)");
        }
        current->push_back(std::move(item));
    }
    if(!has_flow){out=bytes;return true;}
    if(!returned || (!functions.empty()&&!main_returned))return fail("missing main/subroutine RET");
    std::vector<uint32_t> words{word(0)};unsigned expanded=0;
    auto append=[&](const Token& instruction){
        if(instruction.op!=0xfffe && ++expanded>512)return false;
        if(words.size()+instruction.words.size()+1>16384)return false;
        words.insert(words.end(),instruction.words.begin(),instruction.words.end());return true;
    };
    for(const auto& instruction:main){
        if(instruction.op==25||instruction.op==26){
            auto function=functions.find(instruction.words[1]&0x7ff);
            if(function==functions.end())return fail("CALL references undefined LABEL");
            if(instruction.op==26){Token condition{40,{0x01000028u,instruction.words[2]}};if(!append(condition))return fail("expanded CALLNZ budget");}
            for(const auto& body:function->second)if(!append(body))return fail("expanded CALL budget");
            if(instruction.op==26){Token end{43,{0x0000002bu}};if(!append(end))return fail("expanded CALLNZ budget");}
        }else if(!append(instruction))return fail("expanded shader budget");
    }
    words.push_back(0xffff);out.resize(words.size()*4);memcpy(out.data(),words.data(),out.size());return true;
}
}
