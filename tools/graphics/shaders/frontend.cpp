// MIT-derived pure frontend, exposed through a bounded C ABI. No GPU/guest runtime.
#include "vendor/d3d9_shader.h"
#include "vendor/d3d9_glsl.h"
#include <cstring>
#include <cstdio>
#include <exception>
#include "frontend.h"
static_assert(sizeof(ShaderInfo)==5592, "host frontend ABI");
namespace {
// ps_1_1 has no length bits, so operand counts come from this reviewed opcode list.
int ps11_operands(uint32_t opcode){
    switch(opcode){
    case 0x42:return 1; // tex
    case 0x43:case 0x47:case 0x48:case 0x49:case 0x4d:return 2; // texbem texm3x2pad texm3x2tex texm3x3pad texm3x3vspec
    case 0x01:return 2; // mov
    case 0x02:case 0x03:case 0x05:case 0x08:return 3; // add sub mul dp3
    case 0x04:case 0x12:case 0x50:return 4; // mad lrp cnd
    case 0x51:return 5; // def
    default:return -1;
    }
}
uint32_t reg_type(uint32_t t){return ((t>>28)&7u)|((t>>8)&0x18u);}
// Rewrites ps_1_1 into ps_2_0 tokens: texture registers become temps r4..r7, tex becomes texld,
// and r0 is copied to oC0. Modifiers, co-issue and every other opcode are refused.
// cube_mask: stages whose bound texture is a cube map. ps_1_1 declares no sampler types; the
// texture bound at draw time decides, so a plain tex on such a stage samples the cube with xyz.
bool upgrade_ps11(const unsigned char* bytes,size_t size,std::vector<uint8_t>& out,std::string& why,uint32_t cube_mask){
    if(size<8||size%4){why="ps_1_1 bytecode size";return false;}
    std::vector<uint32_t> in(size/4);memcpy(in.data(),bytes,size);
    std::vector<uint32_t> defs,body;unsigned textures=0,inputs=0;bool ended=false,previous_valid=false;uint32_t previous_reg=0,previous_mask=0,coords=0,cubes=0,pads=0,pad_first=0,pad_source=0,pad_kind=0,need_one=0,need_half=0,need_minus=0,need_pos_half=0;size_t i=1;
    const auto refuse=[&](const char* reason){why=reason;return false;};
    while(i<in.size()&&!ended){
        const uint32_t token=in[i++];
        if(token==0xffffu){ended=true;break;}
        if((token&0xffffu)==0xfffeu){i+=(token>>16)&0x7fffu;continue;}
        if((token>>16)&~0x4000u)return refuse("ps_1_1 length bits");
        const bool coissue=(token&0x40000000u)!=0;
        const uint32_t opcode=token&0xffffu;const int count=ps11_operands(opcode);
        if(coissue&&(opcode==0x42||opcode==0x51))return refuse("ps_1_1 co-issue on tex or def");
        if(count<0)return refuse("ps_1_1 opcode outside reviewed set");
        if(i+size_t(count)>in.size())return refuse("ps_1_1 truncated instruction");
        if(opcode==0x43){
            // texbem: the 2x2 matrix is per-stage render state, supplied in c24+stage at draw time.
            const uint32_t d=in[i],s=in[i+1];i+=2;
            if(coissue||pads||reg_type(d)!=3||reg_type(s)!=3||(d&0x0ff0e000u)||(d&0x000f0000u)!=0x000f0000u||(s&0x0f002000u)||((s>>16)&255u)!=0xe4)return refuse("ps_1_1 texbem operands");
            const uint32_t m=d&0x7ffu,n=s&0x7ffu;
            if(m>3||n>=m||!(textures&(1u<<n)))return refuse("ps_1_1 texbem registers");
            if(((cube_mask>>m)|(cube_mask>>n))&1u)return refuse("ps_1_1 texbem with a cube texture");
            textures|=1u<<m;previous_valid=false;
            const uint32_t source=4u+n,matrix=24u+m;
            body.insert(body.end(),{
                0x02000001u,0x800f0008u,0xb0e40000u|m,
                0x04000004u,0x80030008u,0x80000000u|source,0xa0440000u|matrix,0x80e40008u,
                0x04000004u,0x80030008u,0x80550000u|source,0xa0ee0000u|matrix,0x80e40008u,
                0x03000042u,0x800f0000u|(4u+m),0x80e40008u,0xa0e40800u|m});
            continue;
        }
        if(opcode==0x47||opcode==0x48||opcode==0x49||opcode==0x4d){
            // texm3x3pad, texm3x3pad, texm3x3vspec on consecutive stages over one bx2 normal.
            const uint32_t d=in[i],s=in[i+1];i+=2;
            if(coissue||reg_type(d)!=3||reg_type(s)!=3||(d&0x0ff0e000u)||(d&0x000f0000u)!=0x000f0000u||(s&0x2000u)||((s>>24)&15u)!=4||((s>>16)&255u)!=0xe4)return refuse("ps_1_1 texm3x3 operands");
            const uint32_t m=d&0x7ffu,n=s&0x7ffu;
            if(m>3||n>=m||!(textures&(1u<<n)))return refuse("ps_1_1 texm3x3 registers");
            if(opcode==0x47||opcode==0x49){
                if(!pads){pad_first=m;pad_source=n;pad_kind=opcode;}
                else if(opcode!=0x49||pad_kind!=0x49||pads!=1||m!=pad_first+1||n!=pad_source)return refuse("ps_1_1 texm3x3 sequence");
                pads++;coords|=1u<<m;continue;
            }
            if(opcode==0x48){
                if(pads!=1||pad_kind!=0x47||m!=pad_first+1||n!=pad_source)return refuse("ps_1_1 texm3x2 sequence");
                if((cube_mask>>m)&1u)return refuse("ps_1_1 texm3x2tex with a cube texture");
                pads=0;textures|=1u<<m;need_minus=1;previous_valid=false;
                const uint32_t normal=4u+n;
                body.insert(body.end(),{
                    0x03000002u,0x800f000au,0x80e40000u|normal,0x80e40000u|normal,
                    0x03000002u,0x800f000au,0x80e4000au,0xa0e4001fu,
                    0x03000008u,0x80010008u,0xb0e40000u|pad_first,0x80e4000au,
                    0x03000008u,0x80020008u,0xb0e40000u|m,0x80e4000au,
                    0x03000042u,0x800f0000u|(4u+m),0x80e40008u,0xa0e40800u|m});
                continue;
            }
            if(pads!=2||pad_kind!=0x49||m!=pad_first+2||n!=pad_source)return refuse("ps_1_1 texm3x3 sequence");
            pads=0;coords|=1u<<m;cubes|=1u<<m;previous_valid=false;
            const uint32_t normal=4u+n,a=pad_first,b=pad_first+1,c=m;
            // r10 = bx2 normal; r8 = transformed normal; r9 = eye from the texcoord w; r11 = scale.
            body.insert(body.end(),{
                0x03000002u,0x800f000au,0x80e40000u|normal,0x80e40000u|normal,
                0x03000002u,0x800f000au,0x80e4000au,0xa0e4001fu,
                0x03000008u,0x80010008u,0xb0e40000u|a,0x80e4000au,
                0x03000008u,0x80020008u,0xb0e40000u|b,0x80e4000au,
                0x03000008u,0x80040008u,0xb0e40000u|c,0x80e4000au,
                0x02000001u,0x80010009u,0xb0ff0000u|a,
                0x02000001u,0x80020009u,0xb0ff0000u|b,
                0x02000001u,0x80040009u,0xb0ff0000u|c,
                0x03000008u,0x8001000bu,0x80e40008u,0x80e40009u,
                0x03000008u,0x8002000bu,0x80e40008u,0x80e40008u,
                0x02000006u,0x8002000bu,0x8055000bu,
                0x03000005u,0x8004000bu,0x8000000bu,0x8055000bu,
                0x03000002u,0x8008000bu,0x80aa000bu,0x80aa000bu,
                0x03000005u,0x8007000au,0x80e40008u,0x80ff000bu,
                0x03000003u,0x8007000au,0x80e4000au,0x80e40009u,
                0x03000042u,0x800f0000u|(4u+m),0x80e4000au,0xa0e40800u|m});
            continue;
        }
        if(pads)return refuse("ps_1_1 texm3x3 sequence interrupted");
        if(opcode==0x51){
            const uint32_t d=in[i];
            if(reg_type(d)!=2||(d&0x7ffu)>7)return refuse("ps_1_1 def register");
            defs.push_back(0x05000051u);defs.insert(defs.end(),in.begin()+long(i),in.begin()+long(i)+5);i+=5;continue;
        }
        std::vector<uint32_t> operands(in.begin()+long(i),in.begin()+long(i)+count);i+=size_t(count);
        for(int n=0;n<count;n++){
            uint32_t& t=operands[size_t(n)];const uint32_t type=reg_type(t),index=t&0x7ffu;
            if(t&0x2000u)return refuse("ps_1_1 relative addressing");
            if(n==0){
                if(t&0x00e00000u)return refuse("ps_1_1 destination modifier");
                const uint32_t shift=(t>>24)&15u;
                if((shift>2&&shift!=15)||(shift&&opcode==0x42))return refuse("ps_1_1 destination shift");
                if(shift&&(t&0x00100000u))return refuse("ps_1_1 saturate with shift");
                if((t&0x00100000u)&&opcode==0x42)return refuse("ps_1_1 saturate on tex");
            }
            else{
                const uint32_t modifier=(t>>24)&15u;
                if(modifier!=0&&modifier!=1&&modifier!=2&&modifier!=4&&modifier!=6)return refuse("ps_1_1 source modifier");
            }
            if(n==0&&type!=0&&type!=3)return refuse("ps_1_1 destination register");
            if(type==0){if(index>1)return refuse("ps_1_1 temp register");}
            else if(type==1){if(n==0||index>1)return refuse("ps_1_1 color register");inputs|=1u<<index;}
            else if(type==2){if(n==0||index>7)return refuse("ps_1_1 constant register");}
            else if(type==3){
                if(index>3)return refuse("ps_1_1 texture register");
                if(opcode!=0x42)t=(t&~(0x70000000u|0x1800u|0x7ffu))|(4u+index);
            }
            else return refuse("ps_1_1 register bank");
        }
        if(coissue){
            // A co-issued pair runs in parallel, so a sequence is only faithful with disjoint
            // writes and no read of the first destination.
            if(!previous_valid||reg_type(operands[0])!=0||(((operands[0]>>16)&15u)&previous_mask))return refuse("ps_1_1 co-issue pairing");
            for(int n=1;n<count;n++){
                const uint32_t source=operands[size_t(n)];
                if(reg_type(source)!=0||(source&0x7ffu)!=previous_reg)continue;
                // Only channels this instruction actually consumes can observe the first write.
                const uint32_t written=(operands[0]>>16)&15u,swizzle=(source>>16)&255u;
                for(uint32_t c=0;c<4;c++)
                    if((opcode==0x08?c<3:((written>>c)&1u)!=0)&&((previous_mask>>((swizzle>>(2u*c))&3u))&1u))
                        return refuse("ps_1_1 co-issue reads first destination");
            }
        }
        if(opcode==0x50){
            // ps_1_1 cnd tests r0.a strictly above 0.5.
            const uint32_t condition=operands[1];
            if(reg_type(condition)!=0||(condition&0x7ffu)||((condition>>16)&255u)!=0xff||((condition>>24)&15u))return refuse("ps_1_1 cnd condition");
        }
        // ps_2_0 has no bias, bx2 or complement, so compute them into scratch registers first.
        for(int n=1;n<count;n++){
            uint32_t& source=operands[size_t(n)];const uint32_t modifier=(source>>24)&15u,plain=source&~0x0f000000u,scratch=7u+uint32_t(n);
            if(modifier==2){need_half=1;body.insert(body.end(),{0x03000002u,0x800f0000u|scratch,plain,0xa0e4001eu});}
            else if(modifier==4){need_minus=1;body.insert(body.end(),{0x03000002u,0x800f0000u|scratch,plain,plain,0x03000002u,0x800f0000u|scratch,0x80e40000u|scratch,0xa0e4001fu});}
            else if(modifier==6){need_one=1;body.insert(body.end(),{0x03000002u,0x800f0000u|scratch,0xa0e4001du,plain|0x01000000u});}
            else continue;
            source=0x80e40000u|scratch;
        }
        // The validated ps_2_0 subset reads one constant per instruction; copy any others first.
        for(int n=1,constants=0;n<count;n++){
            uint32_t& source=operands[size_t(n)];
            if(reg_type(source)!=2||++constants==1)continue;
            const uint32_t scratch=7u+uint32_t(n);
            body.insert(body.end(),{0x02000001u,0x800f0000u|scratch,source});
            source=0x80e40000u|scratch;
        }
        previous_valid=false;
        if(opcode==0x42){
            const uint32_t t=operands[0];
            if(reg_type(t)!=3||(t&0x000f0000u)!=0x000f0000u)return refuse("ps_1_1 tex destination");
            const uint32_t k=t&0x7ffu;textures|=1u<<k;
            body.insert(body.end(),{0x03000042u,0x800f0000u|(4u+k),0xb0e40000u|k,0xa0e40800u|k});
        }else{
            const uint32_t shift=(operands[0]>>24)&15u;
            operands[0]&=~0x0f000000u;
            if(opcode==0x50){
                // cmp selects its first choice when the test is >=0, so test 0.5-a and swap: a tie takes the second.
                need_pos_half=1;
                body.insert(body.end(),{0x03000002u,0x800f000bu,0xa0e4001cu,operands[1]|0x01000000u,
                                        0x04000058u,operands[0],0x80e4000bu,operands[3],operands[2]});
            }else{
                body.push_back(uint32_t(opcode)|(uint32_t(count)<<24));
                body.insert(body.end(),operands.begin(),operands.end());
            }
            if(shift==15){need_pos_half=1;body.insert(body.end(),{0x03000005u,operands[0],0x80e40000u|(operands[0]&0x7ffu),0xa0e4001cu});}
            else for(uint32_t doubling=0;doubling<shift;doubling++)body.insert(body.end(),{0x03000002u,operands[0],0x80e40000u|(operands[0]&0x7ffu),0x80e40000u|(operands[0]&0x7ffu)});
            if(reg_type(operands[0])==0){previous_valid=!coissue;previous_reg=operands[0]&0x7ffu;previous_mask=(operands[0]>>16)&15u;}
        }
    }
    if(!ended||i!=in.size())return refuse("ps_1_1 missing or early END");
    if(pads)return refuse("ps_1_1 texm3x3 sequence incomplete");
    if(cubes||need_minus)defs.insert(defs.end(),{0x05000051u,0xa00f001fu,0xbf800000u,0xbf800000u,0xbf800000u,0xbf800000u});
    if(need_half)defs.insert(defs.end(),{0x05000051u,0xa00f001eu,0xbf000000u,0xbf000000u,0xbf000000u,0xbf000000u});
    if(need_one)defs.insert(defs.end(),{0x05000051u,0xa00f001du,0x3f800000u,0x3f800000u,0x3f800000u,0x3f800000u});
    if(need_pos_half)defs.insert(defs.end(),{0x05000051u,0xa00f001cu,0x3f000000u,0x3f000000u,0x3f000000u,0x3f000000u});
    std::vector<uint32_t> result{0xffff0200u};
    result.insert(result.end(),defs.begin(),defs.end());
    for(uint32_t v=0;v<2;v++)if(inputs&(1u<<v))result.insert(result.end(),{0x0200001fu,0x80000000u,0x900f0000u|v});
    for(uint32_t k=0;k<4;k++)if((textures|coords)&(1u<<k))result.insert(result.end(),{0x0200001fu,0x80000000u,0xb00f0000u|k});
    for(uint32_t k=0;k<4;k++)if(textures&(1u<<k))result.insert(result.end(),{0x0200001fu,(cube_mask>>k)&1u?0x98000000u:0x90000000u,0xa00f0800u|k});
    for(uint32_t k=0;k<4;k++)if(cubes&(1u<<k))result.insert(result.end(),{0x0200001fu,0x98000000u,0xa00f0800u|k});
    result.insert(result.end(),body.begin(),body.end());
    result.insert(result.end(),{0x02000001u,0x800f0800u,0x80e40000u,0x0000ffffu});
    out.resize(result.size()*4);memcpy(out.data(),result.data(),out.size());
    return true;
}
}
extern "C" int psynx_shader_translate_v3(const unsigned char* bytes,size_t size,uint32_t cube_mask,char* out,size_t capacity,ShaderInfo* info,size_t info_size,char* why,size_t why_size) noexcept;
extern "C" int psynx_shader_translate_v2(const unsigned char* bytes,size_t size,char* out,size_t capacity,ShaderInfo* info,size_t info_size,char* why,size_t why_size) noexcept {
    return psynx_shader_translate_v3(bytes,size,0,out,capacity,info,info_size,why,why_size);
}
extern "C" int psynx_shader_translate_v3(const unsigned char* bytes,size_t size,uint32_t cube_mask,char* out,size_t capacity,ShaderInfo* info,size_t info_size,char* why,size_t why_size) noexcept {
    if(info_size!=sizeof(ShaderInfo))return 0;
    if(!info||!why||!why_size||!out||!capacity)return 0;
    memset(info,0,sizeof(*info));out[0]=0;why[0]=0;
    try {
        if(!bytes||size>65536){snprintf(why,why_size,"bytecode bounds");return 0;}
        std::vector<uint8_t> input(bytes,bytes+size);
        if(size>=4&&bytes[0]==0x01&&bytes[1]==0x01&&bytes[2]==0xff&&bytes[3]==0xff){
            std::vector<uint8_t> upgraded;std::string reason;
            if(!upgrade_ps11(bytes,size,upgraded,reason,cube_mask)){snprintf(why,why_size,"%s",reason.c_str());return 0;}
            input=upgraded;
        }
        auto p=d9sh::decode(input);
        if(!p.ok){snprintf(why,why_size,"%s",p.why.c_str());return 0;}
        // Shaders of version 2 declare their sampler types; a cube mask applies to ps_1_1 only.
        if(cube_mask&&!(size>=4&&bytes[0]==0x01&&bytes[1]==0x01&&bytes[2]==0xff&&bytes[3]==0xff)){snprintf(why,why_size,"cube variant of a shader that declares its samplers");return 0;}
        std::string source,reason;
        bool ok=p.pixel?d9glsl::pixel_source(p,d9msl::PixelVariant{},&source,&reason):d9glsl::vertex_source(p,&source,&reason);
        if(!ok||source.size()+1>capacity){snprintf(why,why_size,"%s",ok?"source capacity":reason.c_str());return 0;}
        info->pixel=p.pixel;info->constants=d9glsl::constant_registers(p);info->relative=p.relative;
        for(const auto& s:p.samplers)info->samplers|=1u<<s.first;
        for(const auto& d:p.defs){info->defined[d.first]=1;memcpy(info->defs+d.first*4,d.second.data(),16);}
        for(const auto& d:p.idefs){info->idefined[d.first]=1;memcpy(info->idefs+d.first*4,d.second.data(),16);}
        for(const auto& d:p.bdefs){info->bdefined[d.first]=1;info->bdefs[d.first]=d.second;}
        for(const auto& instruction:p.code)if(instruction.op==d9sh::OP_REP||instruction.op==d9sh::OP_LOOP){
            bool loop=instruction.op==d9sh::OP_LOOP;
            uint32_t i=instruction.src[loop?1:0].index;info->loop_int_mask|=1u<<i;
            if(loop)info->loop_register_mask|=1u<<i;
            auto defined=p.idefs.find(i);
            if(defined!=p.idefs.end()){
                const auto& v=defined->second;
                if(v[0]<0||v[0]>255){snprintf(why,why_size,"loop DEFI count outside admitted 0..255");return 0;}
                int64_t end=int64_t(v[1])+int64_t(v[0])*v[2];
                if(loop&&(end<INT32_MIN||end>INT32_MAX)){snprintf(why,why_size,"LOOP DEFI register overflow");return 0;}
            }
        }
        memcpy(out,source.c_str(),source.size()+1);return 1;
    } catch(const std::exception& e){snprintf(why,why_size,"%s",e.what());return 0;}
      catch(...){snprintf(why,why_size,"frontend failure");return 0;}
}
