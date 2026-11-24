/* VC90 _CIatan2: y in ST(1), x in ST(0); the result replaces both (one x87 pop), CW preserved.
 *
 * Captured pairs (CPP_ATAN2_INPUTS) are answered as before. In whole-game builds
 * (SH2_CRT_TRIG_LIBM) any pair of finite values that are exact floats, as the game loads them,
 * is answered with the host's double atan2. Measured on 500,000 random float pairs
 * (manifests/windows/crt_atan2_bulk_reference.json): the DLL's 80-bit FPATAN result rounded to
 * float equals glibc's atan2 rounded to float in every case; rounded to double, 145 differ, all
 * by one unit in the last place (the runtime holds x87 registers as doubles, so it cannot carry
 * the 80-bit value). Not yet accepted by the owner; see CURRENT_STATE.md. On a libm that is not
 * glibc (the Switch's newlib) this has to be measured again. Anything else stops.
 */
#include <fenv.h>
#include <math.h>
static int cpp_atan2_float_operand(double value){
 return isfinite(value)&&(double)(float)value==value;
}
static int cpp_atan2_apply(double stack[8],int *top,uint16_t control){
 static const uint64_t inputs[]={CPP_ATAN2_INPUTS};
 if(*top<0||*top>7||control!=0x27f)return 0;
 const int second=(*top+1)&7;
 union{double d;uint64_t u;}y={.d=stack[second]},x={.d=stack[*top]};
 int found=0;
 for(unsigned i=0;i+1<sizeof inputs/sizeof *inputs;i+=2)if(y.u==inputs[i]&&x.u==inputs[i+1]){found=1;break;}
#ifdef SH2_CRT_TRIG_LIBM
 if(!found&&fegetround()==FE_TONEAREST&&cpp_atan2_float_operand(y.d)&&cpp_atan2_float_operand(x.d))found=1;
#endif
 if(!found)return 0;
 stack[second]=atan2(y.d,x.d);*top=second;return 1;
}
