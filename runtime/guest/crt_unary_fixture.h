/* VC90 _CIacos, _CIasin, _CIatan, _CIlog, _CIlog10, _CIexp and _CItan in whole-game builds: argument and
 * result in ST(0), no pop, CW preserved, EAX 0.
 *
 * _CIexp takes doubles (the game divides before calling it) and its result is stored as a double:
 * measured on 500,000 random doubles with 2^-30 <= |x| < 512, and subnormals
 * (manifests/windows/crt_ciexp_bulk_reference.json), 1,274 results (0.25%) differ from glibc's
 * exp by one unit in the last place; the manifest lists them and tests/test_crt_unary_bulk.py
 * checks that every other result is equal. That is the deviation the game sees. Only that domain
 * is answered.
 *
 * _CItan, past the start-up inputs crt_trig_fixture.h answers: the same measurement and domain as
 * _CIexp (manifests/windows/crt_citan_bulk_reference.json): 709 of 500,000 (0.14%) differ from
 * glibc's tan by one unit in the last place, listed in the manifest. Reached in a new game.
 *
 * Answered with the host's double libm for arguments the game loads from floats (finite values
 * that are exact floats), inside the measured domain: [-1, 1] for acos and asin, above 0 for the
 * logarithms, any for atan. Measured on 500,000 random float arguments each
 * (manifests/windows/crt_<name>_bulk_reference.json, tools/windows/measure_crt_unary_bulk.py):
 * the DLL's 80-bit result rounded to float equals the host's result rounded to float in every
 * case; rounded to double, a few hundredths of a percent differ by one unit in the last place
 * (the runtime holds x87 registers as doubles). Not yet accepted by the owner; see
 * CURRENT_STATE.md. A libm other than glibc (the Switch's newlib) has to be measured again.
 * Another control word or rounding mode, or any other argument, stops.
 */
#include <fenv.h>
#include <math.h>
enum { CPP_UNARY_ACOS, CPP_UNARY_ASIN, CPP_UNARY_ATAN, CPP_UNARY_LOG, CPP_UNARY_LOG10, CPP_UNARY_EXP, CPP_UNARY_TAN };
static int cpp_unary_apply(unsigned kind,double stack[8],int top,uint16_t control){
    if(top<0||top>7||control!=0x27fu||fegetround()!=FE_TONEAREST)return 0;
    const double x=stack[top];
    if(!isfinite(x))return 0;
    if(kind==CPP_UNARY_EXP||kind==CPP_UNARY_TAN){
        const double size=fabs(x);
        /* The measured domain: zero and subnormals, and 2^-30 <= |x| < 512. */
        if(size>=0x1p-1022&&(size<0x1p-30||size>=512.0))return 0;
        stack[top]=kind==CPP_UNARY_EXP?exp(x):tan(x);
        return 1;
    }
    if((double)(float)x!=x)return 0;
    double result;
    switch(kind){
    case CPP_UNARY_ACOS: if(!(fabs(x)<=1.0))return 0; result=acos(x); break;
    case CPP_UNARY_ASIN: if(!(fabs(x)<=1.0))return 0; result=asin(x); break;
    case CPP_UNARY_ATAN: result=atan(x); break;
    case CPP_UNARY_LOG: if(!(x>0.0))return 0; result=log(x); break;
    case CPP_UNARY_LOG10: if(!(x>0.0))return 0; result=log10(x); break;
    default: return 0;
    }
    stack[top]=result;
    return 1;
}
