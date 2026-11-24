// Model2_0 slot accounting, independently checked with native D3DX disassembly.
#pragma once
namespace d9sh {
inline unsigned sm2_slot_cost(uint32_t op){
    switch(op){
    case 0:case 30:case 31:case 47:case 48:case 81:return 0;
    case 20:case 22:return 4;
    case 21:case 23:case 32:case 34:case 36:case 27:case 38:case 40:case 26:return 3;
    case 24:case 33:case 90:case 29:case 39:case 25:return 2;
    case 37:return 8;
    default:return 1;
    }
}
}
