"""Focused adapters around the pinned upstream SH2 translator; no reference edits."""
from types import MethodType


def publish_indirect_frame(translator):
    """Mirror upstream direct-call publication for frame-owning indirect callers.

    Upstream keeps EBP local and publishes a bridge when a frame is established.
    An intervening callee leaves that bridge stale. Direct calls republish it;
    indirect calls need the same publication before entering another callee.
    """
    lifter=translator.lifter
    original=lifter._lift_call
    def lift_call(self,insn,ops):
        result=original(insn,ops)
        if not insn.call_target and self.publishes_ebp:
            return ["g_ebp = ebp; /* project: republish frame before indirect call */",
                    "g_seh_ebp = ebp;",*result]
        return result
    lifter._lift_call=MethodType(lift_call,lifter)
    return translator


def estimate_parameters(analyzer,instructions,ret_immediate,calling_convention):
    """Normalize EBP operand spacing, then delegate to the existing ABI heuristic.

    This remains an estimate: highest accessed stack slot is not proof of a
    complete function signature, argument types or calling convention.
    """
    import re
    from types import SimpleNamespace
    normalized=[SimpleNamespace(op_str=re.sub(r"\bebp\s*\+\s*","ebp+",ins.op_str))
                for ins in instructions]
    return analyzer._estimate_params(normalized,ret_immediate,calling_convention)


def recognize_hotpatch_prologue(translator):
    """Accept only MOV EDI,EDI followed by upstream's exact classic prologue.
    Keep all original instructions; fix classification, not game logic.
    """
    original=translator._func_has_prologue
    def has_prologue(self,instructions):
        if (len(instructions)>=3 and instructions[0].mnemonic=="mov" and
            instructions[0].op_str.replace(" ","")=="edi,edi"):
            return original(instructions[1:])
        return original(instructions)
    translator._func_has_prologue=MethodType(has_prologue,translator)
    return translator


def checked_seh_calls(translator):
    """Route known frame-allocating helpers to a stricter special-contract guard."""
    lifter=translator.lifter
    original=lifter._lift_call
    def lift_call(self,insn,ops):
        lines=original(insn,ops)
        if insn.call_target in self.SEH_PROLOGS:
            old="RECOMP_ABI_CALL("
            if sum(line.count(old) for line in lines)!=1:
                raise ValueError("Unexpected upstream SEH call emission.")
            return [line.replace(old,"PSYCHONAUTS_SEH_CALL(") for line in lines]
        return lines
    lifter._lift_call=MethodType(lift_call,lifter)
    return translator


def trace_import_return(translator,site):
    """Observe completion of one reviewed original indirect call; no CPU changes."""
    lifter=translator.lifter
    original=lifter._lift_call
    def lift_call(self,insn,ops):
        lines=original(insn,ops)
        if insn.address==site:
            if insn.call_target is not None or self.trace_exit_name is None:
                raise ValueError("Unexpected import-return instrumentation site.")
            lines.append('RECOMP_TRACE_ESP("%s", "after import return 0x%08X");'%
                         (self.trace_exit_name,site))
        return lines
    lifter._lift_call=MethodType(lift_call,lifter)
    return translator


def unsigned_mul32_flags(translator):
    """Private upstream function globals: model only defined MUL32 CF/OF.

    Keep reference modules and other translator instances untouched. Existing
    basic-block dataflow carries the operation tag; dedicated OF storage survives
    operand writes and carry-only instructions. Undefined consumers fail closed.
    """
    import importlib,re
    from types import FunctionType
    module=importlib.import_module(translator.lifter.__class__.__module__)
    scope=dict(vars(module))
    # Clone only module functions so nested condition helpers share this private
    # policy; no reference file or process-global upstream state is modified.
    for name,fn in vars(module).items():
        if isinstance(fn,FunctionType) and fn.__globals__ is vars(module):
            clone=FunctionType(fn.__code__,scope,fn.__name__,fn.__defaults__,fn.__closure__)
            clone.__kwdefaults__=fn.__kwdefaults__;scope[name]=clone
    original_condition=scope['_make_condition']
    def condition(jcc,setter,ops):
        if setter=='__mul_unavailable':raise ValueError('MUL flag provenance crossed an unmodelled call')
        if setter=='mul':
            if len(ops)!=1 or (module._operand_width(ops[0]) or 4)!=4:
                raise ValueError('MUL flag consumers require verified 32-bit support')
            expr={'jo':'_mul_of','jno':'!_mul_of',
                  'jb':'_cf','jc':'_cf','jnae':'_cf',
                  'jae':'!_cf','jnc':'!_cf','jnb':'!_cf'}.get(jcc)
            if expr is None:raise ValueError('Undefined flag read after unsigned MUL32: '+jcc)
            return expr,'defined unsigned MUL32 flag'
        if jcc in ('jo','jno') and setter in ('add','sub','cmp','and','or','xor') and len(ops)==2:
            width=module._operand_width(ops[0]) or module._operand_width(ops[1]) or 4
            sign=1<<(width*8-1)
            if setter in ('and','or','xor'):expr='0'
            elif setter=='cmp':expr=f'(((_fa ^ _fb) & (_fa ^ (uint32_t)(_fa - _fb)) & 0x{sign:X}u) != 0)'
            else:
                original='(uint32_t)(_fa - _fb)' if setter=='add' else '(uint32_t)(_fa + _fb)'
                same='~' if setter=='add' else ''
                expr=f'(({same}({original} ^ _fb) & ({original} ^ _fa) & 0x{sign:X}u) != 0)'
            return (expr if jcc=='jo' else f'!({expr})'),'defined replacement OF'
        return original_condition(jcc,setter,ops)
    scope['_make_condition']=condition
    scope['FLAG_SETTERS']=module.FLAG_SETTERS|{'mul'}
    scope['_FLAGS_UNDEFINED']=module._FLAGS_UNDEFINED-{'mul','rdtsc'}
    scope['_EFLAGS_PRESERVE']=module._EFLAGS_PRESERVE|{'clc','stc','cmc','rdtsc'}
    original_mul=translator.lifter._lift_muldiv
    def mul(self,insn,ops,m):
        if m=='mul' and len(ops)==1 and (module._operand_width(ops[0]) or 4)==4:
            src=module._fmt_operand_read(ops[0])
            return [f'{{ uint64_t _r = (uint64_t)eax * (uint64_t)(uint32_t)({src});',
                    '  eax = (uint32_t)_r; edx = (uint32_t)(_r >> 32);',
                    '  _cf = _mul_of = (edx != 0); } /* defined MUL32 CF/OF only */']
        return original_mul(insn,ops,m)
    translator.lifter._lift_muldiv=MethodType(mul,translator.lifter)
    old_needs=translator._function_needs_cf
    translator._function_needs_cf=lambda instructions:any(i.mnemonic=='mul' and len(i.operands)==1 and (module._operand_width(i.operands[0]) or 4)==4 for i in instructions) or old_needs(instructions)
    original=translator.translate_function.__func__
    def lift_block(lifter,bb,flag_state=None):
        # Known SETcc/Jcc may be emitted by the block-level fast path without
        # lift_instruction. Diagnostic pre-instruction boundaries must run
        # before either path. Keep the same flag state across the split: the
        # intercepted SETcc does not modify flags and its stop is noreturn.
        from types import SimpleNamespace
        stops=getattr(lifter,'psychonauts_pre_instruction_stops',{})
        for index,ins in enumerate(bb.instructions):
            if stops.get(ins.address) in ('seto','quarantined_layout'):
                before,state=lift_block(lifter,SimpleNamespace(instructions=bb.instructions[:index]),flag_state)
                boundary=lifter.lift_instruction(ins)
                after,state=lift_block(lifter,SimpleNamespace(instructions=bb.instructions[index+1:]),state)
                return before+boundary+after,state
        if flag_state and flag_state[0]=='__mul_unavailable':
            for ins in bb.instructions:
                if ins.mnemonic in ('adc','sbb','cmc','rcl','rcr'):raise ValueError('Carry provenance crossed an unmodelled call')
                if ins.mnemonic in scope['FLAG_SETTERS'] or ins.mnemonic in ('clc','stc'):break
        statements,state=scope['lift_basic_block'](lifter,bb,flag_state)
        # Calls end a translator block. Callee EFLAGS are not exported by SH2;
        # do not carry our MUL snapshot across an unmodelled call boundary.
        if state and state[0]=='mul':
            last_mul=max((i for i,ins in enumerate(bb.instructions) if ins.mnemonic=='mul'),default=-1)
            if any(ins.is_call for ins in bb.instructions[last_mul+1:]):state=('__mul_unavailable',[])
        return statements,state
    globals_=dict(original.__globals__,lift_basic_block=lift_block)
    original_merge=globals_['_merge_flag_states']
    def merge(states):
        if any(state and state[0]=='__mul_unavailable' for state in states):return ('__mul_unavailable',[])
        if states and all(state and state[0]=='mul' and len(state[1])==1 and (module._operand_width(state[1][0]) or 4)==4 for state in states):
            return states[0] # every predecessor wrote the same runtime CF/OF snapshots
        return original_merge(states)
    globals_['_merge_flag_states']=merge
    incoming=globals_['_incoming_flag_state']
    globals_['_incoming_flag_state']=FunctionType(incoming.__code__,globals_,incoming.__name__,incoming.__defaults__,incoming.__closure__)
    translate=FunctionType(original.__code__,globals_,original.__name__,original.__defaults__,original.__closure__)
    translate.__kwdefaults__=original.__kwdefaults__
    def adapted(self,*args,**kwargs):
        body=translate(self,*args,**kwargs)
        if body and '_mul_of' in body:
            if '/* pushfd */' in body:raise ValueError('PUSHFD materialization in MUL32 function remains unsupported')
            if re.search(r'_(?:flags|cf)\s*/\*',body):raise ValueError('Unresolved flag provenance in MUL32 function')
            body,n=re.subn(r'(void\s+\w+\(void\)\s*\{)',r'\1\n    unsigned _mul_of = 0;',body,count=1)
            if n!=1:raise ValueError('Unexpected upstream function declaration')
        return body
    translator.translate_function=MethodType(adapted,translator)
    return translator
