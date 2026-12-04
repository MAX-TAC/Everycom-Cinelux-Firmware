"""Check saved disassembly: producer/consumer DV callback layout and HDR10+ slots.

This interprets saved instruction descriptions, not executable firmware bytes.
It is restricted to the exact original modules identified by SHA256.
"""
import argparse
import bisect
import json
from pathlib import Path
import re
from collections import defaultdict
from elf_static import ELF
from prepare_ota import sha,write_json

EXPECTED={
 'mtk_xcalg3pty.ko':'6155a2a8580f31e689239417a26d0cfdd3503b3fce52bedaed2157b7e5473d3d',
 'kdrv_xc.ko':'d9a541e0e6df04a184c8cdeed2a7e10457c70f881824b1ebdf149272e5c4ef02',
 'kdrv_alg.ko':'2c7368137749ec406de1e318c5cada32f32eeb547901ddd535e3dbe6d1c57997',
}


def load(path):return json.loads(path.read_text(encoding='utf-8'))


def function(report,name):
    f=next(x for x in report['functions'] if x['name']==name)
    if f['decoded_bytes']!=f['size']:raise ValueError('Partial function decoding')
    return f


def producer(fn):
    registers={};stack={}
    def value(reg):return 0 if reg in ('xzr','wzr') else registers.get(reg)
    for ins in fn['instructions']:
        op,args,at=ins['op'],ins['args'],ins['address'];parts=[p.strip() for p in args.split(',')]
        target=ins.get('relocation',{}).get('target')
        if op in ('adrp','add') and target:registers[parts[0]]=target
        elif op=='mov':registers[parts[0]]=int(parts[1][1:],0) if parts[1].startswith('#') else value(parts[1])
        elif op in ('str','stp'):
            m=re.search(r'\[sp(?:, #([0-9a-fx]+))?\]',args)
            if m:
                off=int(m[1],0) if m[1] else 0
                stack[off]=dict(value=value(parts[0]),at=at)
                if op=='stp':stack[off+8]=dict(value=value(parts[1]),at=at)
    return [dict(offset=off-8,**v) for off,v in sorted(stack.items()) if 8<=off<=192]


def required(fn):
    values={};out=[]
    for i in fn['instructions']:
        op,args=i['op'],i['args'];m=re.fullmatch(r'(x\d+), \[x0, #([0-9a-fx]+)\]',args)
        if op=='ldr' and m:values[m[1]]=int(m[2],0)
        if op=='cbz' and args.split(',')[0] in values:
            out.append(dict(offset=values[args.split(',')[0]],test_address=i['address']))
    return out


def hdr_object_xrefs(path):
    elf=ELF(path.read_bytes());syms=elf.symbols()
    obj=next(s for s in syms if s['name']=='_stHDR10PLUSInterface')
    funcs=defaultdict(list)
    for s in syms:
        if s['type']==2 and s['defined'] and s['size']:funcs[s['section']].append(s)
    for fs in funcs.values():fs.sort(key=lambda s:s['value'])
    starts={k:[s['value'] for s in v] for k,v in funcs.items()};refs=[]
    for r in elf.relocations():
        target=r['target_value']+(r['addend'] or 0)
        if r['target_section']!=obj['section'] or not obj['value']<=target<obj['value']+obj['size']:continue
        idx=bisect.bisect_right(starts.get(r['section_index'],[]),r['address'])-1
        fn=funcs[r['section_index']][idx] if idx>=0 else None
        if fn and r['address']>=fn['value']+fn['size']:fn=None
        refs.append(dict(source_function=fn['name'] if fn else None,address=hex(r['address']),
            object_offset=target-obj['value'],relocation_type=r['type']))
    return dict(name=obj['name'],bytes=obj['size'],section=elf.sections[obj['section']]['name'],references=refs,
        limitation='Direct relocation references only; generic memset, aliases and indirect late initialization are not excluded.')


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();reports=root/'reports/stage2/8054_1.0.0'
    identities=[]
    for label in ('8054_1.0.0','8054_1.0.2'):
        for file,expected in EXPECTED.items():
            actual=sha(root/'baselines'/label/'extracted/vendor/lib/modules'/file)
            if actual!=expected:raise ValueError('Unsupported original module identity')
            identities.append(dict(label=label,file=file,sha256=actual))
    algo=load(reports/'mtk_xcalg3pty.ko.json');xc=load(reports/'kdrv_xc.ko.json');hdr=load(reports/'kdrv_alg.ko.json')
    for name,r in [('mtk_xcalg3pty.ko',algo),('kdrv_xc.ko',xc),('kdrv_alg.ko',hdr)]:
        if r['sha256']!=EXPECTED[name]:raise ValueError('Disassembly provenance differs')
    init=function(algo,'init_module');receiver=function(xc,'KDrv_XC_DV_Wrapper_RegisterInterface')
    table=producer(init);needed=required(receiver)
    missing=[r for r in needed if not any(x['offset']==r['offset'] and isinstance(x['value'],str) for x in table)]
    if len(needed)!=22 or missing or len(table)!=24:raise ValueError('Callback layout assertion failed')
    direct_init=[i for i in init['instructions'] if i.get('relocation',{}).get('target')=='DoVi_Init']
    register=[i for i in init['instructions'] if i.get('relocation',{}).get('target')=='KDrv_XC_RegisterDVInterface']
    report=dict(status='STATIC_CALLBACK_LAYOUT_MATCH',module_identities=identities,
        algorithm_init=direct_init,registration=register,table_bytes=192,producer_table=table,
        receiver_required=needed,required_nonzero_slots=22,matched_nonzero_slots=22,
        header_first_u32=0,register_result_propagated=False,
        runtime_registration_success='NOT_MEASURED',
        support_functions={name:function(xc,name) for name in ('KHal_XC_SupportDolbyHDR','KHal_XC_SupportHDR10PLus')},
        hdr10plus_object=hdr_object_xrefs(root/'baselines/8054_1.0.0/extracted/vendor/lib/modules/kdrv_alg.ko'))
    mods=load(root/'comparison/8054_1.0.0/MODULE_INDEX.json')
    report['hdr10plus_named_kernel_importers']=[m['path'] for m in mods if 'KDrv_ALG_RegisterHDR10PLUSInterface' in m['imports']]
    report['hdr10plus_named_importer_scope']='177 original vendor modules; not proof that all indirect registration routes are absent'
    write_json(root/'reports/stage2/DV_CALLBACK_AUDIT.json',report)
    print(json.dumps({k:v for k,v in report.items() if k not in ('support_functions','producer_table','receiver_required','hdr10plus_object','module_identities')},indent=2))


if __name__=='__main__':main()
