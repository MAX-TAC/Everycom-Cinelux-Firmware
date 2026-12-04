"""Find direct static callers and data-object references in original vendor ELF."""
import argparse
import bisect
import json
from pathlib import Path
import re
from collections import defaultdict
from elf_static import ELF
from bounded_disassembly import disassemble
from prepare_ota import write_json,sha


def scan(path,targets,object_names=()):
    e=ELF(path.read_bytes());ss=e.symbols();funcs=defaultdict(list);byaddr=defaultdict(list)
    for s in ss:
        if s['defined'] and s['name'] and s['type'] in (1,2):byaddr[(s['section'],s['value'])].append(s['name'])
        if s['defined'] and s['type']==2 and s['size']:funcs[s['section']].append(s)
    for fs in funcs.values():fs.sort(key=lambda s:s['value'])
    starts={k:[s['value'] for s in v] for k,v in funcs.items()};objects=[s for s in ss if s['name'] in object_names]
    refs=[]
    for r in e.relocations():
        address=r['target_value']+(r['addend'] or 0)
        names=[r['target']] if r['target'] else byaddr.get((r['target_section'],address),[])
        selected=[n for n in names if targets.search(n)]
        obj=next((s for s in objects if s['section']==r['target_section'] and s['value']<=address<s['value']+s['size']),None)
        if not selected and not obj:continue
        idx=bisect.bisect_right(starts.get(r['section_index'],[]),r['address'])-1
        fn=funcs[r['section_index']][idx] if idx>=0 else None
        if fn and r['address']>=fn['value']+fn['size']:fn=None
        refs.append(dict(source_function=fn['name'] if fn else None,source_section=r['section'],address=hex(r['address']),
            relocation_type=r['type'],targets=selected,object=obj['name'] if obj else None,
            object_offset=address-obj['value'] if obj else None,is_call=r['type'] in (282,283)))
    return dict(file=path.name,sha256=sha(path),references=refs)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();base=root/'baselines/8054_1.0.0/extracted/vendor/lib/modules';out=root/'reports/stage3';allrefs=[]
    jobs=[('mtk-vcu-vdec.ko',r'^vdec_wrap_check_key|^_VDEC_IPICheckKey|^_VDEC_CheckKey|^vdec_rm_is_supported_codec|^def_vdec_dv_disable',()),
          ('kdrv_alg.ko',r'^KDrv_ALG_(RegisterHDR10PLUSInterface|HDR10PLUS_Wrapper_RegisterInterface)',('_stHDR10PLUSInterface',)),
          ('mik.ko',r'^_MI_VDEC_GetDolbyVisionTable',('_gVdecDolbyVisionMappingTable',))]
    for file,pattern,objects in jobs:
        result=scan(base/file,re.compile(pattern),objects);allrefs.append(result)
        names=sorted({r['source_function'] for r in result['references'] if r['source_function'] and r['is_call'] and not r['source_function'].startswith('__cfi')})
        print(json.dumps(dict(file=file,direct_caller_functions=names,object_reference_functions=sorted({r['source_function'] for r in result['references'] if r['object'] and r['source_function']}))),flush=True)
        if file=='mtk-vcu-vdec.ko' and names:
            selected='^(?:'+'|'.join(re.escape(n) for n in names)+')$'
            data=disassemble(base/file,re.compile(selected));write_json(out/(file+'.callers.json'),data)
    write_json(out/'DIRECT_XREFS.json',allrefs)


if __name__=='__main__':main()
