"""Read non-secret format/capability tables and function names from original ELF."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
from elf_static import ELF
from prepare_ota import write_json,sha


def symbytes(e,s,n=None):
    sec=e.sections[s['section']]
    at=sec['offset']+s['value']-sec['address']
    return e.data[at:at+(n if n is not None else s['size'])] if sec['type']!=8 else bytes(n or s['size'])


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();base=root/'baselines/8054_1.0.0/extracted/vendor/lib/modules';out={}
    mik=ELF((base/'mik.ko').read_bytes());syms=mik.symbols();obj=next(s for s in syms if s['name']=='_gVdecDolbyVisionMappingTable')
    raw=symbytes(mik,obj);out['initial_dv_level_cache']=dict(symbol=obj['name'],bytes=len(raw),values=list(struct.unpack('<'+'I'*(len(raw)//4),raw)))
    qr=next(s for s in syms if s['name']=='_MI_VDEC_QueryCodecMaxLevels')
    refs=[r for r in mik.relocations() if r['section_index']==qr['section'] and qr['value']<=r['address']<qr['value']+qr['size'] and r['target_section']<len(mik.sections) and mik.sections[r['target_section']]['name'].startswith('.rodata')]
    # First indexed lookup is the five-entry codec-to-fourcc map.
    r=refs[0];sec=mik.sections[r['target_section']];at=sec['offset']+r['target_value']+(r['addend'] or 0)
    tags=struct.unpack_from('<5I',mik.data,at)
    out['mi_query_fourcc_map']=[dict(codec_id=18+i,fourcc_hex=f'{v:08x}',fourcc=v.to_bytes(4,'little').decode('ascii',errors='replace')) for i,v in enumerate(tags)]
    for file in ('mtk-vcodec-dec.ko','mtk-vcodec-common.ko','mtk-vcu-vdec.ko'):
        path=base/file;e=ELF(path.read_bytes());ss=e.symbols()
        functions=[dict(name=s['name'],size=s['size'],address=hex(s['value'])) for s in ss if s['defined'] and s['type']==2 and re.search(r'get_param|capability|supported.*fmt|fmt.*supported|fmt.*frame|enum.*fmt|frame.*interval|fourcc|query.*cap',s['name'],re.I)]
        entry=dict(sha256=sha(path),functions=functions)
        if file=='mtk-vcodec-dec.ko':
            f=next(s for s in ss if s['name']=='vidioc_enum_frameintervals')
            rr=[r for r in e.relocations() if r['section_index']==f['section'] and f['value']<=r['address']<f['value']+f['size']]
            lookup=next(r for r in rr if r['address']==0x573c)
            position=lookup['target_value']+(lookup['addend'] or 0)
            near=[s for s in ss if s['type']==1 and s['section']==lookup['target_section'] and s['value']<=position<s['value']+s['size']]
            entry['format_lookup']=dict(relocation=lookup,section=e.sections[lookup['target_section']]['name'],objects=near)
            if near:
                obj=near[0];data=symbytes(e,obj,min(obj['size'],1536))
                entry['format_lookup']['initial_entries']=[dict(index=i,words=list(struct.unpack_from('<3I',data,i*12)),fourcc=data[i*12:i*12+4].decode(errors='replace')) for i in range(len(data)//12)]
                funcs=[s for s in ss if s['type']==2 and s['defined'] and s['size'] and s['section']==f['section']]
                funcs.sort(key=lambda s:s['value']);starts=[s['value'] for s in funcs];references=[]
                for rel in e.relocations():
                    pos=rel['target_value']+(rel['addend'] or 0)
                    if rel['target_section']!=obj['section'] or not obj['value']<=pos<obj['value']+obj['size']:continue
                    idx=bisect.bisect_right(starts,rel['address'])-1
                    src=funcs[idx] if idx>=0 and funcs[idx]['value']<=rel['address']<funcs[idx]['value']+funcs[idx]['size'] else None
                    if src:references.append(dict(function=src['name'],address=hex(rel['address']),object_offset=pos-obj['value']))
                entry['format_lookup']['references']=references
        out[file]=entry
    write_json(root/'reports/stage2/DECODER_STATIC_TABLES.json',out)
    print(json.dumps(dict(cache=out['initial_dv_level_cache'],fourcc=out['mi_query_fourcc_map'],
        format_reference_functions=sorted({r['function'] for r in out['mtk-vcodec-dec.ko']['format_lookup'].get('references',[])})),indent=2))


if __name__=='__main__':main()
