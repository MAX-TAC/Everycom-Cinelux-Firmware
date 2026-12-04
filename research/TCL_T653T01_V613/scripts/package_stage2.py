"""Validate and package stage-two derived reports. No firmware binaries included."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile
from prepare_ota import write_json,sha


def load(p):return json.loads(p.read_text(encoding='utf-8'))


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();stage=root/'reports/stage2'
    audit=load(stage/'DV_CALLBACK_AUDIT.json')
    if audit['matched_nonzero_slots']!=22 or audit['required_nonzero_slots']!=22:raise ValueError('DV callback check failed')
    checked=[]
    for label in ('8054_1.0.0','8054_1.0.2'):
        reports=[load(p) for p in (stage/label).glob('*.json')]
        if len(reports)!=8:raise ValueError('Incomplete selected component coverage')
        mik=next(r for r in reports if r['file']=='mik.ko')
        query=next(f for f in mik['functions'] if f['name']=='_MI_VDEC_QueryCodecMaxLevels')
        table=next(f for f in mik['functions'] if f['name']=='_MI_VDEC_GetDolbyVisionTable')
        calls={i.get('relocation',{}).get('target') for i in query['instructions']}
        if not {'STI_IOCTL','STI_CLOSE'}.issubset(calls):raise ValueError('Decoder query provenance missing')
        if not any((i.get('relocation',{}).get('target') or i.get('relocation',{}).get('resolved_target'))=='_MI_VDEC_QueryCodecMaxLevels' for i in table['instructions']):raise ValueError('MI table query missing')
        if any('KDrv_XC' in (i.get('relocation',{}).get('target') or '') for i in table['instructions']):raise ValueError('Unexpected output-XC dependency')
        checked.append(dict(label=label,components=len(reports),functions=sum(len(r['functions']) for r in reports)))
    tables=load(stage/'DECODER_STATIC_TABLES.json')
    if tables['initial_dv_level_cache']['values']!=[14]+[0]*12:raise ValueError('Unexpected DV cache initialization')
    if tables['mi_query_fourcc_map'][0]['fourcc']!='DVHE' or tables['mi_query_fourcc_map'][1]['fourcc']!='DVAV':raise ValueError('FourCC mapping differs')
    zip_path=stage/'STAGE2_DISASSEMBLY.zip'
    selected=[p for label in ('8054_1.0.0','8054_1.0.2') for p in sorted((stage/label).glob('*.json'))]
    selected += [stage/n for n in ('DV_CALLBACK_AUDIT.json','DECODER_STATIC_TABLES.json','DISASSEMBLY_INDEX.json',
        'mtk-vcodec-dec.ko.followup.json','mtk-vcu-vdec.ko.followup.json','OFFLINE_AUDIT.json','CALLBACK_OFFLINE_AUDIT.json')]
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in selected:z.write(p,p.relative_to(stage).as_posix())
    with zipfile.ZipFile(zip_path) as z:
        if z.testzip():raise ValueError('Archive CRC failed')
    result=dict(status='PASS',checked=checked,callback_required=22,callback_matched=22,
        archive_bytes=zip_path.stat().st_size,archive_sha256=sha(zip_path),
        limitation='Static evidence consistency. No device behavior was tested.')
    write_json(stage/'STAGE2_VALIDATION.json',result)
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
