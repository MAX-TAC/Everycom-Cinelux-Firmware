"""Validate the static HDR gate chain against both original vendor trees."""
import argparse,hashlib,json,re,struct
from pathlib import Path
from elf_static import ELF
from prepare_ota import write_json

def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);a=ap.parse_args();root=a.root.resolve();out=root/'reports/stage3'
    chosen={
      'lib/modules/utpa2k.ko':['MApi_XC_GetChipCaps','MDrv_XC_GetChipCaps','MDrv_XC_HDR_GetCaps','MHal_XC_HDR_GetCaps'],
      'lib/modules/mtk-vcu-vdec.ko':['v4l2_fourcc_to_ipi_id','get_cap_group','vdec_rm_is_supported_codec','_VDEC_IPICheckKey','vdec_wrap_init'],
      'lib/modules/mik.ko':['MI_DISP_GetCaps','MI_VDEC_DeInit'],
      'lib/hw/hwcomposer.mt5873.so':['_ZN25HWComposerDisplayHalMiOsd18getHdrCapabilitiesERNSt3__16vectorIiNS0_9allocatorIiEEEERfS6_S6_','_ZN13HWComposerOSD18getHdrCapabilitiesERNSt3__16vectorIiNS0_9allocatorIiEEEERfS6_S6_'],
      'lib/modules/mtk-efuse.ko':['mtk_hashkey_check_IP_2','mtk_hashkey_check_IP'],
    }
    fingerprints=[]
    for label in ('8054_1.0.0','8054_1.0.2'):
        for rel,names in chosen.items():
            path=root/'baselines'/label/'extracted/vendor'/rel;raw=path.read_bytes();e=ELF(raw);syms=e.symbols();funcs=[]
            for name in names:
                s=next(s for s in syms if s['name']==name and s['type']==2 and s['defined']);addr,body=e.function_bytes(s)
                funcs.append(dict(name=name,address=hex(addr),bytes=len(body),sha256=sha(body)))
            fingerprints.append(dict(label=label,file=rel,sha256=sha(raw),functions=funcs))
    tables=json.loads((out/'STATIC_TABLES.json').read_text())
    assert tables['hdr_type_jump_targets']=={'1':'0x2d8938','2':'0x2d8944','3':'0x2d89ac','4':'0x2d8938','5':'0x2d89c0','6':'0x2d89d4'}
    assert tables['ipi_to_cap']['4']==2 and tables['ipi_to_cap']['5']==5 and tables['ipi_to_cap']['18']==0
    ut=json.loads((out/'utpa2k.ko.probe.json').read_text());hal=next(f for f in ut['functions'] if f['name']=='MHal_XC_HDR_GetCaps')
    ins={int(i['address'],16):i for i in hal['instructions']}
    for addr,key,call in ((0x2d8948,'#0x76',0x2d894c),(0x2d89c4,'#0x2b',0x2d89c8)):
        assert ins[addr]['op']=='mov' and ins[addr]['args']=='w0, '+key
        assert ins[call]['relocation']['target']=='mtk_hashkey_check_IP_2'
    vc=json.loads((out/'mtk-vcu-vdec.ko.probe.json').read_text());ipi=next(f for f in vc['functions'] if f['name']=='_VDEC_IPICheckKey')
    vi={int(i['address'],16):i for i in ipi['instructions']}
    assert vi[0x16d2c]['args']=='w0, #0x76' and vi[0x16d30]['relocation']['target']=='mtk_hashkey_check_IP'
    ef=json.loads((out/'mtk-efuse.ko.probe.json').read_text());efn=next(f for f in ef['functions'] if f['name']=='mtk_hashkey_check_IP_2');ei={int(i['address'],16):i for i in efn['instructions']}
    assert ei[0x1628]['args']=='w8, #1' and ei[0x16f8]['args']=='w0, #-0xa'
    wrap=next(f for f in ef['functions'] if f['name']=='mtk_hashkey_check_IP');assert any(i.get('relocation',{}).get('target')=='mtk_hashkey_check_IP_2' for i in wrap['instructions'])
    for label,sub in (('8054_1.0.0',out),('8054_1.0.2',out/'8054_1.0.2')):
        h=json.loads((sub/'hwcomposer.mt5873.so.probe.json').read_text());fn=next(f for f in h['functions'] if 'HalMiOsd18getHdrCapabilities' in f['name'])
        assert any(i.get('direct_target')=='MI_DISP_GetCaps@plt' for i in fn['instructions'])
        assert any(i['args']=='r8, #0x1b' for i in fn['instructions'])
        assert any(i['args']=='r0, #1' and i['op']=='cmp' for i in fn['instructions'])
        gate=next(f for f in h['functions'] if 'HWComposerOSD18getHdrCapabilities' in f['name'])
        assert any(i['args']=='r1, [r1, #0x1b0]' for i in gate['instructions'])
    for file in ('lib/modules/utpa2k.ko','lib/modules/mtk-vcu-vdec.ko'):
        pair=[x for x in fingerprints if x['file']==file];assert pair[0]['sha256']==pair[1]['sha256']
    # Historical read from 2026-12-01; it is not a new or current device measurement.
    hist=root.parents[2]/'TVSettings-8054-document-review/feature-support-8054/dv-hidden-20261201'
    raw=(hist/'dv-live-vdec-cap-table.txt').read_bytes();hexes=re.findall(r'\b[0-9a-f]{2}\b',raw.decode('utf-8-sig'));data=bytes(int(v,16) for v in hexes)
    assert len(data)==47
    bits=''.join(f'{v:08b}' for v in data);groups=int(bits[5:9],2);codecs=int(bits[9:14],2)
    offset=14+groups*2+groups*20*2;mapping=[int(bits[offset+i*4:offset+i*4+4],2) for i in range(codecs)]
    assert groups==7 and mapping==[0,6,0,2,6,1,5,1,3,5,5,4,5,5,0,15]
    routes=[dict(format=fmt,mi_codec_id=mi,ipi_id=ipi,cap_codec_id=tables['ipi_to_cap'][str(ipi)],historical_group=mapping[tables['ipi_to_cap'][str(ipi)]]) for fmt,mi,ipi in (('DVHE',18,4),('DVAV',19,5),('AV10',22,18))]
    comparisons=[]
    for rel,names in chosen.items():
        pair=[x for x in fingerprints if x['file']==rel]
        comparisons.append(dict(file=rel,file_identical=pair[0]['sha256']==pair[1]['sha256'],functions=[dict(name=n,body_identical=next(f for f in pair[0]['functions'] if f['name']==n)['sha256']==next(f for f in pair[1]['functions'] if f['name']==n)['sha256']) for n in names]))
    result=dict(status='STATIC_GATE_CHAIN_VERIFIED',runtime_gate_results='NOT_MEASURED',source_fingerprints=fingerprints,version_comparisons=comparisons,
      hashkey_gates=[dict(path='display capabilities',format='DV',api='mtk_hashkey_check_IP_2',ip_id='0x76',required_return=0,required_output_byte=1),dict(path='display capabilities',format='HDR10+',api='mtk_hashkey_check_IP_2',ip_id='0x2b',required_return=0,required_output_byte=1),dict(path='decoder initialization',format='DVHE/DVAV',api='mtk_hashkey_check_IP',ip_id='0x76',required_low_byte='nonzero')],
      historical_capability_routes=routes,historical_source=dict(path=str((hist/'dv-live-vdec-cap-table.txt').relative_to(root.parents[2])),sha256=sha(raw),measurement_date='2026-12-01',current_device_state='NOT_MEASURED'),
      corrected_error='MI IDs 18/19/22 must be translated through FourCC to IPI 4/5/18 before get_cap_group; old vdec-cap-table-evidence.json routes are superseded',
      device_operations=0,firmware_writes=0,limitations=['Static prerequisite does not establish actual key status or sufficient playback support','No secret keys extracted, modified, or published','HWC support flags do not prove HDR10+ callback registration'])
    write_json(out/'GATE_CHAIN_AUDIT.json',result)
    print(json.dumps(dict(status=result['status'],routes=routes,comparisons=comparisons)))
if __name__=='__main__':main()
