"""Check committed evidence without proprietary input files or native dependencies."""
import argparse,hashlib,json,zipfile
from pathlib import Path
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);a=ap.parse_args();out=a.root/'reports/stage3';v=json.loads((out/'STAGE3_VALIDATION.json').read_text());raw=(out/v['archive']).read_bytes()
    assert len(raw)==v['bytes'] and hashlib.sha256(raw).hexdigest()==v['sha256']
    with zipfile.ZipFile(out/v['archive']) as z:
        assert z.testzip() is None and sorted(z.namelist())==sorted(v['members'])
        assert all(Path(n).suffix=='.json' and not n.startswith('/') and '..' not in Path(n).parts for n in z.namelist())
        audit=json.loads(z.read('GATE_CHAIN_AUDIT.json'));assert audit==json.loads((out/'GATE_CHAIN_AUDIT.json').read_text())
        tables=json.loads(z.read('STATIC_TABLES.json'));assert tables==json.loads((out/'STATIC_TABLES.json').read_text())
        assert audit['status']=='STATIC_GATE_CHAIN_VERIFIED' and audit['runtime_gate_results']=='NOT_MEASURED'
        assert audit['device_operations']==0 and audit['firmware_writes']==0
        assert len(audit['source_fingerprints'])==10
        assert all(f['body_identical'] for c in audit['version_comparisons'] for f in c['functions'])
        assert [(r['format'],r['ipi_id'],r['cap_codec_id'],r['historical_group']) for r in audit['historical_capability_routes']]==[('DVHE',4,2,0),('DVAV',5,5,1),('AV10',18,0,0)]
        hal=next(f for f in json.loads(z.read('utpa2k.ko.probe.json'))['functions'] if f['name']=='MHal_XC_HDR_GetCaps');ins={i['address']:i for i in hal['instructions']}
        assert ins['0x2d8948']['args']=='w0, #0x76' and ins['0x2d89c4']['args']=='w0, #0x2b'
        assert ins['0x2d894c']['relocation']['target']=='mtk_hashkey_check_IP_2'
        assert ins['0x2d89c8']['relocation']['target']=='mtk_hashkey_check_IP_2'
        for sub in ('','8054_1.0.2/'):
            ef=json.loads(z.read(sub+'mtk-efuse.ko.probe.json'));fn=next(f for f in ef['functions'] if f['name']=='mtk_hashkey_check_IP_2')
            assert any(i['args']=='w0, #-0xa' for i in fn['instructions'])
        count=len(z.namelist())
    print(json.dumps(dict(status='PASS',stage=3,archive_members=count,matched_function_bodies=15,runtime_gate_results='NOT_MEASURED')))
if __name__=='__main__':main()
