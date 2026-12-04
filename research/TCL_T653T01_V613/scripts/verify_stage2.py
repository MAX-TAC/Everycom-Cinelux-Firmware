"""Validate committed stage-two evidence without native libraries or firmware."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();stage=args.root/'reports/stage2'
    validation=json.loads((stage/'STAGE2_VALIDATION.json').read_text(encoding='utf-8'))
    data=(stage/'STAGE2_DISASSEMBLY.zip').read_bytes()
    if hashlib.sha256(data).hexdigest()!=validation['archive_sha256']:raise ValueError('Stage2 archive SHA256 differs')
    with zipfile.ZipFile(stage/'STAGE2_DISASSEMBLY.zip') as archive:
        if archive.testzip():raise ValueError('Archive CRC failed')
        if any(Path(n).suffix.lower() in ('.ko','.so','.img','.bin','.dll','.pyd','.aes') for n in archive.namelist()):raise ValueError('Raw firmware/tool binary in archive')
        audit=json.loads(archive.read('DV_CALLBACK_AUDIT.json'))
        if audit['matched_nonzero_slots']!=22 or audit['required_nonzero_slots']!=22:raise ValueError('Callback count inconsistent')
        if len(audit['producer_table'])!=24 or audit['table_bytes']!=192:raise ValueError('Unexpected callback layout')
        if audit['runtime_registration_success']!='NOT_MEASURED':raise ValueError('Unexpected runtime claim')
        for checked in validation['checked']:
            name=checked['label'];paths=[p for p in archive.namelist() if p.startswith(name+'/')]
            if len(paths)!=8:raise ValueError('Selected component coverage mismatch')
            count=sum(len(json.loads(archive.read(p))['functions']) for p in paths)
            if count!=checked['functions']:raise ValueError('Disassembly index count mismatch')
    if validation['status']!='PASS':raise ValueError('Stage2 local validation failed')
    print(json.dumps(dict(status='PASS',callback_required=22,callback_matched=22,checked=validation['checked'],
        limitation='Static evidence consistency only; no runtime behavior tested.'),indent=2))


if __name__=='__main__':main()
