"""Validate research consistency and safe publication without firmware binaries."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import py_compile
import tempfile
import zipfile


def load(p):return json.loads(p.read_text(encoding='utf-8'))


def verify(root):
    manifest=load(root/'reports/PUBLIC_MANIFEST.json')
    forbidden={'.img','.ko','.br','.pyd','.dll','.aes','.apk','.elf','.dat'}
    for r in manifest:
        path=root/r['path']
        if path.suffix.lower() in forbidden:raise ValueError(f'Raw firmware not publishable: {path.name}')
        data=path.read_bytes()
        if len(data)!=r['bytes'] or hashlib.sha256(data).hexdigest()!=r['sha256']:
            raise ValueError(f'Public report digest mismatch: {path.name}')
    with zipfile.ZipFile(root/'reports/TECHNICAL_INDEXES.zip') as archive:
        if archive.testzip():raise ValueError('Technical archive integrity failure')
        if any(Path(n).suffix.lower() in forbidden for n in archive.namelist()):raise ValueError('Raw firmware in report archive')
        for label in ('TCL','8054_1.0.0','8054_1.0.2'):
            modules=json.loads(archive.read(label+'/MODULE_INDEX.json'))
            summary=json.loads(archive.read(label+'/SUMMARY.json'))
            if len(modules)!=summary['modules']:raise ValueError('Module count mismatch')
            if label!='TCL' and len(modules)!=177:raise ValueError('Unexpected original vendor module coverage')
            for m in modules:
                if m['bits'] not in (32,64) or len(m['sha256'])!=64:raise ValueError('Invalid ELF metadata')
        report=json.loads(archive.read('TCL/MODULE_INDEX.json'))
        donor=next(x for x in report if x['path'].endswith('/mtk_xcalg3pty.ko'))
        if donor['modversions']['module_layout']!='b82e8f7b':raise ValueError('Donor module_layout differs')
    stats=load(root/'reports/DOLBY_FIRMWARE_COMPARISON.json')
    if len({v[0]['sha256'] for v in stats.values()})!=1:raise ValueError('DOLBY equivalence no longer valid')
    if any(v[0]['all_01'] or v[0]['distinct_bytes']!=256 for v in stats.values()):raise ValueError('DOLBY data statistic mismatch')
    regs=load(root/'reports/DV_REGISTRATION_EVIDENCE.json')
    for r in regs:
        if not r['label'].startswith('8054'):continue
        if 'MApi_DV_Init' in r['actual_kernel_exports']:raise ValueError('Unexpected kernel export')
        if not any(x['source_function']=='init_module' and x['target']=='KDrv_XC_RegisterDVInterface' and x['is_call'] for x in r['relocations']):raise ValueError('Registration evidence absent')
    allowed={'IDENTICAL','PRESENT','MISSING_IN_8054','MISSING_IN_TCL','COMPATIBLE_STATIC','ABI_INCOMPATIBLE','PATCH_REQUIRED','HARDWARE_RESTRICTED','LICENSE_RESTRICTED','UNKNOWN'}
    with (root/'COMPONENT_COMPATIBILITY_MATRIX.csv').open(encoding='utf-8',newline='') as f:
        rows=list(csv.DictReader(f))
    if any(x['status'] not in allowed for x in rows):raise ValueError('Invalid compatibility status')
    with tempfile.TemporaryDirectory() as temp:
        for script in (root/'scripts').glob('*.py'):
            py_compile.compile(str(script),cfile=str(Path(temp)/(script.name+'c')),doraise=True)
    return dict(status='PASS',public_files=len(manifest),module_matrix_rows=len(rows),
        checks=['publication digests','ZIP CRCs','no raw firmware in public reports','index counts',
            'DOLBY equivalence/statistics','original DV registration','kernel exports distinction',
            'compatibility statuses','Python compilation'],
        limitation='Report consistency check. Does not reproduce extraction or validate device behavior.')


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();print(json.dumps(verify(args.root.resolve()),indent=2))


if __name__=='__main__':main()
