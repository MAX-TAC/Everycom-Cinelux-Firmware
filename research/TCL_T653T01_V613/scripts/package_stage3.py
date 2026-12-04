"""Package derived stage-three evidence and refresh the public digest manifest."""
import argparse,hashlib,json,shutil,zipfile
from pathlib import Path
from prepare_ota import write_json
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);a=ap.parse_args();root=a.root.resolve();src=root/'reports/stage3';public=root/'public';dest=public/'reports/stage3';dest.mkdir(parents=True,exist_ok=True)
    audit=json.loads((src/'GATE_CHAIN_AUDIT.json').read_text());assert audit['status']=='STATIC_GATE_CHAIN_VERIFIED' and audit['device_operations']==0
    archive=dest/'STAGE3_EVIDENCE.zip';members=[]
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for path in sorted(src.rglob('*.json')):
            name=path.relative_to(src).as_posix();z.write(path,name);members.append(name)
    for file in ('GATE_CHAIN_AUDIT.json','STATIC_TABLES.json'):shutil.copyfile(src/file,dest/file)
    for name in ('bounded_disassembly.py','stage3_xrefs.py','stage3_probe.py','stage3_tables.py','stage3_providers.py','stage3_audit.py','package_stage3.py','verify_stage3.py'):
        shutil.copyfile(root/'scripts'/name,public/'scripts'/name)
    validation=dict(status='PASS',archive=archive.name,bytes=archive.stat().st_size,sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),members=members,device_operations=0,runtime_gate_results='NOT_MEASURED',limitation='Static evidence and publication integrity; no playback verification')
    write_json(dest/'STAGE3_VALIDATION.json',validation)
    manifest=[]
    for path in sorted(public.rglob('*')):
        if not path.is_file() or path.name=='PUBLIC_MANIFEST.json' or '__pycache__' in path.parts:continue
        data=path.read_bytes();manifest.append(dict(path=path.relative_to(public).as_posix(),bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
    write_json(public/'reports/PUBLIC_MANIFEST.json',manifest)
    print(json.dumps(dict(status='PASS',archive_bytes=validation['bytes'],members=len(members),public_files=len(manifest))))
if __name__=='__main__':main()
