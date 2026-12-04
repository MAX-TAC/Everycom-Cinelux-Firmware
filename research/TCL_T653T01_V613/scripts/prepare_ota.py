"""Read-only full block OTA reconstruction and filesystem extraction.

No device operations. Input files are never modified. Requires Brotli and 7-Zip
for EXT4. Full original filesystem metadata is retained separately from the
Windows working copy; symlinks are recorded, never followed.
"""
import argparse
import csv
import concurrent.futures
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import sys

BLOCK = 4096


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(4 << 20), b''):
            h.update(b)
    return h.hexdigest()


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def transfer(path):
    lines = path.read_text(encoding='ascii').splitlines()
    version, blocks = map(int, lines[:2])
    if version not in (2, 3, 4):
        raise ValueError(f'Unsupported transfer version: {version}')
    ops = []
    seen = []
    for line in lines[4:]:
        if not line.strip():
            continue
        op, ranges = line.split()
        if op not in ('new', 'zero', 'erase'):
            raise ValueError(f'Old partition data required or unsupported operation: {line}')
        nums = list(map(int, ranges.split(',')))
        if nums[0] != len(nums) - 1 or nums[0] % 2:
            raise ValueError(f'Bad range: {line}')
        spans = list(zip(nums[1::2], nums[2::2]))
        if any(a < 0 or a >= b for a, b in spans):
            raise ValueError(f'Bad range bounds: {line}')
        for a, b in spans:
            if op != 'erase':
                seen.append((a, b))
        ops.append((op, spans))
    ordered = sorted(seen)
    if any(b > c for (a, b), (c, d) in zip(ordered, ordered[1:])):
        raise ValueError('Overlapping written ranges')
    written = sum(b-a for a, b in seen)
    if written != blocks:
        raise ValueError(f'Transfer block count mismatch: {written} != {blocks}')
    return dict(version=version, total_blocks=blocks,
                max_end_block=max(b for _, spans in ops for _, b in spans),
                new_bytes=sum((b-a)*BLOCK for op, spans in ops if op == 'new' for a,b in spans),
                commands={op: sum(x == op for x, _ in ops) for op in sorted({x for x,_ in ops})},
                requires_old_image=False, operations=ops)


def reconstruct(source, partition, destination, info):
    import brotli
    output = destination / (partition + '.img')
    receipt = output.with_suffix('.receipt.json')
    compressed = source / (partition + '.new.dat.br')
    source_sha = sha(compressed)
    if output.exists() and receipt.exists():
        old = json.loads(receipt.read_text())
        if old.get('source_sha256') == source_sha and sha(output) == old.get('sha256'):
            return output, old
        raise ValueError(f'Existing output differs; refusing overwrite: {output}')
    ranges = [(a*BLOCK,b*BLOCK) for op,spans in info['operations'] if op == 'new' for a,b in spans]
    d = brotli.Decompressor()
    span = 0
    position = ranges[0][0] if ranges else 0
    consumed = 0
    destination.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix('.partial')
    with compressed.open('rb') as src, temp.open('w+b') as dst:
        dst.truncate(info['max_end_block']*BLOCK)
        dst.seek(position)
        for chunk in iter(lambda: src.read(1 << 20), b''):
            data = memoryview(d.process(chunk))
            while data:
                if span >= len(ranges):
                    raise ValueError('Brotli output exceeds transfer list')
                n = min(len(data), ranges[span][1]-position)
                dst.write(data[:n]); data = data[n:]; position += n; consumed += n
                if position == ranges[span][1]:
                    span += 1
                    if span < len(ranges):
                        position = ranges[span][0]; dst.seek(position)
        if not d.is_finished() or consumed != info['new_bytes'] or span != len(ranges):
            raise ValueError('Truncated or mismatching Brotli stream')
    temp.replace(output)
    result = dict(source=compressed.name, source_sha256=source_sha,
                  bytes=output.stat().st_size, new_bytes=consumed, sha256=sha(output))
    write_json(receipt, result)
    return output, result


def identify(image):
    with image.open('rb') as f:
        head = f.read(4096)
    if head.startswith(b'ANDROID!'): return 'android_boot'
    if head.startswith(b'VNDRBOOT'): return 'android_vendor_boot'
    if head.startswith(b'\x3a\xff\x26\xed'): return 'android_sparse'
    if head[1080:1082] == b'\x53\xef': return 'ext4'
    if head[1024:1028] == b'\xe2\xe1\xf5\xe0': return 'erofs'
    if head[:4] == b'\xd7\xb7\xab\x1e': return 'android_dtbo'
    return 'unknown'


def list_archive(tool, image, report):
    r = subprocess.run([tool, 'l', '-slt', '-sccUTF-8', str(image)], capture_output=True)
    report.write_bytes(r.stdout + r.stderr)
    if r.returncode != 0:
        raise RuntimeError(f'7z list failed: {r.returncode}')
    text = r.stdout.decode('utf-8-sig', errors='strict').replace('\r\n','\n')
    content = text.split('----------', 1)[1]
    records = []
    for block in content.strip().split('\n\n'):
        record = {}
        for line in block.splitlines():
            if ' = ' in line:
                k, v = line.split(' = ', 1); record[k] = v.strip()
        if 'Path' in record:
            p = PurePosixPath(record['Path'].replace('\\', '/'))
            if p.is_absolute() or '..' in p.parts or ':' in str(p):
                raise ValueError(f'Unsafe archive path: {p}')
            record['Path'] = str(p)
            records.append(record)
    return records


def extract(tool, image, partition, output):
    reports = output / 'reports' / 'filesystems'; reports.mkdir(parents=True, exist_ok=True)
    dest = output / 'extracted' / partition; dest.mkdir(parents=True, exist_ok=True)
    listing = list_archive(tool, image, reports / (partition + '.7z-list.txt'))
    write_json(reports / (partition + '.metadata.json'), listing)
    regular = [r for r in listing if r.get('Folder') == '-' and not r.get('Symbolic Link') and not r.get('Mode','').startswith('l') and not r['Path'].startswith('[SYS]')]
    case = {}
    collisions = set()
    for r in regular:
        key = r['Path'].casefold()
        if key in case: collisions.update((case[key], r['Path']))
        case[key] = r['Path']
    if collisions:
        raise ValueError(f'Case collisions require a case-sensitive filesystem: {sorted(collisions)}')
    pending = [r['Path'] for r in regular if not (dest/r['Path']).is_file() or (dest/r['Path']).stat().st_size != int(r['Size'])]
    listfile = reports / (partition + '.extract-list.txt')
    listfile.write_text('\n'.join(pending)+'\n', encoding='utf-8')
    if pending:
        args = [tool,'x','-y','-scsUTF-8','-sccUTF-8','-spd',str(image),'-o'+str(dest),'@'+str(listfile)]
        r = subprocess.run(args,capture_output=True)
        (reports/(partition+'.extract.log')).write_bytes(r.stdout+r.stderr)
        if r.returncode != 0:
            raise RuntimeError(f'7z extraction failed ({partition}): {r.returncode}')
    for rec in regular:
        path = dest/rec['Path']
        if not path.is_file() or path.stat().st_size != int(rec['Size']):
            raise ValueError(f'Extracted file mismatch: {path}')
    result = dict(partition=partition, filesystem=identify(image), entries=len(listing),
                  regular_files=len(regular), symlinks=sum(bool(r.get('Symbolic Link')) for r in listing),
                  bytes=sum(int(r['Size']) for r in regular),
                  metadata='reports/filesystems/'+partition+'.metadata.json',
                  metadata_note='Original paths/mode/uid/gid/inode/links/timestamps retained in metadata; Windows files are regular copies, symlinks not materialized.')
    write_json(reports/(partition+'.complete.json'),result)
    return result


def extract_erofs(tool, image, partition, output, offset=0):
    reports=output/'reports'/'filesystems'; reports.mkdir(parents=True,exist_ok=True)
    dest=output/'extracted'/partition; dest.mkdir(parents=True,exist_ok=True)
    # This Windows extractor cannot mkdir absolute paths containing Cyrillic.
    # Relative arguments avoid lossy Win32/Cygwin path conversion.
    image_arg=Path(os.path.relpath(image)).as_posix()
    dest_arg=Path(os.path.relpath(dest)).as_posix()
    base=[str(tool),'-i',image_arg,'--offset='+str(offset),'-T2']
    r=subprocess.run(base+['-p'],capture_output=True)
    text=(r.stdout+r.stderr).replace(b'\0',b'').decode('utf-8',errors='replace')
    (reports/(partition+'.erofs-list.txt')).write_text(text,encoding='utf-8')
    if r.returncode: raise RuntimeError(f'EROFS listing failed: {r.returncode}')
    records=[]
    for line in text.splitlines():
        match=re.search(r'type=(\w+)\s+dataLayout=(\w+)\s+(/.*?) (\d+) (\d+) ([0-7]+) (.*)',line)
        if match:
            kind,layout,path,uid,gid,mode,context=match.groups()
            if '..' in PurePosixPath(path).parts: raise ValueError('Unsafe EROFS path')
            records.append(dict(path=path,type=kind,layout=layout,uid=int(uid),gid=int(gid),mode=mode,selinux=context))
    previous=reports/(partition+'.metadata.json')
    old={x.get('path'):x for x in json.loads(previous.read_text(encoding='utf-8'))} if previous.exists() else {}
    regular=[x for x in records if x['type']=='FILE']
    groups={}
    for rec in regular: groups.setdefault(rec['path'].casefold(),[]).append(rec)
    collisions=[x for group in groups.values() if len(group)>1 for x in group]
    for rec in regular: rec['local_path']='extracted/'+partition+rec['path']
    for rec in collisions:
        # NTFS normally folds case. Preserve EACH original byte stream separately.
        token=hashlib.sha256(rec['path'].encode()).hexdigest()[:20]
        target=output/'case-files'/partition/(token+'_'+PurePosixPath(rec['path']).name)
        target.parent.mkdir(parents=True,exist_ok=True)
        rec['local_path']=target.relative_to(output).as_posix()
        rec['case_collision']=True
    # Cygwin extraction cannot create files under the restricted Windows token.
    # Read each inode to stdout and write bytes using native Python instead.
    dump=Path(tool).with_name('dump.erofs.exe')
    def read_one(rec):
        target=output/rec['local_path']
        prior=old.get(rec['path'],{})
        if target.is_file() and prior.get('sha256')==sha(target):
            rec['sha256']=prior['sha256'];rec['size']=prior['size'];return
        for attempt in range(3):
            dr=subprocess.run([str(dump),'--offset='+str(offset),'--path='+rec['path'],'--cat',image_arg],capture_output=True)
            if not dr.returncode: break
        if dr.returncode: raise RuntimeError(f'EROFS read failed: {rec["path"]}: rc={dr.returncode}: {dr.stderr[:200]!r}')
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(dr.stdout)
        rec['size']=len(dr.stdout); rec['sha256']=hashlib.sha256(dr.stdout).hexdigest()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        for count,_ in enumerate(pool.map(read_one,regular),1):
            if count%100==0:
                write_json(reports/(partition+'.metadata.json'),records)
                print(json.dumps(dict(partition=partition,extracted=count,total=len(regular))),flush=True)
    missing=[x['path'] for x in regular if not (output/x['local_path']).is_file()]
    if missing: raise RuntimeError(f'EROFS extraction incomplete: missing={missing[:10]}')
    write_json(reports/(partition+'.metadata.json'),records)
    result=dict(partition=partition,filesystem='erofs',entries=len(records),regular_files=len(regular),
        symlinks=sum(x['type']=='LINK' for x in records),extractor_exit_code=0,
        case_collision_files=len(collisions),
        metadata='reports/filesystems/'+partition+'.metadata.json',
        metadata_note='Original paths/uid/gid/mode/SELinux retained in metadata; Windows link materialization is not authoritative.')
    write_json(reports/(partition+'.complete.json'),result)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--sevenzip', default=shutil.which('7z') or r'C:\Program Files\7-Zip\7z.exe')
    ap.add_argument('--erofs-extract', type=Path)
    ap.add_argument('--partitions', nargs='+', default=['vendor','vendor_dlkm','tclconfig','tvconfig'])
    args = ap.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if source == output or source in output.parents:
        raise ValueError('Output must be outside original OTA directory')
    output.mkdir(parents=True, exist_ok=True)
    (output/'reports').mkdir(exist_ok=True)
    inventory = []
    for path in sorted(source.rglob('*')):
        if path.is_file():
            row = dict(path=path.relative_to(source).as_posix(),size=path.stat().st_size,sha256=sha(path))
            if path.suffix == '.img': row['format']=identify(path)
            inventory.append(row)
    write_json(output/'reports'/'OTA_INVENTORY.json',inventory)
    (output/'SHA256SUMS.txt').write_text(''.join(f"{r['sha256']}  {r['path']}\n" for r in inventory),encoding='utf-8')
    transfers = {}
    for path in sorted(source.glob('*.transfer.list')):
        try:
            info=transfer(path)
        except (ValueError, UnicodeError) as exc:
            transfers[path.name.removesuffix('.transfer.list')]=dict(status='BLOCKED_INVALID_TRANSFER_LIST',error=str(exc),sha256=sha(path))
            continue
        patch=source/(path.name.removesuffix('.transfer.list')+'.patch.dat')
        if patch.exists() and patch.stat().st_size:
            raise ValueError(f'Unexpected nonempty patch data: {patch}')
        transfers[path.name.removesuffix('.transfer.list')]=info
    write_json(output/'reports'/'TRANSFER_LIST_AUDIT.json', transfers)
    print(json.dumps({p:{k:v for k,v in x.items() if k!='operations'} for p,x in transfers.items()}),flush=True)
    results = []
    for partition in args.partitions:
        image=source/(partition+'.img')
        if partition in transfers:
            if 'operations' not in transfers[partition]:
                result=dict(partition=partition,status='BLOCKED_INVALID_TRANSFER_LIST',details=transfers[partition])
                results.append(result); write_json(output/'reports'/'EXTRACTION.json',results)
                print(json.dumps(result),flush=True)
                continue
            image, receipt = reconstruct(source,partition,output/'local-images',transfers[partition])
            print(json.dumps(dict(partition=partition,reconstructed=receipt)),flush=True)
        fs=identify(image)
        if fs=='ext4': result=extract(args.sevenzip,image,partition,output)
        elif fs=='erofs' and args.erofs_extract: result=extract_erofs(args.erofs_extract.resolve(),image,partition,output)
        else: raise ValueError(f'Filesystem requires additional extractor ({partition}): {fs}')
        results.append(result); write_json(output/'reports'/'EXTRACTION.json',results)
        print(json.dumps(result),flush=True)
    write_json(output/'reports'/'TOOLS.json',dict(python=sys.version,platform=sys.platform,
        brotli=__import__('brotli').__version__,sevenzip=args.sevenzip,
        sevenzip_version=subprocess.run([args.sevenzip,'i'],capture_output=True).stdout.decode(errors='replace').splitlines()[1:4]))


if __name__ == '__main__':
    main()
