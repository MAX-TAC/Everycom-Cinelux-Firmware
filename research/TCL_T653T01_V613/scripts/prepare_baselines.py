"""Extract public vendor partitions from two original local super images.

Verifies LP geometry, metadata/header/table checksums and contiguous extents.
Never reads factory/private/TEE partitions or accesses any device.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from prepare_ota import extract_erofs, sha, write_json


def partitions(image):
    with image.open('rb') as f:
        f.seek(4096); geo=f.read(52)
        if struct.unpack_from('<II',geo)!=(0x616c4467,52): raise ValueError('LP geometry')
        checked=bytearray(geo); checked[8:40]=bytes(32)
        if hashlib.sha256(checked).digest()!=geo[8:40]: raise ValueError('LP geometry checksum')
        maximum=struct.unpack_from('<I',geo,40)[0]
        f.seek(12288); meta=f.read(maximum)
    if struct.unpack_from('<I',meta)[0]!=0x414c5030: raise ValueError('LP metadata magic')
    size=struct.unpack_from('<I',meta,8)[0]
    checked=bytearray(meta[:size]); checked[12:44]=bytes(32)
    if hashlib.sha256(checked).digest()!=meta[12:44]: raise ValueError('LP header checksum')
    tables=meta[size:size+struct.unpack_from('<I',meta,44)[0]]
    if hashlib.sha256(tables).digest()!=meta[48:80]: raise ValueError('LP tables checksum')
    po,pn,ps=struct.unpack_from('<III',meta,80)
    eo,en,es=struct.unpack_from('<III',meta,92)
    spans=[struct.unpack_from('<QIQI',tables,eo+i*es) for i in range(en)]
    results=[]
    for i in range(pn):
        at=po+i*ps; name=tables[at:at+36].split(b'\0')[0].decode('ascii')
        _,first,count=struct.unpack_from('<III',tables,at+36)
        if name not in {'vendor_a','system_a','product_a','system_ext_a'} or not count: continue
        if count!=1: raise ValueError('Non-contiguous LP requires reconstruction')
        sectors,kind,start,source=spans[first]
        offset,length=start*512,sectors*512
        if kind or source or offset+length>image.stat().st_size: raise ValueError('Invalid LP extent')
        results.append(dict(name=name,offset=offset,length=length))
    return results


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--v100',type=Path,required=True); ap.add_argument('--v102',type=Path,required=True)
    ap.add_argument('--erofs-extract',type=Path,required=True); ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args(); output=args.output.resolve()
    results=[]
    for name,image in [('8054_1.0.0',args.v100.resolve()),('8054_1.0.2',args.v102.resolve())]:
        spans=partitions(image); vendor=next(x for x in spans if x['name']=='vendor_a')
        destination=output/'baselines'/name
        receipt=dict(label=name,source_name=image.name,source_bytes=image.stat().st_size,
            source_sha256=sha(image),lp_partitions=spans)
        write_json(destination/'reports'/'SOURCE.json',receipt)
        result=extract_erofs(args.erofs_extract.resolve(),image,'vendor',destination,vendor['offset'])
        result.update(receipt); results.append(result)
        print(json.dumps(result),flush=True)
    write_json(output/'comparison'/'BASELINE_EXTRACTION.json',results)


if __name__=='__main__': main()
