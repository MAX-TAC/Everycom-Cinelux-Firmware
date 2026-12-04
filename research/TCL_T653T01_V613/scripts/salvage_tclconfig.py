"""Forensic-only sequential Brotli salvage; NOT verified OTA reconstruction.

The supplied tclconfig transfer list is opaque/non-ASCII. No guessed transfer
list is generated. A contiguous EXT4 candidate is extracted and its provenance
and limitation are retained. Nothing produced here is suitable for flashing.
"""
import argparse
import brotli
from pathlib import Path
import struct
from prepare_ota import extract, identify, sha, write_json


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--source',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True);ap.add_argument('--sevenzip',default=r'C:\Program Files\7-Zip\7z.exe')
    args=ap.parse_args();source=args.source.resolve();out=args.output.resolve()
    image=out/'local-images'/'tclconfig-sequential-candidate.img';image.parent.mkdir(parents=True,exist_ok=True)
    d=brotli.Decompressor();n=0
    with (source/'tclconfig.new.dat.br').open('rb') as src,image.open('wb') as dst:
        for chunk in iter(lambda:src.read(1<<20),b''):
            data=d.process(chunk);dst.write(data);n+=len(data)
    if not d.is_finished():raise ValueError('Incomplete Brotli stream')
    if identify(image)!='ext4':raise ValueError('Not a contiguous EXT4 candidate')
    with image.open('rb') as f:f.seek(1024);superblock=f.read(1024)
    blocks=struct.unpack_from('<I',superblock,4)[0];block_size=1024<<struct.unpack_from('<I',superblock,24)[0]
    expected=blocks*block_size
    if expected>n:raise ValueError('Truncated candidate filesystem')
    receipt=dict(status='FORENSIC_SEQUENTIAL_CANDIDATE_NOT_TRANSFER_VERIFIED',bytes=n,filesystem_bytes=expected,
        sha256=sha(image),compressed_sha256=sha(source/'tclconfig.new.dat.br'),
        transfer_sha256=sha(source/'tclconfig.transfer.list'),
        limitation='No valid original transfer mapping available. Sequential new-data stream yields readable EXT4; OTA block placement and installed equivalence are not proven.')
    write_json(out/'reports'/'TCLCONFIG_SALVAGE.json',receipt)
    result=extract(args.sevenzip,image,'tclconfig',out);result.update(receipt)
    write_json(out/'reports'/'filesystems'/'tclconfig.complete.json',result)
    print(result,flush=True)


if __name__=='__main__':main()
