"""Refresh kernel export/CRC records, including Clang LTO anonymous symbols."""
import argparse
import json
from collections import defaultdict
from pathlib import Path
from elf_static import ELF
from analyze_components import canonical_files,HDR,compare
from prepare_ota import write_json,sha


def refresh(root,reports):
    paths=dict(canonical_files(root))
    index=json.loads((reports/'MODULE_INDEX.json').read_text(encoding='utf-8'))
    for rec in index:
        path=paths[rec['path']]
        if sha(path)!=rec['sha256']:raise ValueError('Module changed after analysis')
        elf=ELF(path.read_bytes());symbols=elf.symbols()
        rec['exports']=elf.exports(symbols);rec['export_crcs']=elf.crc_exports(symbols)
        file=reports/rec['report'];detail=json.loads(file.read_text(encoding='utf-8'))
        detail.update(exports=rec['exports'],export_crcs=rec['export_crcs']);write_json(file,detail)
    write_json(reports/'MODULE_INDEX.json',index)
    providers=defaultdict(list)
    duplicates=defaultdict(list)
    for rec in index:
        duplicates[Path(rec['path']).name].append(rec['path'])
        for symbol in rec['exports']:providers[symbol].append(rec['path'])
    write_json(reports/'MODULE_PATH_DUPLICATES.json',{k:v for k,v in duplicates.items() if len(v)>1})
    edges=[dict(consumer=m['path'],symbol=symbol,providers=providers[symbol],
        kind='undefined_symbol_dependency; not proof of runtime call') for m in index for symbol in m['imports'] if HDR.search(symbol)]
    write_json(reports/'HDR_SYMBOL_DEPENDENCIES.json',edges)
    print(dict(root=str(root),modules=len(index),exports=sum(len(m['exports']) for m in index)),flush=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve()
    refresh(root,root/'reports')
    for label in ('8054_1.0.0','8054_1.0.2'):refresh(root/'baselines'/label,root/'comparison'/label)
    compare(root)


if __name__=='__main__':main()
