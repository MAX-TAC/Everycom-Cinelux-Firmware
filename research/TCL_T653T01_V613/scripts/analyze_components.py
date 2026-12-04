"""Static module/library inventory, dependencies, CRCs and bounded HDR evidence.

Optional Capstone enables selected function disassembly. Does not execute donor
code. String hits, relocations and exports are reported as distinct evidence.
"""
import argparse
import bisect
import csv
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import re
import struct
import sys
from collections import defaultdict
from elf_static import ELF
from prepare_ota import sha, write_json

HDR=re.compile(r'dolby|dovi|hdr10.?plus|hdr10\+|hdr10plus|MApi_DV_|RegisterDVInterface|SupportDolbyHDR|dvhe|dvav|dv_el|SOC_5|IDK.Version|HdrCapabilities|hdr10plus|xcalg|PQU|e[fF]use|OTP',re.I)
TARGETS=re.compile(r'^MApi_DV_(Init|Dm|Composer|Composer_Dm|Parser_ST2094|Get3dlut|Set3dlut|GetCapabilityInfo)$|Register(DV|HDR10PLUS)Interface$|KHal_XC_Support(DolbyHDR|HDR10PLus)$|GetDolbyVisionInfo$|MsVdec_CheckSupportDolbyVision|MSVdecConfigDolbyVision|HDR10Plus_(Gaming_)?Gen12PointTmo$|_MI_VDEC_(GetMetaData_HDR10PLUS|SetHDR10PLUSInfo)$|_MI_VIDEO_FillXcShmMetadata$|Wrapper_MsVdec_SetHDR10PlusConfig$|dolby.*init|hdr10plus.*init',re.I)
LIBRARY=re.compile(r'libcodec2|libmi3|libmmdisp|hwcomposer|libutopia|libmtal|lib.*dolby|lib.*dovi|lib.*pq|libMtk.*hdr',re.I)


def canonical_files(root):
    metadata=root/'reports'/'filesystems'
    covered=set()
    for path in sorted(metadata.glob('*.metadata.json')):
        part=path.name.removesuffix('.metadata.json'); covered.add(part)
        for r in json.loads(path.read_text(encoding='utf-8')):
            if r.get('type')=='FILE':
                original='/'+part+r['path']; local=root/r['local_path']
            elif r.get('Folder')=='-' and not r.get('Symbolic Link') and not r.get('Mode','').startswith('l'):
                if r['Path'].startswith('[SYS]'): continue
                original='/'+part+'/'+r['Path']; local=root/'extracted'/part/r['Path']
            else: continue
            if not local.is_file(): raise ValueError(f'Metadata file missing: {original}')
            yield original,local
    extracted=root/'extracted'
    for part in sorted(extracted.iterdir()):
        if part.name in covered or not part.is_dir(): continue
        for local in sorted(part.rglob('*')):
            if local.is_file() and not local.is_symlink():
                yield '/'+local.relative_to(extracted).as_posix(),local


def read_module(path):
    data=path.read_bytes()
    if path.suffix=='.gz': return gzip.decompress(data)
    if path.suffix=='.xz': return lzma.decompress(data)
    if path.suffix=='.zst':
        try:
            import zstandard
            return zstandard.ZstdDecompressor().decompress(data)
        except ImportError:
            from backports import zstd
            return zstd.decompress(data)
    return data


def strings(data):
    for m in re.finditer(rb'[\x20-\x7e]{5,}',data):
        text=m.group().decode('ascii')
        if HDR.search(text): yield dict(offset=m.start(),text=text)


def examine(original,path,out):
    module=bool(re.search(r'\.ko(?:\.(?:gz|xz|zst))?$',original))
    data=read_module(path) if module else path.read_bytes()
    if not data.startswith(b'\x7fELF'): return None
    elf=ELF(data); symbols=elf.symbols(); byname={s['name']:s for s in symbols}
    imported=sorted({s['name'] for s in symbols if not s['defined'] and s['binding'] in (1,2)})
    exported=elf.exports(symbols) if module else sorted({s['name'] for s in symbols if s['defined'] and s['binding'] in (1,2) and s['visibility'] in (0,3) and s['table']=='.dynsym'})
    modinfo=elf.module_info()
    result=dict(path=original,file_bytes=path.stat().st_size,sha256=sha(path),elf_sha256=hashlib.sha256(data).hexdigest(),
        bits=elf.bits,machine=elf.machine,elf_type=elf.type,entry=hex(elf.entry),module=module,
        sections=elf.sections,modinfo=modinfo,dynamic=elf.dynamic(),imports=imported,exports=exported,
        modversions=elf.versions() if module else {},export_crcs=elf.crc_exports(symbols) if module else {},
        module_signature=elf.signature() if module else None,
        relevant_symbols=[s for s in symbols if HDR.search(s['name'])],
        relevant_strings=list(strings(data)))
    key=hashlib.sha256(original.encode()).hexdigest()[:10]+'_'+path.name
    category='modules' if module else 'libraries'
    write_json(out/category/(key+'.json'),result)
    functions=[s for s in symbols if s['defined'] and s['type']==2 and s['size'] and s['section']<len(elf.sections)]
    ranges=defaultdict(list)
    for s in functions: ranges[s['section']].append(s)
    for v in ranges.values(): v.sort(key=lambda s:s['value']&~1 if elf.machine==40 else s['value'])
    starts={k:[s['value']&~1 if elf.machine==40 else s['value'] for s in v] for k,v in ranges.items()}
    relevant_relocations=[]; total_rel=0; selected=defaultdict(list)
    for rel in elf.relocations():
        total_rel+=1
        values=ranges.get(rel['section_index'],[])
        idx=bisect.bisect_right(starts.get(rel['section_index'],[]),rel['address'])-1
        fn=values[idx] if idx>=0 else None
        if fn:
            start=fn['value']&~1 if elf.machine==40 else fn['value']
            if rel['address']>=start+fn['size']: fn=None
        if HDR.search(rel['target']) or (fn and HDR.search(fn['name'])):
            rel['source_function']=fn['name'] if fn else None
            rel['is_call_relocation']=(elf.machine==183 and rel['type'] in (282,283)) or (elf.machine==40 and rel['type'] in (10,28,29,30))
            relevant_relocations.append(rel)
        if fn and TARGETS.search(fn['name']): selected[fn['name']].append(rel)
    write_json(out/category/(key+'.relocations.json'),dict(path=original,total=total_rel,relevant=relevant_relocations))
    disassembled=[]
    try:
        import capstone
        for sym in functions:
            if not TARGETS.search(sym['name']): continue
            address,code=elf.function_bytes(sym)
            mode=capstone.CS_MODE_THUMB if elf.machine==40 and sym['value']&1 else capstone.CS_MODE_ARM
            arch=capstone.CS_ARCH_ARM64 if elf.machine==183 else capstone.CS_ARCH_ARM
            if elf.machine not in (40,183): continue
            md=capstone.Cs(arch,mode)
            instructions=[dict(address=hex(i.address),op=i.mnemonic,args=i.op_str) for i in md.disasm(code[:16384],address)]
            disassembled.append(dict(name=sym['name'],section=elf.sections[sym['section']]['name'],address=hex(address),
                size=sym['size'],truncated=len(code)>16384,instructions=instructions,relocations=selected[sym['name']]))
    except (ImportError,AttributeError): pass
    if disassembled: write_json(out/'disassembly'/(key+'.json'),dict(path=original,functions=disassembled))
    summary={k:result[k] for k in ('path','sha256','file_bytes','bits','machine','elf_type','module','dynamic','modinfo','imports','exports','modversions','export_crcs','module_signature')}
    summary.update(report=category+'/'+key+'.json',relevant_symbols=len(result['relevant_symbols']),
        relevant_strings=len(result['relevant_strings']),relocations=total_rel,relevant_relocations=len(relevant_relocations),
        disassembled_functions=[x['name'] for x in disassembled])
    return summary


def analyze(root,label,out):
    out.mkdir(parents=True,exist_ok=True)
    inventory=[]; modules=[]; libraries=[]; configs=[]; payloads=[]
    checkpoint=out/'local-inventory-checkpoint.json'
    cached=json.loads(checkpoint.read_text(encoding='utf-8')) if checkpoint.exists() else {}
    files=list(canonical_files(root))
    files.sort(key=lambda pair:(not bool(re.search(r'\.ko(?:\.(?:xz|gz|zst))?$',pair[0]) or LIBRARY.search(Path(pair[0]).name)),pair[0]))
    for file_index,(original,path) in enumerate(files,1):
        size=path.stat().st_size
        prior=cached.get(original,{})
        if prior.get('size')==size and prior.get('mtime_ns')==path.stat().st_mtime_ns:digest=prior['sha256']
        else:digest=sha(path);cached[original]=dict(size=size,mtime_ns=path.stat().st_mtime_ns,sha256=digest)
        if file_index%500==0:
            write_json(checkpoint,cached); print(json.dumps(dict(label=label,inventoried=file_index,total=len(files))),flush=True)
        inventory.append(dict(path=original,bytes=size,sha256=digest))
        name=Path(original).name
        ismodule=bool(re.search(r'\.ko(?:\.(?:xz|gz|zst))?$',name))
        islibrary=LIBRARY.search(name) and '.so' in name
        if ismodule or islibrary:
            r=examine(original,path,out)
            if r: (modules if ismodule else libraries).append(r)
        if name.lower().startswith('dolby') and name.lower().endswith(('.bin','.cfg')):
            data=path.read_bytes()
            run=0
            for b in data:
                if b!=1: break
                run+=1
            payloads.append(dict(path=original,bytes=size,sha256=digest,distinct_bytes=len(set(data)),
                non_01_bytes=sum(b!=1 for b in data),initial_01_run=run,
                all_01=bool(data) and all(b==1 for b in data),content_validity='NOT_ESTABLISHED'))
        # Never publish whole unrelated configs, certificates, credentials or keys.
        if size<2_000_000 and (name.endswith(('.rc','.ini','.cfg','.prop','.xml')) or name.startswith('modules.')):
            data=path.read_bytes()
            try: text=data.decode('utf-8')
            except UnicodeError: continue
            selected=[dict(line=i,text=line) for i,line in enumerate(text.splitlines(),1)
                if HDR.search(line) or (name.startswith('modules.') and ('kdrv' in line or 'mik' in line))]
            if selected: configs.append(dict(path=original,sha256=digest,lines=selected))
    with (out/'FILE_INVENTORY.tsv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['path','bytes','sha256'],delimiter='\t');w.writeheader();w.writerows(inventory)
    write_json(checkpoint,cached)
    write_json(out/'MODULE_INDEX.json',modules); write_json(out/'LIBRARY_INDEX.json',libraries)
    write_json(out/'CONFIG_HDR_REFERENCES.json',configs);write_json(out/'DOLBY_PAYLOAD_STATISTICS.json',payloads)
    exporters=defaultdict(list)
    for m in modules:
        for symbol in m['exports']: exporters[symbol].append(m['path'])
    edges=[]
    for m in modules:
        for symbol in m['imports']:
            if HDR.search(symbol): edges.append(dict(consumer=m['path'],symbol=symbol,providers=exporters[symbol],
                kind='undefined_symbol_dependency; not proof of runtime call'))
    write_json(out/'HDR_SYMBOL_DEPENDENCIES.json',edges)
    result=dict(label=label,files=len(inventory),modules=len(modules),libraries=len(libraries),
        payloads=len(payloads),vermagic=sorted({v for m in modules for v in m['modinfo'].get('vermagic',[])}))
    write_json(out/'SUMMARY.json',result)
    print(json.dumps(result),flush=True)
    return result


def compare(output):
    reports={'TCL_V613':output/'reports','8054_1.0.0':output/'comparison'/'8054_1.0.0','8054_1.0.2':output/'comparison'/'8054_1.0.2'}
    allmods={label:json.loads((root/'MODULE_INDEX.json').read_text()) for label,root in reports.items()}
    byname={label:{Path(m['path']).name:m for m in mods} for label,mods in allmods.items()}
    changes=[]
    for name in sorted(set(byname['8054_1.0.0'])|set(byname['8054_1.0.2'])):
        a=byname['8054_1.0.0'].get(name);b=byname['8054_1.0.2'].get(name)
        if not a or not b or a['sha256']!=b['sha256']:
            changes.append(dict(name=name,v100_sha256=a['sha256'] if a else None,v102_sha256=b['sha256'] if b else None))
    write_json(output/'comparison'/'8054_MODULE_CHANGES.json',changes)
    matrix=[]; abi=[]
    names=set().union(*(set(d) for d in byname.values()))
    for name in sorted(names):
        t=byname['TCL_V613'].get(name); a=byname['8054_1.0.0'].get(name);b=byname['8054_1.0.2'].get(name)
        status='UNKNOWN'; reason='No full API/hardware validation'
        if t and not a and not b: status='MISSING_IN_8054';reason='Absent from both fully inventoried vendor module trees; other partition coverage documented separately'
        elif not t: status='MISSING_IN_TCL';reason='Absent from extracted donor vendor/vendor_dlkm trees'
        elif a and t['sha256']==a['sha256']: status='IDENTICAL';reason='Full file SHA256 equal'
        elif a and (t['bits']!=a['bits'] or t['machine']!=a['machine'] or any(s in a['modversions'] and a['modversions'][s]!=crc for s,crc in t['modversions'].items())):
            status='ABI_INCOMPATIBLE';reason='ELF architecture or compared MODVERSIONS CRC mismatch; see DONOR_ABI.json'
        elif a and t['modinfo'].get('vermagic')!=a['modinfo'].get('vermagic'):
            status='PATCH_REQUIRED';reason='Different vermagic; insufficient CRC evidence for compatibility. Release text alone is not a full ABI check.'
        matrix.append(dict(component=name,tcl_path=t['path'] if t else '',v100_path=a['path'] if a else '',v102_path=b['path'] if b else '',status=status,reason=reason))
        if t and (HDR.search(name) or name in ('kdrv_alg.ko','kdrv_xc.ko','mik.ko')):
            for label in ('8054_1.0.0','8054_1.0.2'):
                providers={s:m for m in allmods[label] for s in m['exports']}
                expected={s:crc for m in allmods[label] for s,crc in m['modversions'].items()}
                for m in allmods[label]: expected.update(m['export_crcs'])
                mismatch=[dict(symbol=s,donor=crc,target=expected[s]) for s,crc in t['modversions'].items() if s in expected and crc!=expected[s]]
                unknown=[s for s in t['imports'] if s not in providers]
                abi.append(dict(module=t['path'],target=label,donor_vermagic=t['modinfo'].get('vermagic'),
                    same_name_target_vermagic=byname[label].get(name,{}).get('modinfo',{}).get('vermagic'),
                    crc_compared=sum(s in expected for s in t['modversions']),crc_mismatches=mismatch,
                    unresolved_in_target_vendor_modules=unknown,
                    note='Unresolved may be built-in kernel symbols, not proven missing. Target CRC map includes required CRCs as corroboration, not complete vmlinux exports.'))
    with (output/'COMPONENT_COMPATIBILITY_MATRIX.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(matrix[0]));w.writeheader();w.writerows(matrix)
    write_json(output/'comparison'/'DONOR_ABI.json',abi)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--python-deps',type=Path);ap.add_argument('--compare',action='store_true')
    args=ap.parse_args()
    if args.python_deps: sys.path.insert(0,str(args.python_deps.resolve()))
    root=args.root.resolve()
    analyze(root,'TCL_V613',root/'reports')
    if args.compare:
        for label in ('8054_1.0.0','8054_1.0.2'):
            analyze(root/'baselines'/label,label,root/'comparison'/label)
        compare(root)


if __name__=='__main__': main()
