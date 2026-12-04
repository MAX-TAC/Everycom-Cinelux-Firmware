"""Static Android boot/vendor_boot, ramdisk and DTBO inspection, no device access."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import ctypes
import zlib
from prepare_ota import sha, write_json


def uncompress(data):
    if data.startswith(b'\x1f\x8b'): return zlib.decompressobj(31).decompress(data)
    if data.startswith(b'\x04\x22\x4d\x18'):
        import lz4.frame
        return lz4.frame.decompress(data)
    if data.startswith(b'\x02\x21\x4c\x18'):
        try:
            import lz4.block
            decompress_block=lambda chunk:lz4.block.decompress(chunk,uncompressed_size=8*1024*1024)
        except ImportError:
            library=ctypes.CDLL(str(Path(sys.executable).parent/'lz4.dll'))
            library.LZ4_decompress_safe.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int]
            library.LZ4_decompress_safe.restype=ctypes.c_int
            def decompress_block(chunk):
                dest=ctypes.create_string_buffer(8*1024*1024)
                length=library.LZ4_decompress_safe(chunk,dest,len(chunk),len(dest))
                if length<0:raise ValueError('Invalid LZ4 legacy block')
                return dest.raw[:length]
        pos=4; chunks=[]
        while pos+4<=len(data):
            n=struct.unpack_from('<I',data,pos)[0];pos+=4
            if not n or n>8*1024*1024 or pos+n>len(data): break
            chunks.append(decompress_block(data[pos:pos+n]));pos+=n
        return b''.join(chunks)
    return data


def cpio(data,dest):
    pos=0; records=[]
    while pos+110<=len(data):
        if data[pos:pos+6] not in (b'070701',b'070702'): break
        fields=[int(data[pos+6+i*8:pos+14+i*8],16) for i in range(13)]
        ino,mode,uid,gid,nlink,mtime,size,devmajor,devminor,rdevmajor,rdevminor,namesize,check=fields
        path=data[pos+110:pos+110+namesize-1].decode('utf-8',errors='strict')
        pos=(pos+110+namesize+3)&~3; content=data[pos:pos+size];pos=(pos+size+3)&~3
        if path=='TRAILER!!!': break
        p=PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts: raise ValueError('Unsafe ramdisk path')
        record=dict(path=path,mode=oct(mode),uid=uid,gid=gid,size=size,sha256=hashlib.sha256(content).hexdigest())
        if mode&0o170000==0o120000: record['link_target']=content.decode(errors='replace')
        elif mode&0o170000==0o100000:
            target=dest/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(content)
        records.append(record)
    return records


def fdt(data):
    if data[:4]!=b'\xd0\x0d\xfe\xed': return None
    _,total,off_struct,off_strings,off_reserve,version,last,bootcpu,strings_size,struct_size=struct.unpack_from('>10I',data)
    strings=data[off_strings:off_strings+strings_size];pos=off_struct;stack=[];records=[]
    while pos<off_struct+struct_size:
        token=struct.unpack_from('>I',data,pos)[0];pos+=4
        if token==1:
            end=data.index(0,pos);stack.append(data[pos:end].decode(errors='replace'));pos=(end+4)&~3
        elif token==2: stack.pop()
        elif token==3:
            length,nameoff=struct.unpack_from('>II',data,pos);pos+=8
            name=strings[nameoff:strings.index(0,nameoff)].decode();value=data[pos:pos+length];pos=(pos+length+3)&~3
            node='/'.join(stack) or '/'
            if name in ('compatible','model','cpu-type','chip-id','chip-revision','soc-id','status') or re.search(r'dolby|dovi|hdr|efuse|otp|pqu|pq-|dv-|xc-',node+'/'+name,re.I):
                printable=all(b==0 or 32<=b<127 for b in value)
                records.append(dict(node=node,property=name,value_strings=value.rstrip(b'\0').decode().split('\0') if printable else None,
                    value_hex=value.hex() if len(value)<=256 else None,bytes=len(value)))
        elif token==4: continue
        elif token==9: break
        else: raise ValueError(f'Unexpected FDT token {token}')
    return dict(total_bytes=total,version=version,properties=records)


def device_tree_container(data):
    if data[:4]==b'\xd0\x0d\xfe\xed':return fdt(data)
    if data[:4]==b'\xd7\xb7\xab\x1e':
        _,total,header,entry_size,count,entry_offset,page,version=struct.unpack_from('>8I',data)
        result=[]
        for i in range(count):
            size,offset,ident,revision,*custom=struct.unpack_from('>8I',data,entry_offset+i*entry_size)
            result.append(dict(index=i,id=ident,revision=revision,dt=fdt(data[offset:offset+size])))
        return dict(container='Android DT table',entries=result)
    return None


def inspect(source,out):
    report=out/'reports'/'boot';report.mkdir(parents=True,exist_ok=True)
    results={}
    for kind in ('boot','vendor_boot'):
        image=source/(kind+'.img');data=image.read_bytes()
        record=dict(file=image.name,bytes=len(data),sha256=sha(image)); dest=out/'extracted'/kind
        if kind=='boot':
            version=struct.unpack_from('<I',data,40)[0];record['header_version']=version
            if version not in (3,4): raise ValueError(f'Unsupported boot header: {version}')
            kernel_size,ramdisk_size=struct.unpack_from('<II',data,8)
            record.update(kernel_size=kernel_size,ramdisk_size=ramdisk_size)
            kernel=uncompress(data[4096:4096+kernel_size])
            record['linux_banners']=[m.group().decode(errors='replace') for m in re.finditer(rb'Linux version [\x20-\x7e]+',kernel)]
            a=kernel.find(b'IKCFG_ST'); b=kernel.find(b'IKCFG_ED',a+8)
            if a>=0 and b>a:
                config=gzip.decompress(kernel[a+8:b]).decode()
                (report/'kernel.config').write_text(config,encoding='utf-8')
                record['kernel_config_sha256']=hashlib.sha256(config.encode()).hexdigest()
                record['config_relevant']=[line for line in config.splitlines() if re.search(r'MODVERSIONS|MODULE_SIG|CFI|LTO|ARM64|ARCH_MEDIATEK|MTK|DOLBY|HDR',line)]
            ramstart=(4096+kernel_size+4095)&~4095
            ramdisk=data[ramstart:ramstart+ramdisk_size]
        else:
            version,page=struct.unpack_from('<II',data,8);record.update(header_version=version,page_size=page)
            ramdisk_size=struct.unpack_from('<I',data,24)[0]
            header_size,dtb_size=struct.unpack_from('<II',data,2096)
            ramstart=(header_size+page-1)//page*page;ramdisk=data[ramstart:ramstart+ramdisk_size]
            dtbstart=(ramstart+ramdisk_size+page-1)//page*page
            record.update(ramdisk_size=ramdisk_size,dtb_size=dtb_size,dtb=device_tree_container(data[dtbstart:dtbstart+dtb_size]))
            if version==4:
                table_size,entry_count,entry_size,bootconfig_size=struct.unpack_from('<4I',data,2112)
                tablestart=(dtbstart+dtb_size+page-1)//page*page
                entries=[]
                for i in range(entry_count):
                    size,offset,typ=struct.unpack_from('<III',data,tablestart+i*entry_size)
                    name=data[tablestart+i*entry_size+12:tablestart+i*entry_size+44].split(b'\0')[0].decode(errors='replace')
                    records=cpio(uncompress(ramdisk[offset:offset+size]),dest/(name or str(i)))
                    entries.append(dict(name=name,size=size,type=typ,records=records))
                record['vendor_ramdisks']=entries
        if ramdisk and not record.get('vendor_ramdisks'):
            decoded=uncompress(ramdisk)
            record['ramdisk_records']=cpio(decoded,dest)
            if not record['ramdisk_records']:record['ramdisk_format_unrecognized']=decoded[:16].hex()
        write_json(report/(kind+'.json'),record);results[kind]=record
    data=(source/'dtbo.img').read_bytes()
    if data[:4]!=b'\xd7\xb7\xab\x1e':raise ValueError('Not Android DTBO table')
    magic,total,header,entry_size,count,entry_offset,page,version=struct.unpack_from('>8I',data)
    entries=[]
    for i in range(count):
        size,offset,ident,revision,*custom=struct.unpack_from('>8I',data,entry_offset+i*entry_size)
        blob=data[offset:offset+size]
        entries.append(dict(index=i,size=size,id=ident,revision=revision,custom=custom,
            sha256=hashlib.sha256(blob).hexdigest(),dt=fdt(blob)))
    write_json(report/'dtbo.json',dict(total_bytes=total,version=version,entries=entries,selection='Donor runtime overlay selection unknown'))
    print(json.dumps({k:{x:y for x,y in v.items() if x not in ('dtb','ramdisk_records','vendor_ramdisks','config_relevant')} for k,v in results.items()}),flush=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--source',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True);ap.add_argument('--python-deps',type=Path)
    args=ap.parse_args()
    if args.python_deps:sys.path.insert(0,str(args.python_deps.resolve()))
    inspect(args.source.resolve(),args.output.resolve())


if __name__=='__main__':main()
