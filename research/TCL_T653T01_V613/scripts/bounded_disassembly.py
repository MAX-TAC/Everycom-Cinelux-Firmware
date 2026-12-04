"""Bounded ARM/AArch64 disassembly with ELF relocation and literal annotations.

Static only. Relocation references and direct calls are distinguished. ET_REL
addresses are section-relative, never interpreted as runtime addresses.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from elf_static import ELF
from prepare_ota import write_json


def disassemble(path,selector):
    import capstone
    from capstone.arm import ARM_OP_REG,ARM_OP_IMM,ARM_OP_MEM,ARM_REG_PC,ARM_REG_IP
    data=path.read_bytes();elf=ELF(data);symbols=elf.symbols()
    functions=[s for s in symbols if s['defined'] and s['type']==2 and s['size'] and 0<s['section']<len(elf.sections)]
    by_section={}
    for s in symbols:
        if s['defined'] and s['name'] and s['type'] in (1,2):
            by_section.setdefault((s['section'],s['value']),[]).append(s['name'])
    rels=list(elf.relocations());section_cache={}
    for r in rels:
        if not r['target'] and r['addend'] is not None:
            names=by_section.get((r['target_section'],r['target_value']+r['addend']))
            if names:r['resolved_target']=names[0]
        if 0<r['target_section']<len(elf.sections) and r['addend'] is not None:
            sec=elf.sections[r['target_section']]
            if sec['name'].startswith('.rodata'):
                if sec['index'] not in section_cache:section_cache[sec['index']]=elf.section_data(sec['index'])
                raw=section_cache[sec['index']];pos=r['target_value']+r['addend']
                literal=ELF.string(raw,pos)
                if 3<=len(literal)<400 and all(32<=ord(c)<127 or c in '\r\n\t' for c in literal):r['literal_string']=literal
    by_at={(r['section_index'],r['address']):r for r in rels}
    names={s['value']&~1 if elf.machine==40 else s['value']:s['name'] for s in functions}
    def at_address(address,size):
        for sec in elf.sections:
            if sec['type']!=8 and sec['address']<=address and address+size<=sec['address']+sec['size']:
                off=sec['offset']+address-sec['address'];return data[off:off+size]
        return b''
    if elf.machine==40 and elf.type!=1:
        # Use the actual .rel.plt table, not a guessed PLT entry width.
        got={}
        for sec in elf.sections:
            if sec['type']!=9 or '.plt' not in sec['name']:continue
            table=elf.table(sec['link'])
            for pos in range(sec['offset'],sec['offset']+sec['size'],sec['entsize']):
                address,info=struct.unpack_from('<II',data,pos);got[address]=table[info>>8]['name']
        plt=elf.section('.plt')
        if plt:
            md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM);md.detail=True;ip=None;start=None
            for ins in md.disasm(elf.section_data(plt['index']),plt['address']):
                ops=ins.operands
                if ins.mnemonic=='add' and len(ops) in (3,4) and ops[0].reg==ARM_REG_IP and ops[2].type==ARM_OP_IMM:
                    immediate=ops[2].imm
                    # Capstone may expose ARM modified-immediate rotation as a fourth operand.
                    if len(ops)==4:
                        if ops[3].type!=ARM_OP_IMM:continue
                        shift=ops[3].imm&31
                        immediate=((immediate>>shift)|(immediate<<(32-shift)))&0xffffffff
                    if ops[1].reg==ARM_REG_PC:ip=ins.address+8+immediate;start=ins.address
                    elif ops[1].reg==ARM_REG_IP and ip is not None:ip+=immediate
                elif ins.mnemonic=='ldr' and len(ops)==2 and ops[0].reg==ARM_REG_PC and ops[1].type==ARM_OP_MEM and ops[1].mem.base==ARM_REG_IP and ip is not None:
                    destination=ip+ops[1].mem.disp
                    if destination in got:names[start]=got[destination]+'@plt'
    output=[];seen=set()
    for sym in functions:
        if not selector.search(sym['name']):continue
        if (sym['section'],sym['value'],sym['name']) in seen:continue
        seen.add((sym['section'],sym['value'],sym['name']))
        address,code=elf.function_bytes(sym)
        mode=capstone.CS_MODE_THUMB if elf.machine==40 and sym['value']&1 else capstone.CS_MODE_ARM
        arch=capstone.CS_ARCH_ARM64 if elf.machine==183 else capstone.CS_ARCH_ARM
        if elf.machine not in (40,183):continue
        md=capstone.Cs(arch,mode);md.detail=True;md.skipdata=True;instructions=[];literals={}
        for ins in md.disasm(code,address):
            item=dict(address=hex(ins.address),op=ins.mnemonic,args=ins.op_str)
            if not ins.id:
                item['undecoded_data']=True;instructions.append(item);continue
            rel=by_at.get((sym['section'],ins.address))
            if rel:item['relocation']=rel
            if not rel and ins.mnemonic in ('bl','blx','b','b.w') and ins.op_str.startswith('#'):
                target=int(ins.op_str[1:],0)
                if elf.type==1:
                    candidates=by_section.get((sym['section'],target),[]);name=candidates[0] if candidates else None
                else:name=names.get(target&~1 if elf.machine==40 else target)
                if name:item['direct_target']=name
            if elf.machine==40 and elf.type!=1:
                ops=ins.operands
                if ins.mnemonic.startswith('ldr') and len(ops)==2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM and ops[1].mem.base==ARM_REG_PC:
                    raw=at_address(((ins.address+4)&~3)+ops[1].mem.disp,4)
                    if len(raw)==4:literals[ops[0].reg]=struct.unpack('<I',raw)[0]
                elif ins.mnemonic=='add' and len(ops)==2 and ops[1].type==ARM_OP_REG and ops[1].reg==ARM_REG_PC and ops[0].reg in literals:
                    absolute=(literals[ops[0].reg]+ins.address+4)&0xffffffff
                    item['computed_address']=hex(absolute)
                    raw=at_address(absolute,4)
                    if raw:item['initial_u32']=hex(struct.unpack('<I',raw)[0])
                    raw=at_address(absolute,200);text=raw.split(b'\0')[0]
                    if 3<=len(text)<200 and all(32<=v<127 for v in text):item['literal_string']=text.decode()
            instructions.append(item)
        output.append(dict(name=sym['name'],section=elf.sections[sym['section']]['name'],address=hex(address),
            size=sym['size'],decoded_bytes=sum(i.size for i in md.disasm(code,address)),instructions=instructions))
    return dict(file=path.name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),bits=elf.bits,machine=elf.machine,
        capstone=capstone.__version__,address_basis='section-relative' if elf.type==1 else 'ELF virtual address',functions=output)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--file',type=Path,required=True)
    ap.add_argument('--select',required=True);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--python-deps',type=Path)
    args=ap.parse_args()
    if args.python_deps:sys.path.insert(0,str(args.python_deps.resolve()))
    result=disassemble(args.file,re.compile(args.select))
    write_json(args.output,result)
    print(json.dumps({k:v for k,v in result.items() if k!='functions'}))
    for f in result['functions']:
        print(f['name'],f['address'],f['size'])
        if f['size']<=1000:
            for i in f['instructions']:
                print(i['address'],i['op'],i['args'],json.dumps(i.get('relocation',{})))


if __name__=='__main__':main()
