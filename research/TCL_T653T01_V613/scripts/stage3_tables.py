"""Extract exact IPI/capability mappings and HWC PLT slots from original ELF."""
import argparse,json,struct
from pathlib import Path
from elf_static import ELF
from prepare_ota import write_json

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);a=ap.parse_args();root=a.root.resolve()
    base=root/'baselines/8054_1.0.0/extracted/vendor';e=ELF((base/'lib/modules/mtk-vcu-vdec.ko').read_bytes())
    # These are relocation targets read by get_cap_group at 0x2e930 and 0x2e938.
    rels=list(e.relocations());rs=[r for r in rels if r['section']=='.text' and r['address'] in (0x2e930,0x2e938)]
    assert len(rs)==2 and len({(r['target_section'],r['target_value']+r['addend']) for r in rs})==1
    r=rs[0];table=struct.unpack_from('<22I',e.section_data(r['target_section']),r['target_value']+r['addend'])
    print('IPI_TO_CAP',dict(zip(range(2,24),table)))
    ut=ELF((base/'lib/modules/utpa2k.ko').read_bytes())
    rels=list(ut.relocations());jr=[r for r in rels if r['section']=='.text' and r['address'] in (0x2d8920,0x2d8924)]
    assert len(jr)==2 and len({(r['target_section'],r['target_value']+r['addend']) for r in jr})==1
    j=jr[0];raw=ut.section_data(j['target_section'])[j['target_value']+j['addend']:][:6]
    jumps={str(i+1):hex(0x2d8938+4*v) for i,v in enumerate(raw)}
    print('HDR_TYPE_JUMP_TARGETS',jumps)
    hw=ELF((base/'lib/hw/hwcomposer.mt5873.so').read_bytes())
    def at(address,size):
        sec=next(s for s in hw.sections if s['type']!=8 and s['address']<=address and address+size<=s['address']+s['size'])
        return hw.data[sec['offset']+address-sec['address']:sec['offset']+address-sec['address']+size]
    mappings={hex(addr):list(struct.unpack('<5I',at(addr,20))) for addr in (0x25b68,0x25b7c)}
    print('HWC_MAPS',mappings)
    # PLT on this ELF consists of ARM stubs but uses LDR ip before ADD ip,pc,ip.
    # Resolve using actual instructions, not fixed entry size.
    import capstone
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
    plt=hw.section('.plt')
    targets=(0x61fa0,0x606a0,0x605a0,0x5fc90)
    for addr in targets:print('PLT',hex(addr),[(hex(i.address),i.mnemonic,i.op_str) for i in md.disasm(at(addr,16),addr)])
    entries=[]
    for sec in hw.sections:
        if sec['type']!=9 or '.plt' not in sec['name']:continue
        syms=hw.table(sec['link'])
        for pos in range(sec['offset'],sec['offset']+sec['size'],sec['entsize']):
            address,info=struct.unpack_from('<II',hw.data,pos);entries.append(dict(address=hex(address),name=syms[info>>8]['name']))
    write_json(root/'reports/stage3/STATIC_TABLES.json',dict(ipi_to_cap=dict(zip(range(2,24),table)),hwc_mappings=mappings,hwc_plt_relocations=entries,hdr_type_jump_targets=jumps,utpa2k_sha256=__import__('hashlib').sha256(ut.data).hexdigest()))
if __name__=='__main__':main()
