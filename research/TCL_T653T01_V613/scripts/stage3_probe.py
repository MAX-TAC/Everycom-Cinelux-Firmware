"""Static capability follow-up; no device operations."""
import argparse,json,re,struct
from pathlib import Path
from elf_static import ELF
from bounded_disassembly import disassemble
from prepare_ota import write_json

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--label',default='8054_1.0.0',choices=('8054_1.0.0','8054_1.0.2'));a=ap.parse_args()
    root=a.root.resolve();base=root/'baselines'/a.label/'extracted/vendor';out=root/'reports/stage3'
    if a.label!='8054_1.0.0':out=out/a.label
    jobs={
      'lib/modules/mtk-vcu-vdec.ko':r'^vdec_rm_is_supported_codec$|^get_cap_group$|^vdec_cap_get_group_index$|^vdec_rm_get_caps_framerate$|^v4l2_fourcc_to_ipi_id$|^vdec_rm_get_caps_resolution$|^_VDEC_IPICheckKey$',
      'lib/modules/mik.ko':r'^MI_VDEC_DeInit$|^MI_DISP_GetCaps$|(?i:disp.*hdr|disp.*caps)',
      'lib/hw/hwcomposer.mt5873.so':r'(?i)hdr|dolby|HWComposerOSD.*init',
      'lib/libmi3.so':r'^MI_DISP_GetCaps$|(?i:mi_disp.*caps)',
      'lib/modules/kdrv_xc.ko':r'(?i)ChipCaps|SupportDolby|SupportHDR10',
      'lib/modules/mtk-efuse.ko':r'^mtk_hashkey_check_IP(_2)?$',
      'lib/modules/utpa2k.ko':r'^MApi_XC_GetChipCaps$|^MDrv_XC_GetChipCaps$|^[MK].*XC_HDR_GetCaps$|(?i:XC.*HDR.*Support|XC.*Support.*HDR|XC.*Dolby.*Support|XC.*Support.*Dolby)',
    }
    for file,pattern in jobs.items():
        path=base/file;e=ELF(path.read_bytes());syms=e.symbols()
        print('FILE',file,'BITS',e.bits)
        print('SYMBOLS',json.dumps([dict(name=s['name'],value=hex(s['value']),size=s['size'],defined=s['defined']) for s in syms if re.search(pattern,s['name'])][:100]))
        d=disassemble(path,re.compile(pattern));write_json(out/(path.name+'.probe.json'),d)
        if 'hwcomposer' in file:
            print('STRINGS',json.dumps([m.group().decode('ascii') for m in re.finditer(rb'[\x20-\x7e]{5,}',path.read_bytes()) if re.search(rb'(?i)dolby|hdr10|hdr.cap|hdrsupport|hdr_support|hdrtype|hdr_type',m.group())][:150]))
        if 'mtk-vcu' in file:
            for name in ('video_formats',):
                s=next(s for s in syms if s['name']==name);raw=e.section_data(s['section'])[s['value']:s['value']+s['size']]
                print('TABLE',name,s,[(raw[p:p+4].decode('ascii','replace'),*struct.unpack_from('<II',raw,p+4)) for p in range(0,len(raw),12) if any(raw[p:p+12])])
if __name__=='__main__':main()
