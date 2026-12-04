"""Locate definitions without interpreting strings as exports."""
import argparse,json,re
from pathlib import Path
from elf_static import ELF
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);a=ap.parse_args()
    base=a.root/'baselines/8054_1.0.0/extracted/vendor/lib/modules'
    for path in base.glob('*.ko'):
        e=ELF(path.read_bytes());selected=[s for s in e.symbols() if s['defined'] and s['type']==2 and re.search(r'^MApi_XC_GetChipCaps$|^MI_DISP_IMPL_XC_GetChipCaps$|^MDrv_XC_GetChipCaps$|^KDrv_XC_GetChipCaps$|^mtk_hashkey_check_IP(_2)?$',s['name'])]
        if selected:print(path.name,json.dumps(selected),flush=True)
if __name__=='__main__':main()
