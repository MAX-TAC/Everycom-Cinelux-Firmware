"""Bounded follow-up of decoder format initialization and capability queries."""
import argparse
import json
from pathlib import Path
import re
from bounded_disassembly import disassemble
from prepare_ota import write_json


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();base=root/'baselines/8054_1.0.0/extracted/vendor/lib/modules'
    patterns={
      'mtk-vcodec-dec.ko':r'^fops_vcodec_open$|^mtk_vcodec_dec_probe$|^vdec_get_param$|^vdec_if_get_param$|^vcu_dec_query_cap$|^mtk_vcodec_dec_set_default_params$',
      'mtk-vcu-vdec.ko':r'^vdec_rm_get_caps_framerate$|^vdec_wrap_check_key$|^vcu_dec_get_param$|^vcu_vdec_get_param$',
    }
    for file,pattern in patterns.items():
        result=disassemble(base/file,re.compile(pattern));target=root/'reports/stage2'/(file+'.followup.json')
        write_json(target,result)
        print(json.dumps(dict(file=file,functions=[dict(name=f['name'],size=f['size']) for f in result['functions']])),flush=True)


if __name__=='__main__':main()
