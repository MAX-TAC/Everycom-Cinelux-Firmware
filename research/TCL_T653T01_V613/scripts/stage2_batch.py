"""Disassemble bounded HDR/DV targets in the already extracted original/donor trees."""
import argparse
import json
from pathlib import Path
import re
import sys
from bounded_disassembly import disassemble
from prepare_ota import write_json

TARGETS={
 'lib/modules/mtk_xcalg3pty.ko':r'^init_module$|^DoVi_Init$|^MApi_DV_Init$|^MApi_DV_GetCapabilityInfo$|^DoVi_InitializeAndLoadTargetBin$',
 'lib/modules/kdrv_xc.ko':r'^KDrv_XC_RegisterDVInterface$|^KDrv_XC_DV_Wrapper_(RegisterInterface|GetDolbyCapabilityInfo)$|^KHal_XC_SupportDolbyHDR$|^KHal_XC_SupportHDR10PLus$|^KDrv_XC_Debug_Cfd(Get|Set)Hdr10PlusEnable$',
 'lib/modules/kdrv_alg.ko':r'^KDrv_ALG_RegisterHDR10PLUSInterface$|HDR10PLUS_Wrapper|^init_module$',
 'lib/modules/mik.ko':r'^MI_VDEC_GetDolbyVisionInfo$|^_MI_VDEC_GetDolbyVisionTable$|^_MI_VDEC_QueryCodecMaxLevels$|^MI_VIDEO_GetCaps$|^_MI_VDEC_GetMetaData_HDR10PLUS$|^_MI_VDEC_SetHDR10PLUSInfo$',
 'lib/modules/mtk-vcu-vdec.ko':r'^def_vdec_dv_disable$|^get_caps$|^get_cap_group$|^init_vdec_capability$|^vdec_rm_is_supported_codec$|^vdec_cap_get_group_index$|^vcu_vdec_preset$|^vdec_wrap_check_key$|^_VDEC_CheckKey$|^v4l2_fourcc_to_ipi_id$',
 'lib/modules/mtk-vcodec-dec.ko':r'^vidioc_enum_frameintervals$|^vidioc_vdec_querycap$',
 'lib/libcodec2.MTK.so':r'^InitC2Environment$|^MsVdecGetHWCaps$|Wrapper_MsVdec_Get(DolbyVision|CodecCap)|Wrapper_MsVdec_CheckSupported|MsVdec_CheckSupportDolbyVision|MsVdecCheckSupported|MSVdecConfigDolbyVision|Wrapper_MsVdec_SetHDR10PlusConfig',
 'lib/libmi3.so':r'^mi_video_GetDolbyVisionInfo$|^MI_VIDEO_GetCaps$|^mi_video_GetCaps$',
}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--python-deps',type=Path,required=True);args=ap.parse_args()
    sys.path.insert(0,str(args.python_deps.resolve()));root=args.root.resolve();out=root/'reports/stage2'
    summary=[]
    for label in ('8054_1.0.0','8054_1.0.2'):
        for rel,selector in TARGETS.items():
            path=root/'baselines'/label/'extracted/vendor'/rel
            if not path.exists():raise ValueError(f'Original component missing: {rel}')
            result=disassemble(path,re.compile(selector))
            target=out/label/(path.name+'.json');write_json(target,result)
            summary.append(dict(label=label,file=rel,sha256=result['sha256'],functions=len(result['functions']),report=target.relative_to(root).as_posix()))
            print(json.dumps(summary[-1]),flush=True)
    write_json(out/'DISASSEMBLY_INDEX.json',summary)


if __name__=='__main__':main()
