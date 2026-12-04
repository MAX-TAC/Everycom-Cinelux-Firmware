"""Run the static analyzer with network/process audit events denied.

Invoke using Python -I -S -B and a shell without startup profiles. -S disables
site/.pth/sitecustomize hooks. This wrapper never installs or downloads code.
Only already installed local Capstone bindings are added explicitly.
"""
import sys

DENIED=[]


def offline_audit(event,args):
    if event.startswith(('socket.','urllib.','http.client.')) or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn'):
        DENIED.append(event)
        raise PermissionError('Network and child processes are disabled for static analysis: '+event)


sys.addaudithook(offline_audit)
import argparse
import json
from pathlib import Path
import runpy


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--deps',type=Path,required=True)
    ap.add_argument('--script',type=Path,required=True)
    ap.add_argument('--audit-output',type=Path,required=True)
    ap.add_argument('args',nargs=argparse.REMAINDER)
    args=ap.parse_args()
    if not sys.flags.isolated or not sys.flags.no_site:
        raise RuntimeError('Required isolated Python flags -I -S absent')
    script=args.script.resolve();deps=args.deps.resolve()
    sys.path[:0]=[str(script.parent),str(deps)]
    sys.argv=[str(script)]+(args.args[1:] if args.args[:1]==['--'] else args.args)
    result='FAILED'
    try:
        runpy.run_path(str(script),run_name='__main__');result='COMPLETED'
    finally:
        args.audit_output.parent.mkdir(parents=True,exist_ok=True)
        args.audit_output.write_text(json.dumps(dict(status=result,isolated=bool(sys.flags.isolated),
            no_site=bool(sys.flags.no_site),network_and_child_process_events_denied=True,
            denied_events=DENIED,scope='Python audit events; not a claim about OS-level telemetry'),indent=2),encoding='utf-8')


if __name__=='__main__':main()
