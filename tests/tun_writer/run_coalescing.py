"""Deterministic production writer interleavings; Linux, no VPN/privileges."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path

def main():
    p=argparse.ArgumentParser();p.add_argument('--cc-json',required=True);p.add_argument('--ubsan',action='store_true');p.add_argument('--profile',action='store_true');a=p.parse_args()
    if sys.platform!='linux':p.error('Linux required; no VM/VPN/remote work')
    cc=json.loads(a.cc_json)
    if not isinstance(cc,list) or not cc or not all(isinstance(x,str) and x for x in cc):p.error('compiler argv required')
    root=Path(__file__).resolve().parents[2]
    flags=['-std=c11','-O1','-Wall','-Wextra','-Werror','-pthread','-I'+str(root/'include'),'-DNC_TUN_WRITER_COALESCING=1']
    if a.ubsan:flags+=['-fsanitize=undefined','-fno-sanitize-recover=all']
    if a.profile:flags+=['-DNC_PIPELINE_PROFILE']
    with tempfile.TemporaryDirectory(prefix='nc31-coalescing-') as d:
        exe=Path(d)/'coalescing'
        subprocess.run([*cc,*flags,str(root/'tests/tun_writer/test_coalescing.c'),str(root/'src/linux/pipeline_profile.c'),'-o',str(exe)],check=True,timeout=60)
        subprocess.run([str(exe)],check=True,timeout=25)
if __name__=='__main__':main()
