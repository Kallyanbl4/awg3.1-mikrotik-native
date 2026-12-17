"""Linux production-writer runtime resume correctness, no VPN/remote/privileges."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path

def main():
    p=argparse.ArgumentParser();p.add_argument('--cc-json',required=True)
    p.add_argument('--ubsan',action='store_true');p.add_argument('--profile',action='store_true');a=p.parse_args()
    if sys.platform!='linux':p.error('Linux required; no VM/VPN/remote work')
    cc=json.loads(a.cc_json)
    if not isinstance(cc,list) or not cc or not all(isinstance(x,str) and x for x in cc):p.error('compiler argv required')
    root=Path(__file__).resolve().parents[2]
    flags=['-std=c11','-O1','-Wall','-Wextra','-Werror','-pthread','-I'+str(root/'include')]
    if a.ubsan:flags+=['-fsanitize=undefined','-fno-sanitize-recover=all']
    if a.profile:flags+=['-DNC_PIPELINE_PROFILE']
    worker=str(root/'src/linux/tun_writer.c')
    profile=str(root/'src/linux/pipeline_profile.c')
    with tempfile.TemporaryDirectory(prefix='nc31-resume-') as d:
        exe=Path(d)/'resume'
        subprocess.run([*cc,*flags,str(root/'tests/tun_writer/test_resume.c'),profile,
                        '-o',str(exe)],check=True,timeout=60)
        subprocess.run([str(exe)],check=True,timeout=30)
        # Configuration errors now come from the public runtime setter. Both
        # binaries use the production writer, including coalescing validation.
        for coalescing in (0,1):
            exe=Path(d)/f'configuration-{coalescing}'
            subprocess.run([*cc,*flags,f'-DNC_TUN_WRITER_COALESCING={coalescing}',
                            str(root/'tests/tun_writer/test_resume_config.c'),worker,profile,
                            '-o',str(exe)],check=True,timeout=60)
            subprocess.run([str(exe)],check=True,timeout=10)
if __name__=='__main__':main()
