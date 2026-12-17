"""Linux-only standalone TUN writer correctness checks, no VPN effects."""
import argparse,json,os,signal,subprocess,sys,tempfile
from pathlib import Path

def run(argv,timeout):
    p=subprocess.Popen(argv,start_new_session=True)
    try:
        code=p.wait(timeout=timeout)
    except BaseException:
        try: os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        p.wait()
        raise
    if code: raise subprocess.CalledProcessError(code,argv)

def main():
    a=argparse.ArgumentParser();a.add_argument('--cc-json',required=True);a.add_argument('--ubsan',action='store_true');args=a.parse_args()
    if sys.platform!='linux': a.error('Linux is required; tests do not start a VM or VPN')
    cc=json.loads(args.cc_json)
    if not isinstance(cc,list) or not cc or not all(isinstance(v,str) and v for v in cc): a.error('cc-json must be a nonempty argv array')
    root=Path(__file__).resolve().parents[2];tests=root/'tests/tun_writer';worker=root/'src/linux/tun_writer.c'
    flags=['-std=c11','-O1','-Wall','-Wextra','-Werror','-pthread','-I'+str(root/'include')]
    if args.ubsan: flags+=['-fsanitize=undefined','-fno-sanitize-recover=all']
    aliases=['-Dwrite=tw_fault_write','-Dwritev=tw_fault_writev','-Dpthread_create=tw_fault_pthread_create','-Dpthread_join=tw_fault_pthread_join','-Dcalloc=tw_fault_calloc','-Dfree=tw_fault_free']
    with tempfile.TemporaryDirectory(prefix='nc31-tun-writer-') as directory:
        out=Path(directory);native=out/'native';fault=out/'fault';wo=out/'worker.o';to=out/'test.o'
        packet=out/'packet'
        run([*cc,*flags,str(tests/'test_packet.c'),'-o',str(packet)],60)
        run([str(packet)],8)
        stream=out/'packet-stream'
        run([*cc,*flags,str(tests/'test_packet_stream.c'),'-o',str(stream)],60)
        run([sys.executable,'-B',str(tests/'packet_stream.py'),str(stream)],15)
        cache=out/'head-cache'
        run([*cc,*flags,str(tests/'test_head_cache.c'),'-o',str(cache)],60)
        run([str(cache)],8)
        run([*cc,*flags,str(tests/'test_tun_writer_native.c'),str(worker),'-o',str(native)],60)
        for resume in (1,8,32):
            run([str(native),str(resume)],8)
        wave2=out/'wave2'
        run([*cc,*flags,str(tests/'test_wave2.c'),str(worker),'-o',str(wave2)],60)
        run([str(wave2)],15)
        dual=out/'dual'
        run([*cc,*flags,str(tests/'test_dual.c'),'-o',str(dual)],60)
        for resume in (1,8,32):
            run([str(dual),str(resume)],8)
        run([*cc,*flags,*aliases,'-c',str(worker),'-o',str(wo)],60)
        run([*cc,*flags,'-c',str(tests/'test_tun_writer_faults.c'),'-o',str(to)],60)
        run([*cc,*flags,str(wo),str(to),'-o',str(fault)],60)
        run([str(fault)],8)
        reservation=out/'reservation'
        run([*cc,*flags,str(tests/'test_reservation.c'),'-o',str(reservation)],60)
        run([str(reservation)],15)
        # Default and explicit0 must preserve baseline producer notification.
        for defines in ([],['-DNC_TUN_WRITER_COALESCING=0']):
            default=out/('default-kick-'+str(len(defines)))
            run([*cc,*flags,*defines,str(tests/'test_default_kick.c'),'-o',str(default)],60)
            run([str(default)],8)
        # These deterministic production interleavings exercise the waiter
        # protocol, including late arms and the blocked-write override.
        for script in ('run_resume.py','run_coalescing.py'):
            command=[sys.executable,str(tests/script),'--cc-json',args.cc_json]
            if args.ubsan: command+=['--ubsan']
            run(command,60)
    return 0
if __name__=='__main__': raise SystemExit(main())
