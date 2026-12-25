# make_launchd_root.py with a cache of the lowered programs (same bytes in, same bytes out)
import sys,os,hashlib,json
sys.path.insert(0,__import__('os').environ['LAB']+'/unixnu/scripts/route_a_tb371fc_hw_loader')
import make_launchd_root as m
C=__import__('os').environ['LAB']+'/work/lowered'; os.makedirs(C,exist_ok=True)
real=m.lower
def lower(sosetta,kernel,data,work):
    k=C+'/'+hashlib.sha256(m.thin(data)).hexdigest()
    if not os.path.exists(k+'.json'):
        p,a,b=real(sosetta,kernel,data,work); open(k,'wb').write(p); json.dump([a,b],open(k+'.json','w'))
    a,b=json.load(open(k+'.json')); return open(k,'rb').read(),a,b
if os.environ.get('RCSERVER'): m.RAM_ROOT_SCRIPTS['/private/etc/rc.server']=os.environ['RCSERVER']
m.lower=lower; m.main()
