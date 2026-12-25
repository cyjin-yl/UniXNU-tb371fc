import sys,re,json,glob,os; sys.path.insert(0,'../../unixnu/scripts/route_a_tb371fc_hw_loader')
import trim_dyld_cache as t
from make_launchd_root import thin
c=t.Cache('../dscsnap/final'); p=json.load(open('plan.json')); keep=set(p['images'])
W=[x for x in open('images.txt').read().split() if 'Translation' in x or 'MediaAnalysis' in x]
O='../../ext/overlay/System/Library/'
B=[f for pat in ('Frameworks/Security.framework/Versions/A/MachServices/**/MacOS/*','CoreServices/loginwindow.app/**/MacOS/*','CoreServices/SecurityAgentPlugins/**/MacOS/*') for f in glob.glob(O+pat,recursive=True) if os.path.isfile(f)]
L=set()
for f in B:
    d=thin(open(f,'rb').read())
    if d[:4]!=b'\xcf\xfa\xed\xfe': continue
    L|={n for n,u in t.dependencies(t.commands(d)) if not u&t.DELAYED}
run,_=c.closure(L,False,W); print(len(B),'programs',len(run),'images')
def soft(i):
    f=set()
    for n,a,s,_,_ in c.segments(i):
        if n=='__TEXT':
            name,at=c.locate(a)
            for m in re.findall(rb'/(?:System/|usr/lib/)[!-~ ]*',c.files[name][at:at+s]):
                r=c.resolve(m.decode())
                if r and r not in keep: f.add(r)
    return f
def sz(I): return sum(s for i in I for n,a,s,_,_ in c.segments(i) if n!='__LINKEDIT')>>20
who={}
for i in sorted(run&keep):
    for r in soft(i): who.setdefault(r,[]).append(i.split('/')[-1])
for r,w in sorted(who.items(),key=lambda x:x[0].split('/')[-1]):
    k,_=c.closure([r],False,W); n=k-keep; print(r.split('/')[-1],len(n),sz(n),'MB <-',' '.join(w[:5]))
