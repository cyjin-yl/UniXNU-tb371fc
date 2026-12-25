# ps.py PORT [PID...] : stop the guest, list blocked threads of the processes with kernel and user backtraces, let it go
import sys,struct,pickle,bisect,subprocess
from bp import *
import crashw_syms as cs
sys.path.append('dsc'); import dsc
want=set(sys.argv[2:]); s.settimeout(30)
u64=lambda a:struct.unpack('<Q',rd(a,8))[0] if a else 0
def phys(on): cmd('Qqemu.PhyMemMode:%d'%on)
K=[]
def ker(l): K.extend(l)
def walk(ttep,va):
    phys(1); t=ttep
    for sh in (30,21,12):
        e=rd(t+8*((va>>sh)&0x1ff),8)
        if len(e)!=8: phys(0); return None
        e=struct.unpack('<Q',e)[0]
        if not e&1: phys(0); return None
        pa=e&0xfffffffff000
        if sh>12 and not e&2: phys(0); return pa&~((1<<sh)-1)|va&((1<<sh)-1)
        t=pa
    phys(0); return t|va&0xfff
def urd(ttep,va,n):
    p=walk(ttep,va)
    if p is None: return b''
    phys(1); r=rd(p,min(n,4096-(va&4095))); phys(0); return r
import os
BP=int(os.environ.get('BP','0'),16); s.settimeout(600); cmd('?'); phys(0)
while BP:
    cmd('Z1,%x,4'%BP); t=cmd('c'); r=regs(); nm0=rd(r[0]+0x5e4,32).split(b'\0')[0].decode('latin1'); print('HIT',rd(r[0]+0x60,4).hex(),nm0,[hex(v) for v in r[:4]],flush=True); cmd('z1,%x,4'%BP)
    if r[1]&0x7f: break
    th=t[t.find('thread:')+7:].split(';')[0]; cmd('vCont;s:'+th+';c')
s.settimeout(30); phys(0); head=[a for a,n in pickle.load(open('coll6/kernelcache.macos.plain.macho.syms','rb')) if n=='_tasks'][0]; q=u64(head); out=[]
while q and q!=head and len(out)<2000:
    task=q
    ro=u64(task+0x568); proc=u64(ro)
    if not proc: q=u64(task+0x58); continue
    pid=struct.unpack('<I',rd(proc+0x60,4))[0]; nm=rd(proc+0x5e4,32).split(b'\0')[0].decode('latin1')
    if nm in want or str(pid) in want or not want:
        mp=u64(task+0x50); pm=u64(mp+0x58); ttep=u64(pm+0x8)
        th=u64(task+0x78); k=0
        while th!=task+0x78 and k<64:
            t=th; k+=1; st=struct.unpack('<I',rd(t+0x280,4))[0]; up=u64(t+0xf8+0x18); ks=u64(t+0xf8+0x58); ev=u64(t+0x20); co=u64(t+0xd8)
            r=[]; kb=rd(ks,0x100) if u64(t+0xe8) and co==0 else b''
            fp=0
            for i in range(0,len(kb)-15,8):
                a,b=struct.unpack_from('<2Q',kb,i)
                if a>>36==0xfffffff and b>>28==0xfffffff0 and a>>12!=b>>12: fp,lr=a,b; r=[lr]; break
            for _ in range(22):
                m=rd(fp,16) if fp else b''
                if len(m)!=16: break
                fp,l=struct.unpack('<2Q',m)
                if not l>>39 or fp==0: break
                r.append(l|0xffffff8000000000)
            us=struct.unpack('<34Q',rd(up+8,272)); ub=[us[32],us[30]]; f=us[29]
            for _ in range(28):
                m=urd(ttep,f,16) if f else b''
                if len(m)!=16: break
                f,l=struct.unpack('<2Q',m); ub.append(l&0x7fffffffff)
            if not cs.SL[0] and 0x180000000<=us[32]<0x3c0000000:
                pg=urd(ttep,us[32]&~4095,4096); best=(0,0)
                if len(pg)==4096:
                    A=dsc.C(); a=A.addr['/usr/lib/system/libsystem_kernel.dylib']; tx=[x for x in A.segs(a) if x[0]=='__TEXT'][0]
                    w=struct.unpack('<1024I',pg)
                    for o in range(0,tx[2]&~4095,4096):
                        z=struct.unpack('<1024I',A.rd(a+o,4096)); best=max(best,(sum(x==y for x,y in zip(w,z)),a+o))
                    if best[0]>400: cs.SL[0]=(us[32]&~4095)-best[1]; print('slide %x'%cs.SL[0],best)
            out.append((pid,nm,t,st,ev,co,r,us,ub)); th=u64(t+0x4d8)
    q=u64(task+0x58)
cmd('?'); send('D'); time.sleep(.3)
import re
ks=sorted({hex(x) for o in out for x in o[6]+[o[5]] if x>>40})
sy={}
if ks:
    for l in subprocess.run([sys.executable,'ksym.py','addr']+ks,capture_output=True,text=True).stdout.splitlines():
        a,b=l.split(' ',1); sy[int(a,16)]=b
for o in out:
    print('PID',o[0],o[1],'thread %x state %x event %x cont %s'%(o[2],o[3],o[4],sy.get(o[5],o[5])))
    if o[6]: print('  K',' '.join(sy.get(x,hex(x)) for x in o[6]))
    print('  U x16=%x x0-3 %s |'%(o[7][16],' '.join('%x'%x for x in o[7][:4])),' '.join(cs.name(x,o[8]) for x in o[8]))
