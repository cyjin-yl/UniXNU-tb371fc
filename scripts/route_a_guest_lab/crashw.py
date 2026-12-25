# crashw.py PORT SECONDS : watch exception_triage_thread; print each user fault with registers, backtrace and image names
import sys,struct,time; from bp import *
import bp
TRI=0xfffffff00baa7bd8; END=time.time()+int(sys.argv[2])
s.settimeout(int(sys.argv[2])); cmd('?'); cmd('Z1,%x,4'%TRI)
def img(q):
    a=q&~0xfff
    for j in range(0,0x2800000,0x1000):
        if rd(a-j,4)==b'\xcf\xfa\xed\xfe':
            n=struct.unpack_from('<I',rd(a-j,32),20)[0]; h=rd(a-j,min(n+32,0x3000)); o=32; nm='main'
            for _ in range(struct.unpack_from('<I',h,16)[0]):
                if o+8>len(h): break
                c,z=struct.unpack_from('<2I',h,o)
                if c==0xd: nm=h[o+24:o+z].split(b'\0')[0].decode().split('/')[-1]
                o+=z
            return nm,a-j
    return '?',0
known=[]
import pickle,bisect
SY,TX=pickle.load(open('dsc/syms.pkl','rb')); slide=[None]
sys.path.append('dsc'); import dsc
A=dsc.C(); KA=A.addr['/usr/lib/system/libsystem_kernel.dylib']; KT=[A.rd(KA+o,4096) for o in range(0,[x for x in A.segs(KA) if x[0]=='__TEXT'][0][2]&~4095,4096)]
KT=[struct.unpack('<1024I',x) for x in KT]
def findslide(q):
    if slide[0] is None and 0x180000000<=q<0x3c0000000:
        pg=rd(q&~4095,4096)
        if len(pg)==4096:
            w=struct.unpack('<1024I',pg); n,o=max((sum(x==y for x,y in zip(w,z)),i) for i,z in enumerate(KT))
            if n>400: slide[0]=(q&~4095)-KA-4096*o; print('slide %x'%slide[0])
def cname(q):
    findslide(q)
    if slide[0] is None: return None
    u=q-slide[0]; i=bisect.bisect(TX,(u,1<<62,''))-1
    if i<0 or u>=TX[i][1]: return None
    j=bisect.bisect(SY,(u,'~'))-1
    return '%s`%s+%x'%(TX[i][2],SY[j][1] if SY[j][0]>=TX[i][0] else '?',u-max(SY[j][0],TX[i][0]))
def name(q):
    z=cname(q)
    if z: return z
    for n,b,e in known:
        if b<=q<e: return '%s+%x'%(n,q-b)
    n,b=(None,0) if q<0x100000000 or q>>31 and not 0x100000000<=q<0x180000000 else img(q)
    if b:
        known.append((n,b,(q&~0xfff)+0x1000)); return '%s+%x'%(n,q-b)
    return hex(q)
try:
  while True:
    t=cmd('c'); r=regs(); known.clear()
    code=struct.unpack('<%dQ'%max(1,min(r[2],3)),rd(r[1],8*max(1,min(r[2],3))))
    print('EXC',r[0],[hex(c) for c in code],flush=True)
    if r[0]<=10:
      blob=rd(r[3],0xc00); seen=set()
      for i in range(0,len(blob)-7,8):
        p=struct.unpack_from('<Q',blob,i)[0]
        if p>>40!=0xffffff or p in seen or p&7: continue
        seen.add(p); m=rd(p,8+34*8)
        if len(m)!=8+34*8: continue
        x=struct.unpack_from('<34Q',m,8)
        if struct.unpack_from('<I',m)[0]==0x15 and x[31]>>28 and x[31]<1<<40:
            print(' pc',name(x[32]),'lr',name(x[30]),'far? sp %x'%x[31],[hex(q) for q in x[:29]])
            print(' payload',rd(x[2],min(x[3],600)),flush=True)
            ins=rd(x[32]-16,24); print(' code',ins.hex(' ',4)); fp=x[29]; bt=[]
            for k in range(24):
                if not 0x100000000<=fp<0x400000000 or fp&7: break
                m=rd(fp,16)
                if len(m)!=16 or not fp: break
                fp,l=struct.unpack('<2Q',m); bt.append(name(l&0x7fffffffff))
            print(' bt',bt,flush=True)
            if len(bt)<2:
                print(' fp %x x30 %x'%(x[29],x[30])); out=[]
                for o in range(0,0x1800,0x400):
                    m=rd(x[31]+o,0x400)
                    for (q,) in struct.iter_unpack('<Q',m[:len(m)//8*8]):
                        z=cname(q&0x7fffffffff) if 0x180000000<=q&0x7fffffffff<0x3c0000000 else None
                        if z: out.append(z)
                print(' stack',out[:60],flush=True)
            break
    th=t[t.find('thread:')+7:].split(';')[0]; cmd('z1,%x,4'%TRI); cmd('vCont;s:'+th+';c'); cmd('Z1,%x,4'%TRI)
except (TimeoutError,OSError): print('timeout'); s.sendall(b'\x03'); s.settimeout(5); recv()
cmd('z1,%x,4'%TRI); send('D'); time.sleep(.3)
