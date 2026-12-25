import mmap,struct,glob,os,re
D=os.environ.get('DSC') or glob.glob('/dev/shm/dsc/o/*/System/Library/dyld')[0]
class C:
    def __init__(s,d=D):
        s.d=d; s.f={}; s.maps=[]
        main=s.open('dyld_shared_cache_arm64e'); h=main
        s.subs=['dyld_shared_cache_arm64e']
        o,n=struct.unpack_from('<2I',h,0x188)
        s.subo=(o,n)
        for i in range(n):
            e=h[o+56*i:o+56*i+56]; s.subs.append('dyld_shared_cache_arm64e'+e[24:56].split(b'\0')[0].decode())
        for x in s.subs[1:]:
            s.open(x)
        for x in s.subs:
            m=s.f[x]; mo,mc=struct.unpack_from('<2I',m,0x138)
            for i in range(mc): 
                a,sz,fo,so,ss,fl,mp,ip=struct.unpack_from('<6Q2I',m,mo+56*i); s.maps.append((a,sz,fo,x,so,ss,fl,mp))
        s.maps.sort()
        io,ic=struct.unpack_from('<2I',h,0x1c0)
        s.images=[]
        for i in range(ic):
            a,_,_,p,_=struct.unpack_from('<3Q2I',h,io+32*i); e=h.find(b'\0',p); s.images.append((a,h[p:e].decode()))
        s.addr={n:a for a,n in reversed(s.images)}
    def open(s,x):
        p=s.d+'/'+x
        if os.path.exists(p):
            fd=os.open(p,os.O_RDONLY); s.f[x]=mmap.mmap(fd,0,prot=mmap.PROT_READ); os.close(fd)
        return s.f.get(x)
    def loc(s,a):
        import bisect
        i=bisect.bisect(s.maps,(a,1<<70))-1
        m=s.maps[i]
        if i<0 or a>=m[0]+m[1]: return None
        return m[3],a-m[0]+m[2]
    def rd(s,a,n):
        l=s.loc(a); return s.f[l[0]][l[1]:l[1]+n]
    def cmds(s,a):
        h=s.rd(a,32); n,z=struct.unpack_from('<2I',h,16); b=s.rd(a,32+z); o=32
        for _ in range(n):
            c,q=struct.unpack_from('<2I',b,o); yield c,b[o:o+q]; o+=q
    def deps(s,a):
        for c,b in s.cmds(a):
            if c in(0xc,0x80000018,0x8000001f,0x80000023): 
                p=struct.unpack_from('<I',b,8)[0]; yield b[p:].split(b'\0')[0].decode(),c,struct.unpack_from('<I',b,12)[0]
    def segs(s,a):
        for c,b in s.cmds(a):
            if c==0x19: yield b[8:24].strip(b'\0').decode(),*struct.unpack_from('<4Q',b,24)
    def resolve(s,n):
        if n in s.addr: return n
        m=s.alias().get(n); return m
    _al=None
    def alias(s):
        if s._al is None:
            s._al={}
            for a,n in s.images:
                k=re.sub(r'(\.framework)/Versions/[^/]+',r'\1',n); s._al.setdefault(k,n)
                for c,b in s.cmds(a):
                    if c==0xd: s._al.setdefault(b[struct.unpack_from('<I',b,8)[0]:].split(b'\0')[0].decode(),n)
        return s._al
