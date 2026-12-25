import dsc,json,struct,pickle
c=dsc.C(); p=json.load(open('plan.json')); S=[]; T=[]
le=[x for x in c.f if x.endswith('linkedit')][0]; m=c.f[le]
import glob,mmap; o=glob.glob('/dev/shm/dsc/o/26*/System/Library/dyld/*.81.dyldlinkedit'); F=open(o[0] if o else le,'rb'); m=mmap.mmap(F.fileno(),0,access=1)  # the cut cache has no local symbols
for n in p['images']+p['delayed_images']:
    a=c.addr[n]; b=n.split('/')[-1]
    for s in c.segs(a):
        if s[0].startswith('__TEXT'): T.append((s[1],s[1]+s[2],b))
    for k,q in c.cmds(a):
        if k==2:
            so,ns,st,sl=struct.unpack_from('<4I',q,8)
            for i in range(ns):
                x,t,se,d,v=struct.unpack_from('<IBBHQ',m,so+16*i)
                if t&0xe==0xe and v: e=m.find(b'\0',st+x); S.append((v,m[st+x:e].decode('utf8','replace')))
S.sort(); T.sort(); assert len(S)>10000, 'no symbols'
pickle.dump((S,T),open('syms.pkl','wb')); print(len(S),len(T))
