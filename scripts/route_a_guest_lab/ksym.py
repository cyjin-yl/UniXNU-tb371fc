# ksym.py dis NAME N | addr VA... : symbols of the collection (all members)
import sys,struct,bisect,pickle,os
P=os.environ.get('KC',__import__('os').environ['LAB']+'/work/coll3/kernelcache.macos.plain.macho')
d=open(P,'rb').read()
def load():
    r=[];o=32
    hs=[0]
    for i in range(struct.unpack_from('<I',d,16)[0]):
        c,s=struct.unpack_from('<2I',d,o)
        if c==0x80000035: hs.append(struct.unpack_from('<Q',d,o+16)[0])
        o+=s
    for h in hs:
        o=h+32
        for i in range(struct.unpack_from('<I',d,h+16)[0]):
            c,s=struct.unpack_from('<2I',d,o)
            if c==2:
                so,n,st,_=struct.unpack_from('<4I',d,o+8)
                for k in range(n):
                    x,t,_,_,v=struct.unpack_from('<IBBHQ',d,so+16*k)
                    if t&0xe==0xe and not t&0xe0: e=d.index(b'\0',st+x); r.append((v,d[st+x:e].decode('latin1')))
            o+=s
    return sorted(set(r))
c=P+'.syms'
S=pickle.load(open(c,'rb')) if os.path.exists(c) and os.path.getmtime(c)>os.path.getmtime(P) else load()
pickle.dump(S,open(c,'wb'))
A=[a for a,_ in S]
def name(v):
    i=bisect.bisect_right(A,v)-1
    return f'{S[i][1]}+{v-A[i]:#x}' if i>=0 and v-A[i]<0x20000 else hex(v)
if sys.argv[1]=='addr':
    for a in sys.argv[2:]: print(a,name(int(a,16)))
elif sys.argv[1]=='find': print([(hex(a),n) for a,n in S if sys.argv[2] in n][:40])
else:
    import re,subprocess
    a=[v for v,n in S if n==sys.argv[2]][0]
    t=subprocess.run([sys.executable,'kdis.py',hex(a),sys.argv[3]],capture_output=True,text=True).stdout
    for l in t.splitlines():
        m=re.search(r'\b(bl|b) #(0x[0-9a-f]+)',l)
        print(l,name(int(m[2],16)) if m else '')
