# dis.py SYMBOL|ADDR [N] [LIB] : disassemble from the cut original cache with names
import sys,pickle,bisect,re; sys.path[:0]=['dsc','../pydeps']
import dsc,capstone
S,T=pickle.load(open('dsc/syms.pkl','rb')); c=dsc.C()
def nm(u):
    i=bisect.bisect(S,(u,'~'))-1; k=bisect.bisect(T,(u,1<<62,''))-1
    lib=T[k][2] if k>=0 and u<T[k][1] else ''
    return '%s`%s+%x'%(lib,S[i][1],u-S[i][0]) if u-S[i][0]<0x20000 else hex(u)
q=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 60; lib=sys.argv[3] if len(sys.argv)>3 else ''
if q.startswith('0x'): A=[int(q,16)]
else: A=[a for a,s in S if s==q and lib in nm(a)]
if not A: print([ (hex(a),s,nm(a)) for a,s in S if q in s and lib in nm(a)][:40]); sys.exit()
def string(a):
    try:
        b=c.rd(a,90)
        s=b.split(b'\0')[0]
        if len(s)>2 and all(32<=x<127 for x in s): return ' "%s"'%s.decode()
    except Exception: pass
    return ''
m=capstone.Cs(capstone.CS_ARCH_ARM64,0); m.skipdata=True
a=A[0]; print(nm(a),hex(a)); pg={}
for i in m.disasm(c.rd(a,4*n),a):
    t=''
    x=re.findall(r'#(0x[0-9a-f]+)',i.op_str)
    if i.mnemonic in('b','bl','cbz','cbnz','tbz','tbnz') or i.mnemonic.startswith('b.'): t=nm(int(x[-1],16)) if x and int(x[-1],16)>1<<32 else ''
    elif i.mnemonic=='adrp': pg[i.op_str.split(',')[0]]=int(x[0],16)
    elif i.mnemonic in('add','ldr','ldrsw','ldrb','adr') :
        r=re.search(r'(x\d+)(?:, #(0x[0-9a-f]+|\d+))\]?$',i.op_str)
        if r and r[1] in pg: v=pg[r[1]]+int(r[2],0); t=hex(v)+' '+nm(v)+string(v)
    print('%x: %-8s %s%s'%(i.address,i.mnemonic,i.op_str,'   ; '+t if t else ''))
