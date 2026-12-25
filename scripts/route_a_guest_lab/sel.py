# sel.py ADDR END : calls in a cache function with selector names from the stubs
import sys,struct,pickle,bisect; sys.path[:0]=['dsc','../pydeps']; import dsc,capstone
c=dsc.C(); SY,TX=pickle.load(open('dsc/syms.pkl','rb')); md=capstone.Cs(capstone.CS_ARCH_ARM64,0)
def stub(t):
    r={}
    for i in md.disasm(c.rd(t,24),t):
        o=i.op_str.replace('#','').split(', ')
        if i.mnemonic=='adrp': r[o[0]]=int(o[1],16)
        elif i.mnemonic=='add' and o[1] in r: r[o[0]]=r[o[1]]+int(o[2],16)
        elif i.mnemonic=='ldr' and '[' in i.op_str:
            b=o[1].strip('[]')
            if b in r:
                a=r[b]+(int(o[2].strip(']'),16) if len(o)>2 else 0); r[o[0]]=0x180000000+(struct.unpack('<Q',c.rd(a,8))[0]&0x3ffffffff)
        elif i.mnemonic in('b','br','braa'): 
            if i.mnemonic=='b' and 'x1' not in r: r['t']=int(o[0],16)
            elif 'x16' in r: r['t']=r['x16']
            break
    if 'x1' in r: 
        try: return 'msg '+c.rd(r['x1'],200).split(b'\0')[0].decode()
        except Exception: pass
    return nm(r['t']) if 't' in r else nm(t)
def nm(u):
    j=bisect.bisect(SY,(u,'~'))-1; return SY[j][1]+('+%x'%(u-SY[j][0]) if u!=SY[j][0] else '')
a=int(sys.argv[1],16)
if a not in [x for x,_ in ()]: pass
e=int(sys.argv[2],16) if len(sys.argv)>2 else SY[bisect.bisect(SY,(a,'~'))][0]
for p in range(a,e,4):
    w,=struct.unpack('<I',c.rd(p,4))
    if w>>26 in(0x25,5):
        o=w&0x3ffffff; o-=(o&0x2000000)<<1; t=p+4*o
        if not a<=t<e:
            s=stub(t)
            if 'retain' in s or 'release' in s or 'Autorelease' in s: continue
            print('+%x'%(p-a),s)
