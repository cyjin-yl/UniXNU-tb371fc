# sy.py SLIDE ADDR... : cache symbol and image of user addresses
import pickle,bisect,sys
SY,TX=pickle.load(open(__import__('os').environ['LAB']+'/work/dsc/syms.pkl','rb')); sl=int(sys.argv[1],16)
for a in sys.argv[2:]:
    u=int(a,16)-sl; i=bisect.bisect(TX,(u,1<<62,''))-1; j=bisect.bisect(SY,(u,'~'))-1
    print(a,hex(u),TX[i][2] if i>=0 and u<TX[i][1] else '?',SY[j][1],hex(u-SY[j][0]))
