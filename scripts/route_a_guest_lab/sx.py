# sx.py FILE.tar.zst DIR : extract with holes for zero pages
import tarfile,subprocess,sys,os
p=subprocess.Popen(['zstd','-dc',sys.argv[1]],stdout=subprocess.PIPE); T=tarfile.open(fileobj=p.stdout,mode='r|')
for m in T:
    o=os.path.join(sys.argv[2],m.name)
    if m.isdir(): os.makedirs(o,exist_ok=True); continue
    r=T.extractfile(m)
    with open(o,'wb') as w:
        while b:=r.read(16384):
            if not any(b): w.seek(len(b),1)
            else: w.write(b)
        w.truncate(m.size)
