# snap.py: resume a saved guest, type one command, stop at a fault of the GPU model or after SECONDS
# snap.py DIR QEMU SECONDS COMMAND [until]
import sys,os,json,socket,subprocess,time,re,threading
d,qemu,secs,cmd=sys.argv[1],sys.argv[2],float(sys.argv[3]),sys.argv[4]; until=sys.argv[5] if len(sys.argv)>5 else '\x00'
a=open(d+'/cmdline').read().split('\0')[:-1]; o='/dev/shm/snaprun'; os.makedirs(o,exist_ok=True)
for f in os.listdir(o): os.unlink(o+'/'+f)
a[0]=qemu
a[a.index('-serial')+1]='unix:%s/s,server=on,wait=off'%o
a[a.index('-monitor')+1]='unix:%s/m,server=on,wait=off'%o
a[a.index('-D')+1]=o+'/exc.log'; a[a.index('-kernel')+1]=d+'/head'
a+=['-incoming','defer']
p=subprocess.Popen(a,stdout=open(o+'/out','w'),stderr=subprocess.STDOUT); open(o+'/pid','w').write(str(p.pid))
def conn(n):
    for _ in range(100):
        try: s=socket.socket(socket.AF_UNIX); s.connect(o+'/'+n); return s
        except OSError: time.sleep(.1)
    raise SystemExit('no '+n+open(o+'/out').read())
s,m=conn('s'),conn('m'); text=bytearray(); mt=bytearray()
def rd(k,b):
    while True:
        try: x=k.recv(65536)
        except OSError: return
        if not x: return
        b+=x
for k,b in((s,text),(m,mt)): threading.Thread(target=rd,args=(k,b),daemon=True).start()
t=time.time(); m.sendall(b'migrate_incoming "exec:zstd -dc %s/state.zst"\n'%d.encode())
while time.time()-t<120:
    m.sendall(b'info status\n'); time.sleep(.3)
    if b'VM status: running' in mt or b'VM status: paused' in mt and b'inmigrate' not in mt.split(b'VM status')[-1]: break
    open(o+'/mon','wb').write(mt)
    if p.poll() is not None: raise SystemExit('died: '+open(o+'/out').read()[-1500:])
m.sendall((b'gdbserver tcp:127.0.0.1:23123\n' if os.environ.get('GDB') else b'')+b'cont\n'); print('restored in %.1fs'%(time.time()-t)); t=time.time()
time.sleep(.5)
for c in ((cmd+'\n') if cmd else '').encode(): s.sendall(bytes([c])); time.sleep(.004)
def exc():
    try: return open(o+'/exc.log').read()
    except OSError: return ''
while time.time()-t<secs and p.poll() is None and 'adreno' not in exc() and until.encode() not in text:
    time.sleep(.2); open(o+'/serial.log','wb').write(bytes(text))
    for w,c in(('shot','screendump %s/now.ppm\n'%o),('type',None)):
        if os.path.exists(o+'/'+w):
            c=c or open(o+'/'+w).read(); os.remove(o+'/'+w)
            if w=='shot': m.sendall(c.encode())
            else:
                for ch in c.encode(): s.sendall(bytes([ch])); time.sleep(.004)
time.sleep(.5); print('ran %.0fs'%(time.time()-t)); open(o+'/serial.log','wb').write(bytes(text))
print(re.sub(r'(?m)^TB GPU: (LIVE|FAULTS|UCHE|SUBT).*\n','',text.decode(errors='replace'))[-int(os.environ.get('TAIL','3000')):]); print(exc()[-1500:])
sv=os.environ.get('SAVE')
if sv:
    m.sendall(b'stop\nmigrate -d "exec:zstd -T2 -1 -q -f -o %s.tmp"\n'%sv.encode()); time.sleep(3)
    while not subprocess.run(['pgrep','-x','zstd'],stdout=subprocess.DEVNULL).returncode: time.sleep(1)
    print('saved',os.path.getsize(sv+'.tmp'))
m.sendall(b'screendump %s/panel.ppm\n'%o.encode()); time.sleep(2); p.kill()
