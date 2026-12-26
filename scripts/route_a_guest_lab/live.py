# live.py: qemu_check.py, plus every line appended to $LIVE is typed on the serial console
import os,sys,threading,time
sys.path.insert(0,__import__('os').environ['LAB']+'/unixnu/scripts/route_a_tb371fc_hw_loader')
import qemu_check as q
class S(q.Serial):
    def run(self):
        def feed():
            p=os.environ['LIVE']; open(p,'w').close(); f=open(p)
            while True:
                l=f.readline()
                if l: self.lines.put(l)
                else: time.sleep(.3)
        threading.Thread(target=feed,daemon=True).start(); super().run()
Popen0=q.subprocess.Popen
def popen(a,*r,**k):
    if '-d' in a: i=a.index('-d'); a=a[:i]+['-d','guest_errors']+a[i+2:]
    p=Popen0(a,*r,**k)
    if '-monitor' in a:
        with open(os.path.join(os.path.dirname(a[a.index('-D')+1]), 'qemu.pid'), 'w') as pidfile:
            print(p.pid, file=pidfile)
        def mon():
            n=os.environ['LIVE']+'.mon'; open(n,'w').close(); f=open(n)
            while True:
                l=f.readline()
                if l: p.stdin.write(l); p.stdin.flush()
                else: time.sleep(.3)
        threading.Thread(target=mon,daemon=True).start()
    return p
q.subprocess.Popen=popen
q.pack.reserved_overlap=lambda a,b: None
q.Serial=S; q.main()
