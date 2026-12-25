# bp.py PORT NHITS ADDR... : print registers and backtrace each time an address is reached (step over, go on)
import socket,sys,struct,subprocess,time
s=socket.create_connection(('127.0.0.1',int(sys.argv[1]))); s.settimeout(60); s.setsockopt(6,1,1)
buf=b''
def recv():
    global buf
    while True:
        i=buf.find(b'$')
        if i>=0:
            j=buf.find(b'#',i)
            if j>=0 and len(buf)>=j+3: r=buf[i+1:j]; buf=buf[j+3:]; s.sendall(b'+'); return r.decode()
        buf+=s.recv(65536)
def send(c): s.sendall(b'$'+c.encode()+b'#%02x'%(sum(c.encode())&255))
def cmd(c): send(c); return recv()
def regs(): 
    g=cmd('g'); return struct.unpack('<33QI',bytes.fromhex(g[:33*16+8]))
def rd(a,n):
    m=cmd('m%x,%x'%(a,n)); return bytes.fromhex(m) if len(m)==2*n else b''
def main():
    B=[int(a,16) for a in sys.argv[3:]]
    print(cmd('?'))
    for b in B: print(cmd('Z1,%x,4'%b),end=' ')
    out=[]
    try:
        for _ in range(int(sys.argv[2])):
            t=cmd('c'); r=regs(); th=t[t.find('thread:')+7:].split(';')[0]
            bt=[r[30]];fp=r[29]
            for k in range(8):
                m=rd(fp,16)
                if len(m)!=16: break
                fp,lr=struct.unpack('<2Q',m); bt.append(lr|0xffffff8000000000)
            out.append((r,bt)); print('HIT %x'%r[32],' '.join('%x'%x for x in r[:8]),'x19-22',' '.join('%x'%x for x in r[19:23]),flush=True)
            a=[ '%x'%(x|0xffffff8000000000) for x in bt]; print(subprocess.run([sys.executable,'ksym.py','addr']+a,capture_output=True,text=True).stdout.replace('\n',' | '),flush=True)
            b=r[32]
            if b in B: cmd('z1,%x,4'%b); cmd('Hc'+th); cmd('s'); cmd('Z1,%x,4'%b)
    except TimeoutError: print('timeout')
    for b in B:
        s.sendall(b'\x03'); 
        break
    try: recv()
    except TimeoutError: pass
    for b in B: cmd('z1,%x,4'%b)
    send('D'); time.sleep(.3)
if __name__=='__main__': main()
