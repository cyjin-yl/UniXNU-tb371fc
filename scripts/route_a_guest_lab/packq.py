# pack.py for QEMU only: the file may lie over memory that the tablet reserves
import sys; sys.path.insert(0,__import__('os').environ['LAB']+'/unixnu/scripts/route_a_tb371fc_hw_loader')
import pack; W=pack.load_window
pack.load_window=lambda n,r=0x80000000: (0xc0000000+r,0x280000000)
pack.main()
