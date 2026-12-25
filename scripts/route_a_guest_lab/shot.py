import os,sys,time
from PIL import Image
o='/dev/shm/snaprun/'; open(o+'shot','w').close(); time.sleep(4)
i=Image.open(o+'now.ppm').crop((0,0,1024,768)); i.save('/tmp/p.png'); print(sorted(i.getcolors(1<<20))[-6:])
