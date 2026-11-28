#!/usr/bin/env python3
"""Execute signed-null pointer probes, including a forged-zero PAuth failure."""
from pathlib import Path
import argparse, subprocess, json, sys, os, hashlib, time
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--compiler", type=Path, required=True)
parser.add_argument("--resource-dir", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--qemu", default="qemu-system-aarch64")
parser.add_argument("--linker", default="ld.lld")
parser.add_argument("--timeout", type=float, default=60, help="per-command timeout in seconds (0 < timeout <= 60)")
options = parser.parse_args()
if not 0 < options.timeout <= 60:
 parser.error("--timeout must be greater than zero and at most 60")
cc = options.compiler.resolve()
resource = str(options.resource_dir.resolve())
out = options.out.resolve()
out.mkdir(parents=True, exist_ok=False)
code=r"""
#define A __ptrauth(2,1,0,"authenticates-null-values")
#define P __ptrauth(2,1,0)
struct S {void *A p;};struct T {void *P p;};
__attribute__((noinline)) void put(struct S *s,void *p){s->p=p;}
__attribute__((noinline)) void *get(struct S *s){return s->p;}
__attribute__((noinline)) void cp(struct S *d,struct S*s){*d=*s;}
__attribute__((noinline)) void from_plain(struct S*d,struct T*s){d->p=s->p;}
__attribute__((noinline)) void to_plain(struct T*d,struct S*s){d->p=s->p;}
typedef void *A SignedPointer;
typedef void *P PlainPointer;
__attribute__((noinline)) void same_to_plain(struct S *s){
  PlainPointer *d=(PlainPointer *)&s->p;*d=s->p;
}
__attribute__((noinline)) void same_to_signed(struct S *s){
  PlainPointer *v=(PlainPointer *)&s->p;s->p=*v;
}
__attribute__((noinline)) void *ptrget(SignedPointer *s){return *s;}
static int payload=37;
int test_main(void){
 struct S a,b;struct T p;
 struct S z={0};if(get(&z)!=0)return 9;
 struct S arr[2]={{0},{0}};if(get(&arr[0])!=0 || get(&arr[1])!=0)return 10;
 SignedPointer ptrs[2]={0,0};if(ptrget(&ptrs[0])!=0 || ptrget(&ptrs[1])!=0)return 11;
 put(&a,0);if(get(&a)!=0)return 1;
 unsigned long signed_zero=*(volatile unsigned long *)&a.p;
 if(!signed_zero)return 2;
 cp(&b,&a);if(get(&b)!=0)return 3;
 same_to_plain(&a);if(*(volatile unsigned long *)&a.p!=0)return 12;
 same_to_signed(&a);if(get(&a)!=0)return 13;
 p.p=0;from_plain(&a,&p);if(get(&a)!=0)return 4;
 to_plain(&p,&a);if(p.p!=0)return 5;
 put(&a,&payload);cp(&b,&a);if(get(&b)!=&payload)return 6;
 to_plain(&p,&a);if(p.p!=&payload)return 7;
 from_plain(&b,&p);if(get(&b)!=&payload)return 8;
#if NEGATIVE
 *(volatile unsigned long *)&a.p=0;
 void *r=get(&a);
 if(r==0)return 77;
 return *(volatile int *)r; /* if baseline PAuth poisons, use traps */
#else
 return 0;
#endif
}
"""
startup=r"""
.section .text.boot,"ax"
.global _start
_start:
 adrp x0, stack_top
 add x0,x0,:lo12:stack_top
 mov sp,x0
 adr x0,vectors
 msr vbar_el1,x0
 mov x0,#16
 movk x0,#16,lsl#16
 msr tcr_el1,x0
 msr apdakeylo_el1,xzr
 msr apdakeyhi_el1,xzr
 mrs x0,sctlr_el1
 mov x1,#1
 lsl x1,x1,#31
 orr x0,x0,x1
 mov x1,#1
 lsl x1,x1,#27
 orr x0,x0,x1
 msr sctlr_el1,x0
 isb
 bl test_main
 b finish
.balign 2048
vectors:
 .rept 16
 b unexpected
 .balign 128
 .endr
unexpected:
 mov x0,#42
finish:
 adr x1,exit_block
 str x0,[x1,#8]
 mov x0,#0x20
 hlt #0xf000
 b .
.balign 8
exit_block:
 .quad 0x20026
 .quad 99
.section .bss
.balign 16
.skip 16384
stack_top:
"""
link=r"""
ENTRY(_start)
SECTIONS {
 . = 0x40080000;
 .text : { *(.text.boot) *(.text .text.*) }
 .rodata : { *(.rodata .rodata.*) }
 .data : { *(.data .data.*) }
 .bss : { *(.bss .bss.*) *(COMMON) }
}
"""
(out/"probe.c").write_text(code);(out/"start.S").write_text(startup);(out/"link.ld").write_text(link)
records=[]
def run(args,expected=0,timeout=None):
 start=time.time()
 try:
  p=subprocess.run(args,capture_output=True,text=True,timeout=options.timeout if timeout is None else timeout)
 except subprocess.TimeoutExpired:
  records.append({"argv":args,"timed_out":True,"expected":expected,"elapsed":time.time()-start})
  (out/"progress.json").write_text(json.dumps(records,indent=2))
  print(json.dumps(records[-1],indent=2))
  raise SystemExit(1)
 records.append({"argv":args,"exit":p.returncode,"expected":expected,"elapsed":time.time()-start,"stdout":p.stdout,"stderr":p.stderr})
 (out/"progress.json").write_text(json.dumps(records,indent=2))
 if p.returncode!=expected:
  print(json.dumps(records[-1],indent=2));raise SystemExit(1)
flags=[str(cc),"-target","aarch64-linux-gnu","-march=armv8.3-a","-resource-dir",resource,"-ffreestanding","-fno-stack-protector","-fno-pic","-fno-strict-aliasing","-O1","-Xclang","-fptrauth-intrinsics"]
run(flags+["-c",str(out/"start.S"),"-o",str(out/"start.o")])
for negative in (0,1):
 tag="negative" if negative else "positive"
 run(flags+["-DNEGATIVE="+str(negative),"-c",str(out/"probe.c"),"-o",str(out/(tag+".o"))])
 run([options.linker,"-T",str(out/"link.ld"),str(out/"start.o"),str(out/(tag+".o")),"-o",str(out/(tag+".elf"))])
 run([options.qemu,"-nodefaults","-M","virt","-cpu","max","-m","128M","-nographic","-serial","none","-monitor","none","-semihosting-config","enable=on,target=native","-d","int,guest_errors","-D",str(out/(tag+".qemu.log")),"-kernel",str(out/(tag+".elf"))],expected=42 if negative else 0)
negative_trace=(out/"negative.qemu.log").read_text()
if "...with ESR 0x1c/0x72000002" not in negative_trace:
 print("FAIL forged-zero probe did not report the expected PAuth data-key exception")
 raise SystemExit(1)
print("PASS runtime signed-null positive and forged-zero PAuth negative")
(out/"result.json").write_text(json.dumps({"status":"passed","compiler_sha256":hashlib.sha256(cc.read_bytes()).hexdigest(),"positive_exit":0,"forged_zero_exit":42,"forged_zero_esr":"0x72000002","records":records},indent=2))
