#!/usr/bin/env python3
"""Verify the signed-null schema with the newly built compiler, not just parsing."""
from pathlib import Path
import argparse, subprocess, json, re, sys, hashlib
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--compiler", type=Path, required=True)
parser.add_argument("--resource-dir", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
options = parser.parse_args()
compiler = options.compiler.resolve()
resource = options.resource_dir.resolve()
out = options.out.resolve()
out.mkdir(parents=True, exist_ok=False)
source=r"""
#define SIGNED_NULL __ptrauth(2,1,0,"authenticates-null-values")
#define PLAIN_NULL __ptrauth(2,1,0)
struct signed_null { void * SIGNED_NULL p; };
struct plain_null { void * PLAIN_NULL p; };
void store_zero(struct signed_null *s) { s->p = 0; }
void store_arg(struct signed_null *s, void *p) { s->p = p; }
void *load_signed(struct signed_null *s) { return s->p; }
void copy_signed(struct signed_null *d, struct signed_null *s) { *d = *s; }
void signed_to_plain(struct plain_null *d, struct signed_null *s) { d->p = s->p; }
void plain_to_signed(struct signed_null *d, struct plain_null *s) { d->p = s->p; }
void *load_plain(struct plain_null *s) { return s->p; }
void store_plain_zero(struct plain_null *s) { s->p = 0; }
struct signed_null local_zero(void) { struct signed_null s = {0}; return s; }
typedef void * SIGNED_NULL SignedPointer;
typedef void * PLAIN_NULL PlainPointer;
void same_signed_to_plain(struct signed_null *s) {
  PlainPointer *d = (PlainPointer *)&s->p; *d = s->p;
}
void same_plain_to_signed(struct signed_null *s) {
  PlainPointer *v = (PlainPointer *)&s->p; s->p = *v;
}
void init_array(struct signed_null *d) {
  struct signed_null a[2] = {{0},{0}};
  d[0] = a[0]; d[1] = a[1];
}
"""
(out/"probe.c").write_text(source)
args=[str(compiler),"-target","arm64e-apple-ios27.0","-resource-dir",str(resource),"-ffreestanding","-fno-builtin","-O1","-S","-emit-llvm","-x","c",str(out/"probe.c"),"-o",str(out/"probe.ll")]
p=subprocess.run(args,capture_output=True,text=True)
(out/"compiler.stderr").write_text(p.stderr)
if p.returncode: print(p.stderr);raise SystemExit(p.returncode)
ir=(out/"probe.ll").read_text()
def body(name):
 m=re.search(r"^define[^\n]*@"+re.escape(name)+r"\([^\n]*\)[^{]*\{\n(.*?)^\}",ir,re.S|re.M)
 assert m,"missing "+name
 return m.group(1)
checks=[]
def verify(name,condition,detail):
 checks.append(dict(name=name,passed=bool(condition),detail=detail))
def op(text,name):return bool(re.search(r"@llvm\.ptrauth\."+name+r"\b",text))
verify("signed_null_store_authenticates_zero",op(body("store_zero"),"sign") and "i64 0," in body("store_zero"),body("store_zero"))
verify("signed_null_load_authenticates_every_value",op(body("load_signed"),"auth") and "icmp" not in body("load_signed"),body("load_signed"))
verify("signed_null_argument_always_signed",op(body("store_arg"),"sign") and "icmp" not in body("store_arg"),body("store_arg"))
verify("signed_null_copy_resigns",op(body("copy_signed"),"resign") or (op(body("copy_signed"),"auth") and op(body("copy_signed"),"sign")),body("copy_signed"))
verify("signed_to_plain_auth_before_null_test",op(body("signed_to_plain"),"auth") and (body("signed_to_plain").find("@llvm.ptrauth.auth") < body("signed_to_plain").find("icmp")),body("signed_to_plain"))
verify("plain_to_signed_signs_after_null_merge",op(body("plain_to_signed"),"auth") and op(body("plain_to_signed"),"sign") and "phi" in body("plain_to_signed"),body("plain_to_signed"))
verify("plain_null_load_preserves_zero","icmp" in body("load_plain") and op(body("load_plain"),"auth"),body("load_plain"))
verify("plain_null_store_remains_zero",not op(body("store_plain_zero"),"sign") and "store ptr null" in body("store_plain_zero"),body("store_plain_zero"))
verify("aggregate_zero_initialization_signs",op(body("local_zero"),"sign"),body("local_zero"))
verify("array_initialization_signs",len(re.findall(r"@llvm\.ptrauth\.sign\b",body("init_array"))) >= 2,body("init_array"))
for label,src in {
"unknown_option":'void *__ptrauth(2,1,0,"unknown") p;',
"downgrade_option":'void *__ptrauth(2,1,0,"strip") p;',
"non_string_option":'void *__ptrauth(2,1,0,123) p;',
"too_many_arguments":'void *__ptrauth(2,1,0,"authenticates-null-values",1) p;',
"authenticated_null_integer":'unsigned long __ptrauth(2,1,0,"authenticates-null-values") p;',
}.items():
 f=out/(label+".c");f.write_text(src)
 cmd=[str(compiler),"-target","arm64e-apple-ios27.0","-resource-dir",str(resource),"-fsyntax-only",str(f)]
 r=subprocess.run(cmd,capture_output=True,text=True)
 verify(label+"_rejected",r.returncode!=0,r.stderr)

for name in ("same_signed_to_plain", "same_plain_to_signed"):
 b=body(name)
 verify(name+"_converts_null_semantics",op(b,"auth") and op(b,"sign") and "icmp" in b,b)
signed='void *__ptrauth(2,1,0,"authenticates-null-values")'
record='struct S { '+signed+' p; }; '
static_cases={
 "global_pointer_implicit": (signed+" p;", "c"),
 "global_pointer_explicit": (signed+" p=0;", "c"),
 "global_pointer_nonnull": ("int value; "+signed+" p=&value;", "c"),
 "global_record_implicit": (record+"struct S s;", "c"),
 "global_record_explicit": (record+"struct S s={0};", "c"),
 "global_nested_array": (record+"struct N { struct S a[2]; }; struct N n={0};", "c"),
 "local_static_record": (record+"void *f(void) { static struct S s={0}; return s.p; }", "c"),
 "local_static_pointer": ("void *f(void) { static "+signed+" p; return p; }", "c"),
 "tentative_incomplete_record": ("struct S s; "+record, "c"),
 "thread_local_record": (record+"_Thread_local struct S s;", "c"),
 "cpp_derived_static": (record+"struct D : S {}; D d;", "c++"),
 "cpp_local_static": (record+"void *f() { static S s{}; return s.p; }", "c++"),
}
for label,(src,lang) in static_cases.items():
 f=out/(label+".c");f.write_text(src);target=out/(label+".ll")
 cmd=[str(compiler),"-target","arm64e-apple-ios27.0","-resource-dir",str(resource),"-S","-emit-llvm","-x",lang,str(f),"-o",str(target)]
 r=subprocess.run(cmd,capture_output=True,text=True)
 verify(label+"_rejected",r.returncode!=0 and "static storage containing authenticated-null pointers" in r.stderr and not target.exists(),r.stderr)

atomic_error="atomic types containing authenticated-null pointer subobjects are not supported"
auth_typedef="typedef "+signed+" AuthPtr; "
atomic_cases={
 "global_atomic_pointer":(auth_typedef+"_Atomic(AuthPtr) p;","_Atomic cannot be applied to qualified type"),
 "static_atomic_pointer":(auth_typedef+"void f(void) { static _Atomic(AuthPtr) p; }","_Atomic cannot be applied to qualified type"),
 "global_atomic_record":(record+"_Atomic(struct S) p;",atomic_error),
 "static_atomic_record":(record+"void f(void) { static _Atomic(struct S) p; }",atomic_error),
 "automatic_atomic_record_init":(record+"void f(void) { _Atomic(struct S) a=(struct S){0}; }",atomic_error),
 "automatic_atomic_record_load_store":(record+"void *f(void) { _Atomic(struct S) a; struct S s={0}; __c11_atomic_init(&a,s); __c11_atomic_store(&a,s,5); struct S b=__c11_atomic_load(&a,5); return b.p; }",atomic_error),
}
for label,(src,diagnostic) in atomic_cases.items():
 f=out/(label+".c");f.write_text(src);target=out/(label+".ll")
 r=subprocess.run([str(compiler),"-target","arm64e-apple-ios27.0","-resource-dir",str(resource),"-S","-emit-llvm",str(f),"-o",str(target)],capture_output=True,text=True)
 verify(label+"_rejected",r.returncode!=0 and diagnostic in r.stderr and not target.exists(),r.stderr)

for label,src in {
 "extern_record_allowed":record+"extern struct S s; void *f(void) { return s.p; }",
 "plain_pointer_to_record_allowed":record+"struct S *s;",
 "plain_atomic_record_allowed":"struct P { void *p; }; _Atomic(struct P) a;",
}.items():
 f=out/(label+".c");f.write_text(src);target=out/(label+".ll")
 r=subprocess.run([str(compiler),"-target","arm64e-apple-ios27.0","-resource-dir",str(resource),"-S","-emit-llvm",str(f),"-o",str(target)],capture_output=True,text=True)
 verify(label,r.returncode==0 and target.exists(),r.stderr)

result={"compiler":str(compiler),"sha256":hashlib.sha256(compiler.read_bytes()).hexdigest(),"passed":sum(c["passed"] for c in checks),"total":len(checks),"checks":checks}
(out/"report.json").write_text(json.dumps(result,indent=2))
for c in checks:print("PASS" if c["passed"] else "FAIL",c["name"])
print(json.dumps({k:v for k,v in result.items() if k!="checks"}))
raise SystemExit(0 if all(c["passed"] for c in checks) else 1)
