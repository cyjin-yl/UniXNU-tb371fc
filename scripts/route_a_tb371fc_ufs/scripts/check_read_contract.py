#!/usr/bin/env python3
"""Run the provider's actual configure/read methods in a small host harness.

This checks transfer lengths, completion/error accounting and reentrancy. It
does not qualify IOKit ABI, retained-provider binding, or real UFS hardware.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def extract(text, signature):
    if text.count(signature) != 1:
        raise ValueError('ambiguous method signature: '+signature)
    start = text.index(signature)
    opening = text.index('{', start)
    depth = 1
    pos = opening + 1
    while depth:
        depth += (text[pos] == '{') - (text[pos] == '}')
        pos += 1
    return text[start:pos]


PREAMBLE = r'''
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>
using UInt64 = uint64_t;
using IOReturn = int;
enum { kIOReturnSuccess=0, kIOReturnBadArgument=1, kIOReturnNoMemory=2,
 kIOReturnNotWritable=3, kIOReturnNoDevice=4, kIOReturnTimeout=5,
 kIOReturnIOError=6, kIOReturnNotReady=7, kIODirectionIn=1, kIODirectionOut=2 };
struct route_a_ufs_media { uint32_t block_size,lun; uint64_t block_count,capacity_bytes; };
struct IOStorageAttributes {};
struct IOStorageCompletion {
 void *target;
 void (*action)(void *,void *,IOReturn,uint64_t);
 void *parameter;
};
struct IOMemoryDescriptor {
 std::vector<unsigned char> data;
 int direction=kIODirectionIn;
 uint64_t writeLimit=UINT64_MAX;
 explicit IOMemoryDescriptor(size_t size):data(size,0) {}
 uint64_t getLength() const { return data.size(); }
 int getDirection() const { return direction; }
 uint64_t writeBytes(uint64_t off,void *source,size_t n) {
  const size_t actual=std::min<uint64_t>(n,writeLimit);
  assert(off<=data.size() && actual<=data.size()-off);
  memcpy(data.data()+off,source,actual);
  return actual;
 }
};
static volatile uint64_t route_a_ufs_iokit_reads,route_a_ufs_iokit_read_failures;
static bool failAllocation;
static size_t allocated;
static void *IOMalloc(size_t n) {
 if(failAllocation) return nullptr;
 void *p=malloc(n);if(p)++allocated;return p;
}
static void IOFree(void *p,size_t) { assert(allocated>0);--allocated;free(p); }
struct Request { uint64_t offset;size_t size; };
static std::vector<Request> requests;
static unsigned failRequest;
static int injectedError;
static int RouteATb371fcUfsRead(uint64_t off,void *dst,size_t n) {
 assert(off%512==0 && n%512==0 && n>0 && n<=65536);
 requests.push_back({off,n});
 if(failRequest && requests.size()==failRequest)return injectedError;
 auto *p=static_cast<unsigned char *>(dst);
 for(size_t i=0;i<n;++i)p[i]=static_cast<unsigned char>((off+i)^0xa5);
 return 0;
}
constexpr uint64_t kSectorBytes=512;
constexpr size_t kReadChunk=64*1024;
'''

TESTS = r'''
struct CompletionState { unsigned calls=0;IOReturn status=-1;uint64_t bytes=UINT64_MAX; };
static void complete(void *v,void *,IOReturn status,uint64_t n) {
 assert(allocated==0);auto *s=static_cast<CompletionState *>(v);
 ++s->calls;s->status=status;s->bytes=n;
}
static void reset() { assert(allocated==0);requests.clear();failRequest=0;
 injectedError=0;failAllocation=false; }
static void check(bool ok) { if(!ok)abort(); }
static void payload(const IOMemoryDescriptor &b,uint64_t start,size_t n) {
 for(size_t i=0;i<n;++i)check(b.data[i]==static_cast<unsigned char>((start+i)^0xa5));
}
int main() {
 unsigned groups=0;
 Provider p;
 const route_a_ufs_media media={4096,0,64,64*4096};
 check(p.configure(media));p.online=true;
 { Provider q;auto m=media;m.lun=1;check(!q.configure(m));m=media;m.block_size=512;
   check(!q.configure(m));m=media;m.block_count=0;check(!q.configure(m));m=media;
   ++m.capacity_bytes;check(!q.configure(m));m=media;m.block_count=UINT64_MAX;
   check(!q.configure(m));m=media;m.block_count=UINT64_C(1)<<51;m.capacity_bytes=UINT64_C(1)<<63;
   check(!q.configure(m));++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(nullptr,0,1,nullptr,&c)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,0,1,nullptr,nullptr)==kIOReturnBadArgument);
   auto bad=c;bad.action=nullptr;check(p.doAsyncReadWrite(&b,0,1,nullptr,&bad)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,0,0,nullptr,&c)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,512,1,nullptr,&c)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,511,2,nullptr,&c)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,1,UINT64_MAX,nullptr,&c)==kIOReturnBadArgument);
   check(p.doAsyncReadWrite(&b,0,2,nullptr,&c)==kIOReturnBadArgument);
   check(!s.calls && requests.empty());++groups; }
 { reset();IOMemoryDescriptor b(512);b.direction=kIODirectionOut;CompletionState s;
   IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(&b,0,1,nullptr,&c)==kIOReturnNotWritable);
   check(!s.calls && requests.empty());++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   p.online=false;check(p.doAsyncReadWrite(&b,0,1,nullptr,&c)==kIOReturnNotReady);p.online=true;
   check(!s.calls && requests.empty());++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   failAllocation=true;check(p.doAsyncReadWrite(&b,0,1,nullptr,&c)==kIOReturnNoMemory);
   check(!s.calls && requests.empty());failAllocation=false;++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(&b,1,1,nullptr,&c)==0);
   check(s.calls==1 && !s.status && s.bytes==512 && requests.size()==1);
   check(requests[0].offset==512 && requests[0].size==512);payload(b,512,512);++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(&b,511,1,nullptr,&c)==0);
   check(s.calls==1 && !s.status && s.bytes==512);payload(b,511*512,512);++groups; }
 { reset();IOMemoryDescriptor b(129*512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(&b,0,129,nullptr,&c)==0);
   check(s.calls==1 && !s.status && s.bytes==129*512 && requests.size()==2);
   check(requests[0].offset==0 && requests[0].size==65536);
   check(requests[1].offset==65536 && requests[1].size==512);payload(b,0,129*512);++groups; }
 { reset();IOMemoryDescriptor b(512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   failRequest=1;injectedError=ETIMEDOUT;check(p.doAsyncReadWrite(&b,0,1,nullptr,&c)==0);
   check(s.calls==1 && s.status==kIOReturnTimeout && s.bytes==0);++groups; }
 { reset();IOMemoryDescriptor b(129*512);CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   failRequest=2;injectedError=EIO;check(p.doAsyncReadWrite(&b,0,129,nullptr,&c)==0);
   check(s.calls==1 && s.status==kIOReturnIOError && s.bytes==65536);
   payload(b,0,65536);check(b.data[65536]==0);++groups; }
 { reset();IOMemoryDescriptor b(512);b.writeLimit=127;CompletionState s;IOStorageCompletion c{&s,complete,nullptr};
   check(p.doAsyncReadWrite(&b,0,1,nullptr,&c)==0);
   check(s.calls==1 && s.status==kIOReturnIOError && s.bytes==127 && requests.size()==1);
   payload(b,0,127);check(b.data[127]==0);++groups; }
 { reset();IOMemoryDescriptor first(512),second(512);CompletionState s;
   struct Nested { Provider *p;IOMemoryDescriptor *b;CompletionState *done;unsigned calls; } nested{&p,&second,&s,0};
   IOStorageCompletion c{&nested,[](void *v,void *,IOReturn status,uint64_t n){
      auto *x=static_cast<Nested *>(v);check(!status && n==512 && !allocated);++x->calls;
      IOStorageCompletion next{x->done,complete,nullptr};
      check(x->p->doAsyncReadWrite(x->b,2,1,nullptr,&next)==0);
   },nullptr};
   check(p.doAsyncReadWrite(&first,0,1,nullptr,&c)==0);
   check(nested.calls==1 && s.calls==1 && !s.status && s.bytes==512 && requests.size()==2);
   payload(first,0,512);payload(second,1024,512);++groups; }
 check(allocated==0);
 std::cout<<"{\"passed\":true,\"groups\":"<<groups<<"}\n";
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    src = args.source.resolve(strict=True)
    data = src.read_bytes()
    text = data.decode()
    sha = hashlib.sha256(data).hexdigest()
    out = args.out.resolve()
    if args.out.exists() or args.out.is_symlink() or out.exists() or out == src.parent:
        raise ValueError('expected fresh host-test output')
    configure = extract(text, 'bool configure(const route_a_ufs_media &media)')
    read = extract(text, 'IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,')
    status = extract(text, 'static IOReturn ioStatus(int error)')
    methods = (configure+'\n'+read).replace(' override', '')
    translation_unit = PREAMBLE + status + '\nclass Provider {\npublic:\nuint64_t capacityBytes=0;bool online=false;\n' + methods + '\n};\n' + TESTS
    compiler = shutil.which('g++')
    if not compiler:
        raise ValueError('g++ required for this sanitizer gate')
    out.mkdir(parents=True, exist_ok=False)
    source = out/'actual-read-test.cpp'
    source.write_text(translation_unit)
    argv = [compiler,'-std=c++20','-g','-O1','-Wall','-Wextra','-Werror',
            '-fsanitize=address,undefined','-fno-omit-frame-pointer',str(source),'-o',str(out/'test')]
    build = subprocess.run(argv, capture_output=True, text=True, check=False)
    (out/'compile.stdout').write_text(build.stdout)
    (out/'compile.stderr').write_text(build.stderr)
    # The host executor uses ptrace, which LeakSanitizer explicitly refuses.
    # ASan/UBSan remain active; the harness also asserts every allocation frees.
    env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
               UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
    run = subprocess.run([str(out/'test')], capture_output=True, text=True, check=False, env=env) if build.returncode == 0 else None
    if run:
        (out/'run.stdout').write_text(run.stdout)
        (out/'run.stderr').write_text(run.stderr)
    result = {'source_sha256':sha,'source_unchanged':hashlib.sha256(src.read_bytes()).hexdigest()==sha,
              'argv':argv,'compile_returncode':build.returncode,'run_returncode':run.returncode if run else None,
              'extraction':'actual configure, ioStatus and doAsyncReadWrite method bodies',
              'scope':'host transfer bounds and callback accounting; not target ABI or hardware',
              'sanitizer_environment':{k:env[k] for k in ['ASAN_OPTIONS','UBSAN_OPTIONS']},
              'passed':False}
    if run and run.returncode == 0:
        result['cases'] = json.loads(run.stdout)
        result['passed'] = result['source_unchanged'] and result['cases']=={'passed':True,'groups':12} and not run.stderr
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
    if build.returncode: print(build.stderr)
    elif run and run.returncode: print(run.stderr)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
