#!/usr/bin/env python3
"""Exercise the actual root matching/wait bodies with bounded IOKit stand-ins.

This does not emulate IOKit or qualify its ABI. The native implementation's
empty-set return contract is independently pinned in empty-matching evidence.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from check_read_contract import extract


PREAMBLE = r'''
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>
#define dev_t uint32_t
#define NODEV UINT32_MAX
#define makedev(a,b) ((uint32_t(a)<<24)|uint32_t(b))
#define major(a) ((uint32_t(a)>>24)&0xff)
#define minor(a) (uint32_t(a)&0xffffff)
#define OSDynamicCast(t,p) dynamic_cast<t *>(p)
struct OSObject {
 unsigned references=1;bool heap=false;
 virtual ~OSObject()=default;
 void retain() { ++references; }
 void release() { assert(references);if(!--references && heap)delete this; }
};
template<class T> struct Ptr {
 T *p;
 explicit Ptr(T *v):p(v) {}
 Ptr(const Ptr &)=delete;
 Ptr(Ptr &&v):p(v.p) { v.p=nullptr; }
 ~Ptr() { if(p)p->release(); }
 T *get() const { return p; }
 T *operator->() const { return p; }
 explicit operator bool() const { return p!=nullptr; }
};
struct OSBoolean:OSObject { bool value=true;bool isTrue() const { return value; } };
struct OSString:OSObject {
 std::string text="disk7";
 const char *getCStringNoCopy() const { return text.c_str(); }
 size_t getLength() const { return text.size(); }
};
struct OSNumber:OSObject { uint64_t value=0;uint64_t unsigned64BitValue() const { return value; } };
struct OSDictionary:OSObject {};
struct OSIterator:OSObject {
 std::vector<OSObject *> objects;size_t at=0;
 OSObject *getNextObject() { return at<objects.size()?objects[at++]:nullptr; }
};
struct IOService:OSObject {
 std::string type;
 IOService *provider=nullptr;
 std::map<std::string,OSObject *> properties;
 explicit IOService(const char *s):type(s) {}
 IOService *getProvider() const { return provider; }
 const void *metaCast(const char *name) const { return type==name?this:nullptr; }
 Ptr<OSObject> copyProperty(const char *name) {
  auto i=properties.find(name);if(i==properties.end())return Ptr<OSObject>(nullptr);
  i->second->retain();return Ptr<OSObject>(i->second);
 }
 static Ptr<OSDictionary> serviceMatching(const char *);
 static Ptr<OSIterator> getMatchingServices(OSDictionary *);
};
constexpr const char *kIOBSDNameKey="BSD Name",*kIOBSDMajorKey="BSD Major",*kIOBSDMinorKey="BSD Minor";
static IOService block("OurBlock"), driver("IOBlockStorageDriver"), otherBlock("OtherBlock"),
 otherDriver("IOBlockStorageDriver"), media("IOMedia"), otherMedia("IOMedia"), duplicate("IOMedia"), partition("IOMedia");
static OSBoolean whole;
static OSString bsdName;
static OSNumber bsdMajor,bsdMinor;
static IOService *publishedBlock=&block,*publishedRootMedia;
static uint32_t rootSelectionState;
static volatile uint32_t route_a_ufs_iokit_stage,route_a_ufs_iokit_error;
struct Frame { bool nullIterator;bool completeProperties;std::vector<OSObject *> objects; };
static std::vector<Frame> frames;
static unsigned matchingCalls,sleeps;
static bool failDictionary,requested=true;
static bool RouteATb371fcUfsRootRequested() { return requested; }
static int RouteATb371fcUfsBlockPublish(void **value) { *value=&block;return 0; }
static void IOSleep(unsigned value) { assert(value==100);++sleeps;assert(sleeps<=300); }
Ptr<OSDictionary> IOService::serviceMatching(const char *name) {
 assert(!strcmp(name,"IOMedia"));
 if(failDictionary)return Ptr<OSDictionary>(nullptr);
 auto *p=new OSDictionary;p->heap=true;return Ptr<OSDictionary>(p);
}
Ptr<OSIterator> IOService::getMatchingServices(OSDictionary *dict) {
 assert(dict && !frames.empty());
 const auto &f=frames[std::min<size_t>(matchingCalls++,frames.size()-1)];
 media.properties.erase(kIOBSDNameKey);
 if(f.completeProperties)media.properties[kIOBSDNameKey]=&bsdName;
 if(f.nullIterator)return Ptr<OSIterator>(nullptr);
 auto *p=new OSIterator;p->heap=true;p->objects=f.objects;return Ptr<OSIterator>(p);
}
'''

TESTS = r'''
static void reset() {
 if(publishedRootMedia) { publishedRootMedia->release();publishedRootMedia=nullptr; }
 assert(media.references==1 && duplicate.references==1 && otherMedia.references==1);
 frames.clear();matchingCalls=sleeps=0;failDictionary=false;requested=true;
 rootSelectionState=0;route_a_ufs_iokit_stage=0;route_a_ufs_iokit_error=0;
 driver.provider=&block;otherDriver.provider=&otherBlock;
 media.provider=&driver;duplicate.provider=&driver;otherMedia.provider=&otherDriver;
 partition.provider=&media;
 bsdMajor.value=3;bsdMinor.value=7;
 for(auto *p:{&media,&duplicate,&otherMedia,&partition}) {
  p->properties={{"Whole",&whole},{kIOBSDNameKey,&bsdName},{kIOBSDMajorKey,&bsdMajor},{kIOBSDMinorKey,&bsdMinor}};
 }
}
struct Outputs { char name[32]="stale";dev_t device=0;uint32_t flags=123;void *service=&otherMedia; };
static int run(Outputs &o) { return RouteATb371fcUfsIokitRoot(o.name,sizeof(o.name),&o.device,&o.flags,&o.service); }
static void clear(const Outputs &o) { assert(!o.name[0] && o.device==NODEV && !o.flags && !o.service && rootSelectionState==0); }
static void success(const Outputs &o) { assert(!strcmp(o.name,"disk7") && o.device==makedev(3,7) && !o.flags && o.service==&media && media.references==2 && rootSelectionState==2 && route_a_ufs_iokit_stage==7); }
int main() {
 unsigned groups=0;
 { reset();Outputs o;failDictionary=true;assert(run(o)==ENOMEM);clear(o);
   assert(!matchingCalls && !sleeps);++groups; }
 { reset();Outputs o;frames={{true,false,{}},{false,true,{&media}}};
   assert(run(o)==0);success(o);assert(matchingCalls==2 && sleeps==1);++groups; }
 { reset();Outputs o;frames={{true,false,{}}};
   assert(run(o)==ETIMEDOUT);clear(o);assert(matchingCalls==300 && sleeps==300);
   assert(route_a_ufs_iokit_error==ETIMEDOUT);++groups; }
 { reset();Outputs o;frames={{false,false,{}},{false,true,{&media}}};
   assert(run(o)==0);success(o);assert(matchingCalls==2 && sleeps==1);++groups; }
 { reset();Outputs o;frames={{false,false,{&otherMedia,&partition,&media}},{false,true,{&media}}};
   assert(run(o)==0);success(o);assert(matchingCalls==2 && sleeps==1);
   assert(otherMedia.references==1 && partition.references==1);++groups; }
 { reset();Outputs o;frames={{false,true,{&media,&duplicate}}};
   assert(run(o)==EEXIST);clear(o);assert(matchingCalls==1 && !sleeps);
   assert(media.references==1 && duplicate.references==1);++groups; }
 reset();
 std::cout<<"{\"passed\":true,\"groups\":"<<groups<<"}\n";
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    data = source.read_bytes()
    source_sha = hashlib.sha256(data).hexdigest()
    out = args.out.resolve()
    if args.out.exists() or args.out.is_symlink() or out.exists() or source.parent in out.parents:
        raise ValueError('output must be fresh and outside the source directory')
    text = data.decode()
    bodies = '\n'.join(extract(text, signature) for signature in (
        'static int copyPublishedRoot(char *name, size_t size, dev_t *device,',
        'extern "C" int RouteATb371fcUfsIokitRoot(char *name, size_t size,'))
    out.mkdir(parents=True, exist_ok=False)
    unit = out / 'actual-matching-test.cpp'
    unit.write_text(PREAMBLE + bodies + TESTS)
    compiler = shutil.which('g++')
    if not compiler:
        raise ValueError('g++ required')
    argv = [compiler, '-std=c++20', '-g', '-O1', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer', str(unit), '-o', str(out / 'test')]
    build = subprocess.run(argv, capture_output=True, text=True)
    (out / 'compile.stdout').write_text(build.stdout)
    (out / 'compile.stderr').write_text(build.stderr)
    env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1',
               UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
    run = subprocess.run([str(out / 'test')], capture_output=True, text=True, env=env) if build.returncode == 0 else None
    if run:
        (out / 'run.stdout').write_text(run.stdout)
        (out / 'run.stderr').write_text(run.stderr)
    result = dict(source_sha256=source_sha, source_unchanged=hashlib.sha256(source.read_bytes()).hexdigest()==source_sha,
                  test_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), argv=argv,
                  compile_returncode=build.returncode, run_returncode=run.returncode if run else None,
                  extraction='actual copyPublishedRoot and RouteATb371fcUfsIokitRoot bodies',
                  scope='bounded empty matching retry and real-media identity; not target ABI or a guest',
                  sanitizer_environment={k:env[k] for k in ('ASAN_OPTIONS','UBSAN_OPTIONS')}, passed=False)
    if run and run.returncode == 0:
        result['cases'] = json.loads(run.stdout)
        result['passed'] = result['source_unchanged'] and result['cases']==dict(passed=True,groups=6) and not run.stderr
    (out / 'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
    if build.returncode:
        print(build.stderr)
    elif run and run.returncode:
        print(run.stderr)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
