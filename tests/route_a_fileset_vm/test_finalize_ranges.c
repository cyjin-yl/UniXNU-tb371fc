#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include <inttypes.h>
typedef uint64_t vm_offset_t;
#define ARM_PGBYTES UINT64_C(4096)
#define ARM64_GRANULE_ALLOW_BLOCK 1u
static vm_offset_t segPRELINKTEXTB, segTEXTB;
static unsigned long segSizePRELINKTEXT, segSizeTEXT;
static int _mh_execute_header;
static bool fileset;
struct region { uint64_t start, size; unsigned flags; };
static struct region calls[4];
static unsigned n_calls;
static jmp_buf trap;
static bool want_assert, saw_assert;
static void require(bool ok, const char *label) {
 if (!ok) { fprintf(stderr, "FAIL: %s\n", label); exit(2); }
}
static void helper_assert(const char *condition) {
 if (!want_assert) { fprintf(stderr, "UNEXPECTED ASSERT: %s\n", condition); exit(3); }
 saw_assert = true;
 longjmp(trap, 1);
}
/* ROUTE_A_ASSERT_MACROS */
static bool kernel_mach_header_is_in_fileset(const void *header) {
 require(header == &_mh_execute_header, "actual header identity");
 return fileset;
}
static void arm_vm_page_granular_RNX(vm_offset_t start, unsigned long size, unsigned flags) {
 require(n_calls < 4, "finite output range count");
 calls[n_calls++] = (struct region){ start, size, flags };
}

/* ROUTE_A_PRODUCTION_HELPER */


static unsigned named_cases, exhaustive_cases;
static void invoke(bool is_fileset, uint64_t start, uint64_t size,
                   uint64_t text, uint64_t text_size, bool rejected) {
 fileset=is_fileset; segPRELINKTEXTB=start; segSizePRELINKTEXT=size;
 segTEXTB=text; segSizeTEXT=text_size; n_calls=0; saw_assert=false; want_assert=rejected;
 if (!setjmp(trap)) arm_vm_prot_finalize_prelink_text();
 require(saw_assert==rejected, "expected assertion outcome");
 require(!rejected || n_calls==0, "malformed input never publishes ranges");
 for(unsigned i=0;i<n_calls;i++) require(calls[i].flags==ARM64_GRANULE_ALLOW_BLOCK, "RNX flags unchanged");
}
static void region(unsigned index, uint64_t start, uint64_t size) {
 require(index<n_calls, "expected range exists");
 require(calls[index].start==start && calls[index].size==size, "exact range endpoints");
}
static void record(const char *name) {
 printf("%s\"%s\"", named_cases ? "," : "", name); named_cases++;
}
static bool output_contains(uint64_t page) {
 unsigned hits=0;
 for(unsigned i=0;i<n_calls;i++) {
  require(calls[i].start<=UINT64_MAX-calls[i].size, "output arithmetic does not wrap");
  if(calls[i].start<=page && page<calls[i].start+calls[i].size) hits++;
 }
 require(hits<=1, "output ranges do not overlap");
 return hits==1;
}
static void coverage(uint64_t start, uint64_t size, uint64_t text, uint64_t text_size) {
 for(uint64_t page=start;page<start+size;page+=ARM_PGBYTES) {
  bool native = text<=page && page<text+text_size;
  require(output_contains(page)==!native, "exact coalesced-minus-native page set");
 }
 for(unsigned i=0;i<n_calls;i++)
  require(calls[i].start>=start && calls[i].start+calls[i].size<=start+size, "no range leaves coalesced segment");
 /* The initial mapper hints only complete 64 KiB groups inside native TEXT.
    Every page in those actual complete groups must remain untouched. */
 const uint64_t hint=65536;
 uint64_t first=(text+hint-1)&~(hint-1);
 for(uint64_t group=first;group+hint<=text+text_size;group+=hint)
  for(uint64_t page=group;page<group+hint;page+=ARM_PGBYTES)
   require(!output_contains(page), "every initially hinted native page is preserved");
}
int main(void) {
 volatile unsigned assertion_side_effect=0;
 assert(++assertion_side_effect);
 require(assertion_side_effect == (TEST_ASSERT_MODE == 2 ? 1u : 0u), "ordinary assertion policy is actually selected");
 const uint64_t p=UINT64_C(0xfffffff00700c000), ps=0xdd8000;
 const uint64_t t=UINT64_C(0xfffffff007184000), ts=0x19c000;
 printf("{\"named_cases\":[");
 invoke(true,p,ps,t,ts,false); require(n_calls==2,"real boot uses two ranges");
 region(0,p,t-p);region(1,t+ts,p+ps-t-ts);coverage(p,ps,t,ts);
 require(p<=UINT64_C(0xfffffff007190000) && UINT64_C(0xfffffff007190000)<p+ps,
         "old unsplit request covers the observed hinted page");
 require(!output_contains(UINT64_C(0xfffffff007190000)),"new request preserves the observed hinted page");
 record("observed_boot030_range_and_first_hinted_page");

 invoke(false,p,ps,t,ts,false);require(n_calls==1,"legacy call count");region(0,p,ps);record("non_fileset_behavior_unchanged");
 invoke(true,0x10000,0x10000,0x2000,0x3000,false);require(n_calls==1,"before");region(0,0x10000,0x10000);record("disjoint_native_before");
 invoke(true,0x10000,0x10000,0x30000,0x3000,false);require(n_calls==1,"after");region(0,0x10000,0x10000);record("disjoint_native_after");
 invoke(true,0x10000,0x10000,0x8000,0x8000,false);require(n_calls==1,"touch before");region(0,0x10000,0x10000);record("touching_lower_endpoint");
 invoke(true,0x10000,0x10000,0x20000,0x8000,false);require(n_calls==1,"touch after");region(0,0x10000,0x10000);record("touching_upper_endpoint");
 invoke(true,0x10000,0x10000,0x10000,0x4000,false);require(n_calls==1,"prefix member");region(0,0x14000,0xc000);coverage(0x10000,0x10000,0x10000,0x4000);record("native_at_lower_boundary");
 invoke(true,0x10000,0x10000,0x1c000,0x4000,false);require(n_calls==1,"suffix member");region(0,0x10000,0xc000);coverage(0x10000,0x10000,0x1c000,0x4000);record("native_at_upper_boundary");
 invoke(true,0x10000,0x10000,0x10000,0x10000,false);require(n_calls==0,"identical range");record("native_equals_entire_coalesced_range");
 invoke(true,0x10000,0,0x14000,0x4000,false);require(n_calls==1,"empty prelink");region(0,0x10000,0);record("zero_coalesced_size_original_noop");
 invoke(true,0x10000,0x10000,0x14000,0,false);require(n_calls==1,"empty native");region(0,0x10000,0x10000);record("zero_native_size_original_range");
 invoke(true,0x10000,0x10000,0xc000,0x8000,true);record("partial_overlap_below_rejected");
 invoke(true,0x10000,0x10000,0x1c000,0x8000,true);record("partial_overlap_above_rejected");
 invoke(true,UINT64_MAX-0xfff,0x2000,0x10000,0x4000,true);record("coalesced_address_overflow_rejected");
 invoke(true,0x10000,0x10000,UINT64_MAX-0xfff,0x2000,true);record("native_address_overflow_rejected");
 invoke(true,0x10001,0x10000,0x14000,0x4000,true);record("unaligned_coalesced_start_rejected");
 invoke(true,0x10000,0x10001,0x14000,0x4000,true);record("unaligned_coalesced_size_rejected");
 invoke(true,0x10000,0x10000,0x14001,0x4000,true);record("unaligned_native_start_rejected");
 invoke(true,0x10000,0x10000,0x14000,0x4001,true);record("unaligned_native_size_rejected");

 /* Exhaustive page-set oracle over many small disjoint, equal and contained
    layouts. The oracle enumerates membership, not the helper's split logic. */
 for(uint64_t start=0x10000;start<=0x30000;start+=0x1000)
  for(uint64_t pages=1;pages<=12;pages++)
   for(uint64_t text=start-0x4000;text<=start+pages*0x1000+0x4000;text+=0x1000)
    for(uint64_t tp=1;tp<=12;tp++) {
     uint64_t size=pages*0x1000,text_size=tp*0x1000;
     bool overlap=start<text+text_size && text<start+size;
     bool malformed=overlap && !(start<=text && text+text_size<=start+size);
     invoke(true,start,size,text,text_size,malformed);
     if(!malformed) coverage(start,size,text,text_size);
     exhaustive_cases++;
    }
 printf("],\"named_case_count\":%u,\"page_set_scenarios\":%u,\"passed\":true}\n",named_cases,exhaustive_cases);
 return 0;
}
