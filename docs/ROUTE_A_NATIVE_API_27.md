# 24A446 provider native API closure

These patches add the five native entry points that remained absent from the
ordinary ARM64 kernel after the fileset identity work. The actual incremental
native link retains all 64,483 previous defined names and adds exactly these five
names. This is compilation and link evidence; guest execution and provider
initialization are separate gates.

## Image4 V2 dispatch

`patches/xnu-image4-v2-native-dispatch.patch` extends the existing registration
point. The 24A446 provider registers a six-pointer table at
`0xfffffe0008477b08`. This patch consumes only the reviewed prefix:

| Offset | Operation | Callback result | ARM64e IA diversity |
| --- | --- | --- | --- |
| 0x00 | Protected initializer | Opaque; never called here | Not used |
| 0x08 | Set nonce digest | void | 0xeed9 |
| 0x10 | Roll nonce | void | 0x0a98 |
| 0x18 | Load Diavlo root CA | Full Image4 status | 0x629a |
| 0x20 | Load local policy | Full Image4 status | 0x50c7 |

The provider's ordinary user-client path already calls the same root and policy
functions. Its ordinary expert is initialized before publication. Dispatch
therefore preserves the provider's actual trust validation, rollback checks and
return status. Invalid root/policy pointers or lengths return Image4 status 3;
an absent provider or callback returns status 8.

Nonce callbacks require initialized protected storage and actual PPL context.
Registration alone establishes neither. The ordinary native kernel returns
status 8 and does not call these callbacks. No PPL initializer, fake PPL
capability, TXM forwarding or successful no-op is added. Status 8 is supported by
the original provider's unsupported-key-algorithm and absent-expert-callback
branches. The PPL-only host test exercises dispatch control with a test-local
capability mock; it does not establish a PPL backend.

Callback PAC qualifiers preserve the original field ABI for ARM64e compilation.
The linked target remains ordinary ARM64 with authentication removed under the
Route A ABI.

## IOService RPC client

`patches/xnu-ioservice-rpc27.patch` adds the non-virtual
`IOService::CallPlatformFunction` declaration, its implementation and the XNU
`iokit/conf/files` build entry. It preserves the existing class layout and vtable.
It does not substitute the older lowercase platform-function API.

The implementation uses the existing `OSObject::Invoke` dispatcher or the
supplied super-method callback. The original 24A446 request is 140 bytes; the
reply is 84 bytes within a 152-byte receive buffer. Method ID
`0xbf66f4287c60ef85`, three request references, one reply reference, relative OOL
object offsets, the argument ordering, reply checks and object ownership are
taken from the complete original client function.

A transport failure returns unchanged. A malformed reply returns IPCError
without dereferencing its unvalidated object field. A successful response is
checked through `OSDynamicCast(OSDictionary, ...)`; a wrong-type object is
released once and returns BadArgument. The reply dictionary's ownership is
passed to the caller.

## Reproduction and verified scope

Apply both patches to the retained prepared XNU source before a full source
build. The Image4 patch expects the existing registration-only file; the RPC
patch expects the prepared IOService header and build table. The evidence
records their exact input and output hashes. The actual verification used
isolated overlays with the retained `image4_v2.o.json` and
`IOService.iig.cpo.json` compilation flags, replaced the one old Image4 object,
and appended the new RPC object to the retained native filelist. The ordinary
target, kernel linker flags, platform archives and CoreCrypto archive were
preserved. A fresh full native link then checked all previous defined names and
the 103,102 chain sites.

The complete patches were applied, reversed and checked against the real
prepared-source slice. Public host tests compile the source extracted by applying
these same patches:

```sh
python3 -m unittest discover -s tests -p test_route_a_native_apis.py -v
```

The two test methods cover 8 Image4 scenarios and 11 RPC cases. Their provider
and wire fixtures are independent of the implementation's internal structs.
The RPC host stand-ins exercise protocol and ownership only; actual XNU virtual
dispatch and OSMetaClass behavior require kernel execution.

[The evidence receipt](evidence/route-a-native-api-closure-20261129.json) binds
the target, original function hashes, source patches, ordinary native objects,
full link, input recheck and the independent review. It deliberately leaves
guest boot, Darwin userspace and TB371FC hardware unverified.
