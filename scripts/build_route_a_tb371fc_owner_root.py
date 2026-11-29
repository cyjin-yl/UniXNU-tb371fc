#!/usr/bin/env python3
"""Build the fixed TB371FC owner-root fixture; audit is the default mode.

The supplied policy, independent public key and prior verification receipt must
match the reviewed fixture. This command neither signs nor verifies an image,
launches a guest, nor supplies Apple root authentication. The linked native
still needs reviewed fileset import binding. See route_a_tb371fc_owner_root/.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import struct
import stat
import time

sys.dont_write_bytecode = True
BASE_PINS = {
    'kernel.fileset-input.macho': '723bee5e3156c6736246e651b7c053ee1f57cdbfae28dd323271953ac89c7250',
    'report.json': '2caeac96498d21a0723f4d5915b095b46cefa5d2f6e6227bf07a57e189b91344',
    'link.json': '20a332192af9921fc187aadd593c8ae748f1938ef384b7f922e3ec9639d8ce6e',
    'native.filelist': '52a25c9caad44a10b2de42e2f5d5d56f6330c31c544bd0223a0e45a31e78b486',
    'link-inputs-before.json': '3c1582310c50cbedf667d814b2e552532fc463258ec4f3c6712247bb8782472d',
}
SOURCE_PINS = {
    'source/route_a_tb371fc_ufs_verified.cpp': '60efe5c7c1bae53a6b59db778af7b6bdaf508fef41836aa2fa75780841fc5407',
    'source/route_a_tb371fc_ufs_iokit.cpp': 'b791cc84948b5b110c70ff01f1e42374b3e2d38faf24bb2321e449ae1d63e1dc',
    'include/route_a_tb371fc_ufs_verified.h': 'bb7b5c4cff07ffee9a8b7427240e76cb910f6a09448bf54bb1f6a5d337c4ef4b',
}
FIRMWARE_SOURCE = 'source/firmware/route_a_tb371fc_ufs_verified.cpp'
FIRMWARE_SOURCE_SHA = 'e4bdc7c7efe0131487e63bf5ea8011bee433ff2b893af4bfc4583a535ed7efa2'
UPSTREAM_PINS = {
    'include/verified_root.h': 'f2adaf66667c291123b850564a778db1618f96cd8d5b3c0122ac7d9c3882da9b',
    'src/verified_root.c': '9f61a30277c28eec8d11b4ac088275389917894349bb18e2cf09f697eec1e1e3',
    'adapters/xnu_crypto.c': 'af24f73b42dbbd3d99d346fda62596bd2f6e525d7185d435a712b2b8a66d21b7',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def manifest_profile(manifest_source):
    """Select fixed source bytes and compile flags; this grants no trust."""
    require(manifest_source in ('embedded', 'firmware'), 'unknown manifest source')
    pins = dict(SOURCE_PINS)
    verified = 'route_a_tb371fc_ufs_verified.cpp'
    flags = []
    if manifest_source == 'firmware':
        del pins['source/' + verified]
        pins[FIRMWARE_SOURCE] = FIRMWARE_SOURCE_SHA
        verified = 'firmware/' + verified
        flags = ['-DXNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD=1']
    return dict(name=manifest_source, source_pins=pins, verified_filename=verified,
                additional_compile_flags=flags)


def manifest_compile_flags(profile, argv):
    require(not any('XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD' in word for word in argv),
            'manifest feature must not conflict with an existing recipe definition')
    return list(profile['additional_compile_flags'])


def policy_assembly(manifest_source, manifest, key):
    """Emit only selected constant inputs; firmware has no manifest fallback."""
    manifest_profile(manifest_source)
    if manifest_source == 'embedded':
        prefix = ('.section __TEXT,__const\n.p2align 12\n'
            '.globl _route_a_ufs_owner_manifest\n.private_extern _route_a_ufs_owner_manifest\n'
            '_route_a_ufs_owner_manifest:\n.incbin "' + str(manifest) + '"\n'
            '.globl _route_a_ufs_owner_manifest_end\n.private_extern _route_a_ufs_owner_manifest_end\n'
            '_route_a_ufs_owner_manifest_end:\n.p2align 4\n')
    else:
        prefix = '.section __TEXT,__const\n.p2align 4\n'
    return prefix + ('.globl _route_a_ufs_owner_public_key\n.private_extern _route_a_ufs_owner_public_key\n'
        '_route_a_ufs_owner_public_key:\n.incbin "' + str(key) + '"\n')


def identity(path, expected=None):
    path = Path(path).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), 'input must be a regular file: ' + str(path))
        digest = hashlib.sha256()
        size = 0
        while True:
            data = os.read(fd, 1024 * 1024)
            if not data:
                break
            digest.update(data)
            size += len(data)
        require(size == st.st_size, 'input size changed while reading: ' + str(path))
        result = dict(path=str(path), size=size, sha256=digest.hexdigest())
        require(expected is None or expected == result['sha256'], 'input pin changed: ' + str(path))
        return result
    finally:
        os.close(fd)


def unchanged(rows):
    for item in rows:
        require(identity(item['path']) == item, 'protected input changed: ' + item['path'])


def write(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def execute(argv, cwd, out, label, report, environment=None):
    record = dict(label=label, argv=argv, cwd=str(cwd), started=time.time())
    report['commands'].append(record)
    with (out / (label + '.stdout')).open('xb') as so, (out / (label + '.stderr')).open('xb') as se:
        result = subprocess.run(argv, cwd=cwd, env=environment, stdout=so, stderr=se, timeout=300)
    record.update(returncode=result.returncode, finished=time.time())
    require(result.returncode == 0, label + ' failed; inspect preserved logs')



# This first public candidate is deliberately tied to the existing reviewed
# fixture. A different root, key, receipt or baseline needs a separate review.
PREPARE_SHA = '07d5e1144305d7d585728a100f9690de26b15748e1a5955aa87f76e40e66f559'
BUILDER_SHA = 'b4547aabaac45731d22e73a5d491cfe46213c4eb4a9d4925bd4190c3defe0cdc'
OBJECT_PARSER_SHA = '8cbb1c61d28432cfdaa1cb11667f3ac42c2d71e777e90173049cef1d4308e088'
C_RECIPE_REL = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/bsd_init.o.json'
C_RECIPE_SHA = '1579ff5d384bd7bc51188e490918ba27c1d45938f0f3a326752c7895b1cfbf64'
CPP_RECIPE_REL = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOKitBSDInit.cpo.json'
CPP_RECIPE_SHA = 'e32237d62467f47155bdaf9d168c040c6ba8becfc327c51f8a22e3c3d356cf6e'
BSD_SOURCE_SHA = '9a2db4d786fff1efd3d40ebb0005f7438e0024300f43849977d0560c705d541d'
CPP_SOURCE_SHA = '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd'
POLICY_SHA = '8f640e6fef5ebea2d82ec35c208eb28f63e7a8588c7286cfdb4dc9388e173077'
PUBLIC_KEY_SHA = '969ab5a99d58140194bd7ff7861c38d4d0eee9cd1024038b7638f9de9e435398'
VERIFICATION_RECEIPT_SHA = 'fc850ec6a8acd8743840b717ee82dfbb8c547d092355221c7d83e0eb59f08309'
IMAGE_SHA = '9c4dba817eacf17e088ffe2c574f955517f4294b68f093200d8d359ab1a25388'
IMAGE_BYTES = 67108864
PUBLIC_KEY_BYTES = 395
POLICY_BYTES = 160 + 384 + (IMAGE_BYTES // 4096) * 32
SUPPORT_PINS = {
    'build_route_a_vm_finalize.py': '4a28e99b7ad945e56e507c639a5537b4bea09719b486ec70d51ff14a41a93662',
    'build_route_a_qemu_platform.py': '05705468215ac7d661c9e24ef207d3556902a57ce12d2a7fc715c9e830f20ec2',
    'build_route_a_tb371fc_console.py': 'aafe0329d3957d3d488d6dbfbacad1a4787a418cd6ecb4b61d4b7c858c516ae4',
    'route_a_fileset_native.py': '3201c34991bdab354e26579170637f2cc52b95d0697c266725dc9e20e17b9b87',
    'arm64_lowering/__init__.py': 'a036da27b4860b73c7ae4ef8d2d775a1748beb817cc58729a1fb87d8b1eab07f',
    'arm64_lowering/macho.py': '50539d0e8c9aac8c324adcd1cbb55ceae7049ac1dcaa41864120607bf78124cb',
}


def load_json(path, recipe=False):
    value = Path(path).read_text()
    return json.loads(value.strip().rstrip(',') if recipe else value)


def within(path, root):
    return path == root or root in path.parents


def fresh_output(path, protected):
    lexical = Path(os.path.abspath(os.fspath(path)))
    resolved = lexical.resolve(strict=False)
    require(not lexical.exists() and not lexical.is_symlink() and not resolved.exists(),
            'output must be absent, including dangling symlinks')
    require(lexical.parent.is_dir(), 'output parent must already exist')
    for root in protected:
        root_lexical = Path(os.path.abspath(os.fspath(root)))
        root_resolved = root_lexical.resolve(strict=True)
        require(not within(lexical, root_lexical) and not within(resolved, root_resolved),
                'output is inside a protected input tree: ' + str(root))
    for ancestor in set(lexical.parents) | set(resolved.parents):
        marker = ancestor / '.git'
        require(not marker.exists() and not marker.is_symlink(), 'output must be outside Git worktrees')
    require(not any(c in str(resolved) for c in ('"', '\\', '\n', '\r', '\0')),
            'output path cannot be represented safely in the fixed assembler incbin syntax')
    return resolved


def preflight(args):
    profile = manifest_profile(args.manifest_source)
    stage = args.baseline_stage.resolve(strict=True)
    build_root = args.prepared_build_root.resolve(strict=True)
    package = args.source_package.resolve(strict=True)
    upstream = args.verified_root_source.resolve(strict=True)
    scripts = args.common_scripts.resolve(strict=True)
    base = stage / 'link'
    protected = [identity(__file__)]
    protected += [identity(base / name, digest) for name, digest in BASE_PINS.items()]
    protected += [identity(package / name, digest) for name, digest in profile['source_pins'].items()]
    protected += [identity(upstream / name, digest) for name, digest in UPSTREAM_PINS.items()]
    protected += [identity(stage / 'prepare-report.json', PREPARE_SHA)]
    prepare = load_json(stage / 'prepare-report.json')
    require(prepare.get('status') == 'compiled-awaiting-reviewed-imports' and
            prepare.get('protected_inputs_unchanged') is True and prepare.get('native_bootable') is False,
            'fixed provider preparation is not qualified')
    baseline_report = load_json(base / 'report.json')
    require(baseline_report.get('status') == 'linked-pending-fileset-import-binding' and
            baseline_report.get('native_bootable') is False and
            baseline_report.get('requires_fileset_import_binding') is True and
            baseline_report.get('kernel') == identity(base / 'kernel.fileset-input.macho'),
            'baseline report does not bind the selected fixed native')
    policy_pin = identity(args.owner_policy, POLICY_SHA)
    key_pin = identity(args.trusted_public_key, PUBLIC_KEY_SHA)
    receipt_pin = identity(args.verification_receipt, VERIFICATION_RECEIPT_SHA)
    require(policy_pin['path'] != key_pin['path'] and
            not os.path.samefile(policy_pin['path'], key_pin['path']),
            'the trust anchor must be an independent public-key input')
    require(policy_pin['size'] == POLICY_BYTES and key_pin['size'] == PUBLIC_KEY_BYTES,
            'fixed policy or independent RSA-3072 public-key size differs')
    verified = load_json(receipt_pin['path'])
    require(verified.get('real_c_signature_and_block_verification') is True and
            verified.get('blocks_verified') == 16384 and verified.get('image_bytes') == IMAGE_BYTES and
            verified.get('image_sha256') == IMAGE_SHA and verified.get('trusted_key_sha256') == key_pin['sha256'] and
            verified.get('generation') == 1 and verified.get('original_image_modified') is False and
            verified.get('host_only') is True and verified.get('boot_root_authenticated') is False and
            verified.get('qemu_tested') is False and verified.get('hardware_tested') is False,
            'fixed prior C verification receipt is absent or has different qualification')
    protected += [policy_pin, key_pin, receipt_pin]
    before = load_json(base / 'link-inputs-before.json')
    unchanged(before)
    # The original receipts contain exact absolute input paths. This CLI selects
    # those inputs; it does not silently rebase or rewrite frozen receipts.
    require(prepare['objects']['provider'] == identity(stage / 'provider.o'),
            'baseline provider object path or identity differs from its preparation')
    original_lines = (base / 'native.filelist').read_text().splitlines()
    require(original_lines.count(str(stage / 'provider.o')) == 1,
            'baseline provider object is not uniquely present')
    include_root = stage / 'inputs/include'
    include_rows = [r for r in prepare['input_snapshot'] if within(Path(r['path']), include_root)]
    require(include_rows and all(Path(r['path']).is_relative_to(include_root) for r in include_rows),
            'fixed include snapshot does not belong to the selected baseline')
    expected_files = {str(Path(r['path']).resolve(strict=True)) for r in include_rows}
    actual_files = {str(p.resolve(strict=True)) for p in include_root.rglob('*') if p.is_file()}
    require(actual_files == expected_files and
            all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in include_root.rglob('*')),
            'baseline include snapshot contains missing, extra, symlink or special entries')
    unchanged(include_rows)
    protected += include_rows + [identity(stage / 'provider.o')]
    cpp_recipe_file = build_root / CPP_RECIPE_REL
    c_recipe_file = build_root / C_RECIPE_REL
    protected += [identity(cpp_recipe_file, CPP_RECIPE_SHA), identity(c_recipe_file, C_RECIPE_SHA)]
    cpp_recipe = load_json(cpp_recipe_file, recipe=True)
    c_recipe = load_json(c_recipe_file, recipe=True)
    require(cpp_recipe == prepare['compile_recipe'], 'prepared C++ recipe differs from baseline')
    old_bsd = Path(c_recipe['file']).resolve(strict=True)
    old_cpp = Path(cpp_recipe['file']).resolve(strict=True)
    require(tuple(old_bsd.parts[-3:]) == ('bsd', 'kern', 'bsd_init.c') and
            tuple(old_cpp.parts[-3:]) == ('iokit', 'bsddev', 'IOKitBSDInit.cpp') and
            old_bsd.parents[2] == old_cpp.parents[2] and within(old_bsd.parents[2], build_root),
            'recipes do not bind the same selected prepared XNU tree')
    protected += [identity(old_bsd, BSD_SOURCE_SHA), identity(old_cpp, CPP_SOURCE_SHA)]
    for recipe in (cpp_recipe, c_recipe):
        cwd = Path(recipe['directory']).resolve(strict=True)
        require(within(cwd, build_root), 'recipe working directory is outside the selected build root')
        argv = recipe['arguments']
        manifest_compile_flags(profile, argv)
        require(argv.count(recipe['file']) == argv.count('-o') == 1 and
                '-mcpu=generic' in argv and any(a.startswith('--target=arm64-apple-ios27.0') for a in argv) and
                not any('arm64e' in a for a in argv), 'recipe does not bind ordinary generic ARM64')
        require(not set(argv).intersection({'-MJ', '-MD', '-MMD', '-MF', '-save-temps', '-ftime-trace',
                                            '-serialize-diagnostics'}), 'recipe has unowned output side effects')
        protected += [identity(cwd / 'meta_features.h'), identity(argv[0])]
    bsd_text = old_bsd.read_text()
    require(bsd_text.count('int owner = readonly && device_vnode && native_verified_block_root_authorized(device);') == 1 and
            bsd_text.count('VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, NULL, 0, vfs_context_kernel())') == 1,
            'fixed original Apple ioctl / owner gate source contract differs')
    for flag in ('XNU_OWNER_ROOT_AUDIT', 'XNU_OWNER_ROOT_TRUST'):
        require(c_recipe['arguments'].count(flag + '=0') == 1,
                'default-off owner compile token is not unique: ' + flag)
    helper = scripts / 'build_route_a_tb371fc_iostorage.py'
    object_parser = scripts / 'route_a_tb371fc_ufs/scripts/compile_provider.py'
    protected += [identity(helper, BUILDER_SHA), identity(object_parser, OBJECT_PARSER_SHA)]
    protected += [identity(scripts / name, digest) for name, digest in SUPPORT_PINS.items()]
    spec = importlib.util.spec_from_file_location('owner_root_iostorage_build', helper)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    common, platform, native, support_pins = builder.load_support(scripts)
    for module, filename in ((common, 'build_route_a_vm_finalize.py'),
                             (platform, 'build_route_a_qemu_platform.py'),
                             (native, 'route_a_fileset_native.py')):
        require(Path(module.__file__).resolve(strict=True) == scripts / filename,
                'support import resolved outside the pinned scripts directory')
    protected += support_pins
    parser = builder.load_module('owner_root_object_parser', object_parser)
    protected_roots = [stage, build_root, package, upstream, scripts.parent,
                       Path(policy_pin['path']).parent, Path(key_pin['path']).parent,
                       Path(receipt_pin['path']).parent, old_bsd.parents[2],
                       cpp_recipe_file.parent, c_recipe_file.parent]
    # The baseline also refers to objects outside its own stage (for example
    # the preserved transport). Their directories remain frozen input trees.
    protected_roots += [Path(row['path']).resolve(strict=True).parent for row in before + protected]
    out = fresh_output(args.output, protected_roots)
    unchanged(protected)
    unchanged(before)
    return dict(out=out, stage=stage, package=package, upstream=upstream, base=base,
                protected=protected, before=before, builder=builder, parser=parser,
                common=common, platform=platform, native=native, cpp_recipe=cpp_recipe,
                c_recipe=c_recipe, old_bsd=old_bsd, verified=verified,
                owner_policy=Path(policy_pin['path']), public_key=Path(key_pin['path']),
                manifest_profile=profile, owner_manifest_identity=policy_pin)


def build(args, prepared):
    out = prepared['out']
    S, PACKAGE, UPSTREAM, BASE = (prepared[k] for k in ('stage', 'package', 'upstream', 'base'))
    protected, before = prepared['protected'], prepared['before']
    builder, parser = prepared['builder'], prepared['parser']
    common, platform = prepared['common'], prepared['platform']
    cpp_recipe, c_recipe, old_bsd = prepared['cpp_recipe'], prepared['c_recipe'], prepared['old_bsd']
    profile = prepared['manifest_profile']
    # All source, baseline, receipt, header and output checks above precede this
    # first mutation. No input or Git worktree is an allowed output location.
    out.mkdir(exist_ok=False)
    report = dict(schema='route-a-tb371fc-owner-root-portable-v1', status='running', started=time.time(),
                  commands=[], mode=args.mode, original_apple_root_ioctl_preserved=True,
                  kernel_executed=False, native_bootable=False, requires_fileset_import_binding=True,
                  owner_policy=prepared['verified'], original_image_read_by_this_build=False,
                  crypto_verification_executed_by_this_build=False, signing_executed=False,
                  fixed_fixture=True, protected_inputs=protected,
                  manifest_source=profile['name'], owner_manifest_input=prepared['owner_manifest_identity'],
                  owner_manifest_input_role=('embedded-authentication-input' if profile['name'] == 'embedded'
                                             else 'prior-receipt-and-firmware-transport-identity'),
                  embedded_policy_inputs=(['manifest', 'independent-public-key'] if profile['name'] == 'embedded'
                                          else ['independent-public-key']))
    try:
        source = out / 'inputs'
        shutil.copytree(S / 'inputs/include', source / 'include')
        for name in profile['source_pins']:
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(PACKAGE / name, dest)
        for name in UPSTREAM_PINS:
            dest = source / ('include/verified_root.h' if name.startswith('include/') else 'source/' + Path(name).name)
            shutil.copyfile(UPSTREAM / name, dest)
        source_bsd = source / 'source/bsd_init.c'
        text = old_bsd.read_text()
        old = 'int owner = readonly && device_vnode && native_verified_block_root_authorized(device);'
        new = 'int owner = readonly && device_vnode && device == rootdev && native_verified_block_root_authorized(device);'
        require(text.count(old) == 1, 'owner gate site is not unique')
        source_bsd.write_text(text.replace(old, new))
        require(source_bsd.read_text().count('VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, NULL, 0, vfs_context_kernel())') == 1,
                'original Apple root authentication call changed')
        manifest = source / 'owner-manifest.bin'
        key = source / 'owner-public-key.bin'
        if profile['name'] == 'embedded':
            shutil.copyfile(prepared['owner_policy'], manifest)
        shutil.copyfile(prepared['public_key'], key)
        assembly = source / 'owner-policy.S'
        assembly.write_text(policy_assembly(profile['name'], manifest, key))
        for name, digest in profile['source_pins'].items():
            identity(source / name, digest)
        for name, digest in UPSTREAM_PINS.items():
            dest = source / ('include/verified_root.h' if name.startswith('include/') else
                             'source/' + Path(name).name)
            identity(dest, digest)
        if profile['name'] == 'embedded':
            identity(manifest, POLICY_SHA)
        identity(key, PUBLIC_KEY_SHA)
        snapshots = [identity(p) for p in sorted(source.rglob('*')) if p.is_file()]
        compiled = {}
        for name, filename, recipe in [
                ('provider', 'route_a_tb371fc_ufs_iokit.cpp', cpp_recipe),
                ('verified', profile['verified_filename'], cpp_recipe),
                ('vr_parser', 'verified_root.c', c_recipe),
                ('vr_crypto', 'xnu_crypto.c', c_recipe),
                ('bsd_init', 'bsd_init.c', c_recipe)]:
            argv = list(recipe['arguments'])
            require(argv.count(recipe['file']) == 1 and argv.count('-o') == 1, 'ambiguous compile recipe')
            require(not set(argv).intersection({'-MJ', '-MD', '-MMD', '-MF', '-save-temps', '-ftime-trace'}),
                    'compile recipe has unowned output')
            argv[argv.index(recipe['file'])] = str(source / 'source' / filename)
            obj = out / (name + '.o')
            argv[argv.index('-o') + 1] = str(obj)
            argv += ['-DXNU_NATIVE_TB371FC_UFS=1', '-DXNU_NATIVE_TB371FC_UFS_VERIFIED=1']
            argv += manifest_compile_flags(profile, argv)
            argv += ['-I' + str(source / 'include'), '-MMD', '-MF', str(out / (name + '.d'))]
            if name == 'bsd_init':
                for flag, value in [('XNU_OWNER_ROOT_AUDIT', 1), ('XNU_OWNER_ROOT_TRUST', int(args.mode == 'trust'))]:
                    previous_flag = flag + '=0'
                    require(argv.count(previous_flag) == 1, 'default-off build flag not uniquely bound: ' + flag)
                    argv[argv.index(previous_flag)] = flag + '=' + str(value)
            execute(argv, recipe['directory'], out, 'compile-' + name, report)
            object_info = parser.macho_object(obj)
            require(object_info['cpu_subtype'] == 0 and not object_info['has_mod_init_func'],
                    'new object has arm64e ABI or an early static constructor')
            if name == 'provider':
                require(set(object_info['family_undefined']) == builder.FAMILY_IMPORTS, 'provider family ABI changed')
            write(out / (name + '-object.json'), object_info)
            compiled[name] = identity(obj)
        obj = out / 'policy.o'
        argv = [cpp_recipe['arguments'][0], '--target=arm64-apple-ios27.0.0', '-mcpu=generic',
                '-x', 'assembler', '-c', str(assembly), '-o', str(obj)]
        execute(argv, cpp_recipe['directory'], out, 'compile-policy', report)
        policy_info = parser.macho_object(obj)
        require(policy_info['cpu_subtype'] == 0 and not policy_info['has_mod_init_func'],
                'policy object is not ordinary ARM64 data without constructors')
        compiled['policy'] = identity(obj)
        original_lines = (BASE / 'native.filelist').read_text().splitlines()
        old_bsd_objects = [p for p in original_lines if Path(p).name == 'bsd_init.o']
        require(len(old_bsd_objects) == 1 and original_lines.count(str(S / 'provider.o')) == 1,
                'original objects are ambiguous')
        replacements = {old_bsd_objects[0]: compiled['bsd_init']['path'], str(S / 'provider.o'): compiled['provider']['path']}
        lines = [replacements.get(p, p) for p in original_lines]
        lines += [compiled[name]['path'] for name in ['verified', 'vr_parser', 'vr_crypto', 'policy']]
        filelist = out / 'native.filelist'
        filelist.write_text('\n'.join(lines) + '\n')
        previous = json.loads((BASE / 'link.json').read_text())['command']
        argv = list(previous['argv'])
        require(argv.count('-o') == argv.count('-filelist') == 1, 'link recipe outputs ambiguous')
        kernel = out / 'kernel.fileset-input.macho'
        argv[argv.index('-o') + 1] = str(kernel)
        argv[argv.index('-filelist') + 1] = str(filelist)
        maps = [i for i, word in enumerate(argv) if word.startswith('-Wl,-map,')]
        require(len(maps) == 1, 'link map output ambiguous')
        argv[maps[0]] = '-Wl,-map,' + str(out / 'kernel.map')
        tmp = out / 'tmp'
        tmp.mkdir()
        env = dict(previous['environment'], TMPDIR=str(tmp), TMP=str(tmp), TEMP=str(tmp))
        write(out / 'link.json', dict(command=dict(argv=argv, cwd=previous['cwd'], environment=env)))
        inputs = [identity(path) for path in platform.link_inputs(argv, lines)]
        write(out / 'link-inputs-before.json', inputs)
        execute(argv, previous['cwd'], out, 'link', report, env)
        symbols = common.defined_symbols(kernel)
        old_symbols = common.defined_symbols(BASE / 'kernel.fileset-input.macho')
        def shape(item):
            section = item['section']
            return (item['kind'], None if section is None else
                    (section['segment'], section['name'], section['flags']))
        require(not (set(old_symbols) - set(symbols)), 'old native symbol definitions lost')
        for name, items in old_symbols.items():
            require(not (Counter(map(shape, items)) - Counter(map(shape, symbols.get(name, [])))),
                    'old symbol binding/section changed: ' + name)
        blob = kernel.read_bytes()
        require(len(blob) >= 32 and struct.unpack_from('<IIII', blob, 0) == (0xfeedfacf, 0x100000c, 0, 2),
                'linked native is not ordinary ARM64 MH_EXECUTE')
        command_offset = 32
        commands_end = 32 + struct.unpack_from('<I', blob, 20)[0]
        require(commands_end <= len(blob), 'linked Mach-O load commands exceed file')
        text_segments = 0
        read_only_text = False
        for _ in range(struct.unpack_from('<I', blob, 16)[0]):
            require(command_offset + 8 <= commands_end, 'truncated linked load command')
            command, command_size = struct.unpack_from('<II', blob, command_offset)
            require(command_size >= 8 and command_offset + command_size <= commands_end, 'invalid linked load command')
            if command == 0x19 and blob[command_offset + 8:command_offset + 24].split(b'\0')[0] == b'__TEXT':
                require(command_size >= 72, 'truncated linked segment command')
                text_segments += 1
                maxprot, initprot = struct.unpack_from('<ii', blob, command_offset + 56)
                read_only_text = maxprot == initprot == 1
            command_offset += command_size
        require(command_offset == commands_end and text_segments == 1 and read_only_text,
                'policy constants require one read-only non-executable __TEXT segment')
        policy_inputs = [('_route_a_ufs_owner_public_key', key)]
        if profile['name'] == 'embedded':
            policy_inputs.insert(0, ('_route_a_ufs_owner_manifest', manifest))
        for name, payload in policy_inputs:
            definitions = symbols.get(name, [])
            require(len(definitions) == 1 and definitions[0]['section']['segment'] == '__TEXT',
                    'policy data is not immutable kernel data: ' + name)
            item = definitions[0]
            require(item['section']['name'] == '__const' and item['section']['flags'] & 0x80000400 == 0,
                    'policy section must contain regular data, not instruction attributes')
            relative = item['value'] - item['section']['address']
            require(0 <= relative <= item['section']['size'] - payload.stat().st_size,
                    'policy payload exceeds its constant section')
            offset = item['section']['offset'] + relative
            require(0 <= offset <= len(blob) - payload.stat().st_size, 'policy payload exceeds linked file')
            require(blob[offset:offset + payload.stat().st_size] == payload.read_bytes(), 'embedded policy input changed')
        if profile['name'] == 'embedded':
            require(len(symbols.get('_route_a_ufs_owner_manifest_end', [])) == 1, 'policy end symbol is not unique')
            end_section = symbols['_route_a_ufs_owner_manifest_end'][0]['section']
            require(end_section is not None and end_section['segment'] == '__TEXT' and
                    end_section['name'] == '__const' and end_section['flags'] & 0x80000400 == 0,
                    'policy end symbol is outside immutable non-executable constant data')
            require(symbols['_route_a_ufs_owner_manifest_end'][0]['value'] - symbols['_route_a_ufs_owner_manifest'][0]['value'] ==
                    manifest.stat().st_size, 'embedded policy extent differs')
        else:
            require('_route_a_ufs_owner_manifest' not in symbols and
                    '_route_a_ufs_owner_manifest_end' not in symbols,
                    'firmware build must not contain an embedded manifest fallback')
            report.update(requires_manifest_firmware_payload='OwnerRootManifest',
                          manifest_private_snapshot_before_authentication=True,
                          independent_public_key_only_embedded=True,
                          manifest_firmware_geometry=dict(image_bytes=IMAGE_BYTES, block_bytes=4096,
                              manifest_bytes=POLICY_BYTES, alignment_bytes=16384),
                          manifest_embedded_fallback_present=False)
        for name in ['_native_verified_block_root_authorized', '_RouteATb371fcUfsVerifiedRead', '_vr_open',
                     '_vr_verify_block', '_vr_xnu_crypto', '_native_owner_root_checkpoint']:
            require(len(symbols.get(name, [])) == 1, 'real owner implementation missing: ' + name)
        unchanged(protected)
        unchanged(before)
        unchanged(inputs)
        unchanged(snapshots)
        report.update(status='linked-pending-fileset-import-binding', kernel=identity(kernel),
                      all_prior_symbols_bindings_sections_preserved=True, objects=compiled,
                      baseline_link_inputs_unchanged=len(before), link_inputs_unchanged=len(inputs),
                      protected_inputs=protected, input_snapshot=snapshots, replaced_objects=replacements,
                      mounted_device_equals_selected_root_required=True)
    except BaseException as error:
        report.update(status='failed', error=repr(error))
        raise
    finally:
        report['finished'] = time.time()
        write(out / 'report.json', report)
        print(json.dumps({k: report.get(k) for k in ['status', 'error', 'kernel', 'mode', 'finished']}))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name, help_text in (
        ('baseline-stage', 'External fixed native-iostorage002 stage, including link/ and inputs/.'),
        ('prepared-build-root', 'Existing prepared kernel-build root containing build/xnu and .cache/xnu-work.'),
        ('verified-root-source', 'External VerifiedRoot checkout at the fixed 974f043d commit.'),
        ('owner-policy', 'Existing fixed signed manifest; no signing is performed.'),
        ('trusted-public-key', 'Independent existing 395-byte public trust anchor; never obtained from policy or disk.'),
        ('verification-receipt', 'Exact existing C verification receipt; the CLI does not create one.'),
        ('output', 'Fresh directory under an existing scratch parent, outside input and Git trees.'),
    ):
        parser.add_argument('--' + name, type=Path, required=True, help=help_text)
    parser.add_argument('--source-package', type=Path,
                        default=Path(__file__).resolve().parent / 'route_a_tb371fc_owner_root',
                        help='Pinned source/include package (default: sibling route_a_tb371fc_owner_root).')
    parser.add_argument('--common-scripts', type=Path, default=Path(__file__).resolve().parent,
                        help='Pinned existing Route A support scripts (default: this scripts directory).')
    parser.add_argument('--mode', choices=('audit', 'trust'), default='audit',
                        help='audit keeps owner trust disabled; trust explicitly enables the existing development gate.')
    parser.add_argument('--manifest-source', choices=('embedded', 'firmware'), default='embedded',
                        help='embedded preserves the original build; firmware requires a separate OwnerRootManifest boot payload.')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        prepared = preflight(args)
        build(args, prepared)
    except Exception as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
