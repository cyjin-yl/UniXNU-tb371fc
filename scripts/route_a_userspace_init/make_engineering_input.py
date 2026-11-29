#!/usr/bin/env python3
"""Make an explicit DEVELOPMENT boot trust-cache input for the self-owned init.

An independently verified original static module is mandatory and stays byte
identical. The owner's one-entry module is always second (Engineering), never
the first Static module. This does not load a cache or claim Apple platform trust.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid
from verify_static_macho import verify

CANONICAL_NATIVE = '15db725e2992a56354e7ad9912230b1d8236c2563913fe74d4b6d8d114ee70c3'
MANIFEST_DIGEST = '5b833188b0b3df1095af18c795d616542489369f53ba4f731986140b893dd9a54d03b0b95aad5762b0020aeb9376f8a5'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def make(static, receipt, init, native):
    if receipt.get('status') != 'qualified-original-member':
        raise ValueError('Original static input has not passed extraction qualification')
    if not receipt.get('manifest_digest_verified') or not receipt.get('zip_crc_verified'):
        raise ValueError('Missing original member validation')
    if receipt.get('expected_manifest_sha384') != MANIFEST_DIGEST:
        raise ValueError('Wrong original OS static trust-cache input')
    if sha(static) != receipt['module_sha256'] or len(static) != receipt['module_bytes']:
        raise ValueError('Original module changed')
    if native.get('native_sha256') != CANONICAL_NATIVE or native.get('configuration') != {
            'second_static': False, 'engineering': True, 'legacy': False}:
        raise ValueError('Unqualified DEVELOPMENT cache-type interpretation')
    verified = verify(init)
    digest = bytes.fromhex(verified['cdhash'])
    identity = uuid.uuid5(uuid.NAMESPACE_URL,
                         'https://github.com/cyjin-yl/UniXNU/owner-init/11e00/' + digest.hex())
    # RawTypes.h: Module1 24-byte header, followed by 22-byte entries.
    # No AMFI entitlement, launch constraint, platform flag or CMS is fabricated.
    engineering = struct.pack('<I16sI20sBB', 1, identity.bytes, 1, digest, 2, 0)
    first = 16
    second = (first + len(static) + 15) & ~15
    combined = struct.pack('<III', 2, first, second).ljust(first, b'\0')
    combined += static
    combined = combined.ljust(second, b'\0') + engineering
    assert combined[first:first + len(static)] == static
    assert combined[second:] == engineering
    report = {
        'schema': 'owner-development-engineering-trustcache-input-v1',
        'original_build': '24A446', 'original_static_unmodified': True,
        'original_static_sha256': sha(static),
        'original_source_manifest_sha384': MANIFEST_DIGEST,
        'module_types_by_existing_native_loader': ['Static', 'Engineering'],
        'engineering_cache': {'uuid': str(identity), 'version': 1,
                              'num_entries': 1, 'hash_type': 2, 'entry_flags': 0,
                              'sha256': sha(engineering), 'cdhash': digest.hex(),
                              'bytes': len(engineering)},
        'init_sha256': sha(init),
        'combined': {'sha256': sha(combined), 'bytes': len(combined),
                     'offsets': [first, second]},
        'native_contract_sha256': CANONICAL_NATIVE,
        'adt': {'node': '/chosen/memory-map', 'property': 'TrustCache',
                'layout': 'little-endian uint64 physical_address, uint64 length',
                'length': len(combined), 'physical_address': None},
        'existing_development_policy_used': True,
        'kernel_security_checks_changed': False,
        'kernel_or_bootdriver_edited': False,
        'apple_platform_identity_claimed': False,
        'cms_or_im4m_created': False,
        'guest_loaded': False,
        'amfi_acceptance_verified': False,
    }
    return engineering, combined, report


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--static-module', required=True, type=Path)
    p.add_argument('--static-receipt', required=True, type=Path)
    p.add_argument('--init', required=True, type=Path)
    p.add_argument('--native-contract', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    a = p.parse_args()
    static = a.static_module.read_bytes()
    receipt = json.loads(a.static_receipt.read_bytes())
    native = json.loads(a.native_contract.read_bytes())
    init = a.init.read_bytes()
    engineering, combined, report = make(static, receipt, init, native)
    negative = []
    bad = bytearray(static)
    bad[-1] ^= 1
    for name, s, n in [('changed-original', bytes(bad), native),
                       ('wrong-native-policy', static,
                        dict(native, configuration={'second_static': True,
                              'engineering': False, 'legacy': False}))]:
        try:
            make(s, receipt, init, n)
        except ValueError as error:
            negative.append({'case': name, 'rejected': True, 'reason': str(error)})
        else:
            raise AssertionError('Unsafe boot input accepted')
    report['negative_guard_checks'] = negative
    a.out.mkdir(exist_ok=False)
    (a.out / 'owner-init.engineering.tc').write_bytes(engineering)
    (a.out / 'TrustCache.bin').write_bytes(combined)
    (a.out / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
