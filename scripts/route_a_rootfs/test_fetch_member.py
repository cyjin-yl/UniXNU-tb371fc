# SPDX-License-Identifier: MIT
import hashlib
import io
import copy
from pathlib import Path
import tempfile
import unittest
import zipfile
import zlib

import fetch_member as f


class Response(io.BytesIO):
    status = 206

    def __init__(self, body, start, total, etag='"original"'):
        super().__init__(body)
        self.headers = {'Content-Range': f'bytes {start}-{start+len(body)-1}/{total}',
                        'Content-Length': str(len(body)), 'ETag': etag,
                        'Last-Modified': 'Thu, 01 Jan 1970 00:00:00 GMT'}


class StoredMemberTests(unittest.TestCase):
    def test_exact_variant_distinguishes_the_same_device_recovery_os(self):
        def identity(variant, name):
            return {'Info': {'DeviceClass': 'test', 'Variant': variant},
                    'Manifest': {'OS': {'Info': {'Path': name}, 'Digest': bytes(48)}}}
        erase = identity('Customer Erase Install (IPSW)', 'full.aea')
        recovery = identity('Recovery Customer Install', 'recovery.aea')
        data = {'BuildIdentities': [erase, recovery]}
        self.assertEqual(f.select_component(data, 'test', 'Customer Erase Install (IPSW)', 'OS')[0], 'full.aea')
        self.assertEqual(f.select_component(data, 'test', 'Recovery Customer Install', 'OS')[0], 'recovery.aea')
        with self.assertRaisesRegex(ValueError, 'select one'):
            f.select_component(data, 'test', 'missing', 'OS')
        with self.assertRaisesRegex(ValueError, 'no requested component'):
            f.select_component(data, 'test', 'Recovery Customer Install', 'Cryptex1,SystemOS')
        data['BuildIdentities'].append(erase)
        with self.assertRaisesRegex(ValueError, 'select one'):
            f.select_component(data, 'test', 'Customer Erase Install (IPSW)', 'OS')

    def source(self, payload=b'original complete member\0\xff', compression=zipfile.ZIP_STORED):
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, 'w', compression=compression) as archive:
            archive.writestr('other.txt', b'not requested')
            archive.writestr('original.dmg.aea', payload)
        raw = blob.getvalue()
        calls = []

        def open_range(request, **kwargs):
            start, end = map(int, request.headers['Range'][6:].split('-'))
            calls.append(dict(request.headers))
            return Response(raw[start:end+1], start, len(raw))

        return f.Ranges('https://example.invalid/original.ipsw', len(raw), None, opener=open_range), payload, calls

    def test_complete_member_is_checked_against_zip_and_manifest_before_publication(self):
        source, payload, calls = self.source()
        geometry = f.member_geometry(source, 'original.dmg.aea')
        self.assertEqual(geometry['bytes'], len(payload))
        self.assertEqual(geometry['crc32'], zlib.crc32(payload))
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'original.aea'
            progress = []
            result = f.stream_member(source, geometry, output, hashlib.sha384(payload).digest(), progress.append)
            self.assertEqual(output.read_bytes(), payload)
            self.assertFalse(output.with_name(output.name + '.partial').exists())
            self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
            self.assertEqual(progress, [len(payload)])
            self.assertTrue(all(c.get('If-match') == '"original"' for c in calls[1:]))

    def test_digest_crc_and_truncated_response_each_leave_only_partial_media(self):
        for corruption in ('digest', 'crc', 'truncated'):
            with self.subTest(corruption=corruption), tempfile.TemporaryDirectory() as temporary:
                source, payload, _ = self.source()
                geometry = f.member_geometry(source, 'original.dmg.aea')
                digest = hashlib.sha384(payload).digest()
                if corruption == 'digest':
                    digest = bytes(48)
                elif corruption == 'crc':
                    geometry['crc32'] ^= 1
                else:
                    prior = source.opener

                    def truncated(request, **kwargs):
                        response = prior(request, **kwargs)
                        data = response.getvalue()[:-1]
                        bad = Response(data, geometry['offset'], source.size)
                        bad.headers = response.headers
                        return bad

                    source.opener = truncated
                output = Path(temporary) / 'member.aea'
                with self.assertRaises(ValueError):
                    f.stream_member(source, geometry, output, digest, lambda _: None)
                self.assertFalse(output.exists())
                self.assertTrue(output.with_name(output.name + '.partial').exists())

    def test_changed_archive_generation_and_wrong_range_are_rejected(self):
        source, _, _ = self.source()
        source.read(1)
        prior = source.opener

        def changed(request, **kwargs):
            response = prior(request, **kwargs)
            response.headers['ETag'] = '"changed"'
            return response

        source.opener = changed
        with self.assertRaisesRegex(ValueError, 'generation changed'):
            source.read(1)

        def wrong_range(request, **kwargs):
            response = prior(request, **kwargs)
            response.headers['Content-Range'] = 'bytes 0-0/1'
            return response

        source.opener = wrong_range
        with self.assertRaisesRegex(ValueError, 'Content-Range'):
            source.read(1)

    def test_missing_member_and_existing_output_are_rejected(self):
        source, payload, _ = self.source()
        with self.assertRaisesRegex(ValueError, 'absent or duplicated'):
            f.member_geometry(source, 'missing')
        geometry = f.member_geometry(source, 'original.dmg.aea')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'member.aea'
            output.write_bytes(b'keep original')
            with self.assertRaisesRegex(ValueError, 'already exists'):
                f.stream_member(source, geometry, output, hashlib.sha384(payload).digest(), lambda _: None)
            self.assertEqual(output.read_bytes(), b'keep original')

    def plaintext_fixture(self, directory, raw=b'complete decoded AEA plaintext'):
        directory.mkdir()
        (directory / 'root.apfs').write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        return raw, {'schema': 'route-a-rootfs-export-v1', 'complete': True, 'mode': 'raw-apfs',
            'input': {'AEA': True, 'UDIF': False, 'DecodedImageBytes': len(raw), 'APFSBytes': len(raw)},
            'artifacts': [{'Name': 'root.apfs', 'Bytes': len(raw), 'SHA256': digest}],
            'raw_apfs_sha256': digest}

    def test_plaintext_domain_does_not_confuse_ciphertext_and_manifest_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plaintext, receipt = self.plaintext_fixture(root / 'decoded')
            ciphertext = b'AEA1' + b'original encrypted bytes are retained'
            source, _, _ = self.source(ciphertext)
            geometry = f.member_geometry(source, 'original.dmg.aea')
            expected = hashlib.sha384(plaintext).digest()
            self.assertNotEqual(hashlib.sha384(ciphertext).digest(), expected)
            def verifier(partial, digest):
                self.assertEqual(partial.read_bytes(), ciphertext)
                return f.plaintext_digest(root / 'decoded', receipt, digest)
            out = root / 'original.aea'
            result = f.stream_member(source, geometry, out, expected, lambda _: None,
                                     digest_domain='aea-plaintext', plaintext_verifier=verifier)
            self.assertEqual(out.read_bytes(), ciphertext)
            self.assertEqual(result['sha384'], hashlib.sha384(ciphertext).hexdigest())
            self.assertEqual(result['manifest_digest'], {'domain': 'aea-plaintext',
                'sha384': expected.hex(), 'verified': True})
            self.assertFalse(result['plaintext']['apple_root_authentication_verified'])

    def test_udif_subset_incomplete_or_stale_export_cannot_be_a_plaintext_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'decoded'
            plaintext, original = self.plaintext_fixture(directory)
            for defect in ('udif', 'not-aea', 'subset', 'incomplete', 'wrong-artifact', 'wrong-hash'):
                with self.subTest(defect=defect):
                    value = copy.deepcopy(original)
                    if defect == 'udif': value['input']['UDIF'] = True
                    elif defect == 'not-aea': value['input']['AEA'] = False
                    elif defect == 'subset': value['input']['DecodedImageBytes'] += 512
                    elif defect == 'incomplete': value['complete'] = False
                    elif defect == 'wrong-artifact': value['artifacts'][0]['Name'] = 'other'
                    else: value['raw_apfs_sha256'] = '0' * 64
                    with self.assertRaises(ValueError):
                        f.plaintext_digest(directory, value, hashlib.sha384(plaintext).digest())
            with self.assertRaisesRegex(ValueError, 'BuildManifest SHA-384 mismatch'):
                f.plaintext_digest(directory, original, bytes(48))

    def test_plaintext_failure_or_changed_ciphertext_never_promotes_original_media(self):
        for defect in ('digest', 'mutation', 'not-aea'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                payload = b'AEA1ciphertext' if defect != 'not-aea' else b'wrong magic'
                source, _, _ = self.source(payload)
                geometry = f.member_geometry(source, 'original.dmg.aea')
                def verifier(partial, expected):
                    if defect == 'mutation': partial.write_bytes(payload + b'changed')
                    return {'sha384': ('0' * 96 if defect == 'digest' else expected.hex())}
                output = directory / 'original.aea'
                with self.assertRaises(ValueError):
                    f.stream_member(source, geometry, output, bytes.fromhex('11' * 48), lambda _: None,
                                    digest_domain='aea-plaintext', plaintext_verifier=verifier)
                self.assertFalse(output.exists())
                self.assertTrue(output.with_name(output.name + '.partial').exists())

    def test_plaintext_domain_requires_explicit_verifier_and_reader_pin(self):
        source, payload, _ = self.source()
        geometry = f.member_geometry(source, 'original.dmg.aea')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'member.aea'
            with self.assertRaisesRegex(ValueError, 'requires the authenticated reader'):
                f.stream_member(source, geometry, output, bytes(48), lambda _: None,
                                digest_domain='aea-plaintext')
            self.assertFalse(output.exists())
            reader = Path(temporary) / 'reader'; reader.write_bytes(b'pinned executable')
            with self.assertRaisesRegex(ValueError, 'reader identity differs'):
                f.authenticated_plaintext_verifier(reader, '0' * 64,
                                                  Path(temporary) / 'decoded', 1000, 1000)

    def test_deflated_member_recovers_full_original_bytes_and_both_hash_domains(self):
        payload = bytes(range(256)) * ((9 << 20) // 256) + b'end'
        source, _, _ = self.source(payload, zipfile.ZIP_DEFLATED)
        geometry = f.member_geometry(source, 'original.dmg.aea')
        self.assertEqual(geometry['zip_compression_method'], zipfile.ZIP_DEFLATED)
        self.assertLess(geometry['zip_compressed_bytes'], len(payload) // 100)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'original.dmg'
            result = f.stream_member(source, geometry, output, hashlib.sha384(payload).digest(), lambda _: None)
            self.assertEqual(output.read_bytes(), payload)
            self.assertEqual(result['sha256'], hashlib.sha256(payload).hexdigest())
            self.assertEqual(result['crc32'], zlib.crc32(payload))
            self.assertEqual(result['zip_compressed_bytes'], geometry['zip_compressed_bytes'])
            self.assertNotEqual(result['zip_compressed_sha256'], result['sha256'])

    def test_deflated_short_long_trailing_truncated_and_wrong_crc_never_publish(self):
        payload = b'real member' * 10000
        for defect in ('small-size', 'large-size', 'trailing', 'truncated', 'crc', 'digest'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temporary:
                source, _, _ = self.source(payload, zipfile.ZIP_DEFLATED)
                geometry = f.member_geometry(source, 'original.dmg.aea')
                expected = hashlib.sha384(payload).digest()
                if defect == 'small-size': geometry['bytes'] -= 1
                elif defect == 'large-size': geometry['bytes'] += 1
                elif defect == 'trailing': geometry['zip_compressed_bytes'] += 1
                elif defect == 'truncated': geometry['zip_compressed_bytes'] -= 1
                elif defect == 'crc': geometry['crc32'] ^= 1
                else: expected = bytes(48)
                output = Path(temporary) / 'original.dmg'
                with self.assertRaises(ValueError):
                    f.stream_member(source, geometry, output, expected, lambda _: None)
                self.assertFalse(output.exists())
                self.assertTrue(output.with_name(output.name + '.partial').is_file())
                self.assertLessEqual(output.with_name(output.name + '.partial').stat().st_size, geometry['bytes'])

    def test_deflated_corruption_and_unsupported_compression_are_rejected(self):
        source, payload, _ = self.source(b'some actual payload' * 100, zipfile.ZIP_DEFLATED)
        geometry = f.member_geometry(source, 'original.dmg.aea')
        prior = source.opener
        def broken(request, **kwargs):
            response = prior(request, **kwargs)
            data = bytearray(response.getvalue())
            data[0] = 0xff  # Reserved DEFLATE block type.
            replacement = Response(bytes(data), geometry['offset'], source.size)
            replacement.headers = response.headers
            return replacement
        source.opener = broken
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'original.dmg'
            with self.assertRaisesRegex(ValueError, 'invalid raw-DEFLATE'):
                f.stream_member(source, geometry, output, hashlib.sha384(payload).digest(), lambda _: None)
            self.assertFalse(output.exists())
        source, _, _ = self.source(b'not an accepted encoding', zipfile.ZIP_BZIP2)
        with self.assertRaisesRegex(ValueError, 'unsupported ZIP compression'):
            f.member_geometry(source, 'original.dmg.aea')


if __name__ == '__main__':
    unittest.main()
