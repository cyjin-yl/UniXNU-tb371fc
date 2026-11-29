#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fetch one original IPSW member and verify its explicit digest domain.

Ordinary members use the complete member bytes. AEA media whose BuildManifest
digest covers plaintext require the pinned authenticated reader and an exact
full-plaintext output. ZIP CRC is always checked against the encrypted member.
Neither an AEA prologue hash nor a raw-APFS hash after UDIF decompression is a
substitute for that plaintext digest. Original encrypted media are preserved.
Stored and raw-DEFLATE ZIP members are supported; ZIP decompression recovers
the original member before its CRC and selected manifest digest are checked.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import ssl
import struct
import subprocess
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import zipfile
import zlib


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Ranges(io.RawIOBase):
    def __init__(self, url, size, context, *, opener=urlopen):
        parsed = urlsplit(url)
        require(parsed.scheme == 'https' and parsed.netloc and
                parsed.username is None and parsed.password is None,
                'an explicit HTTPS URL without credentials is required')
        require(size > 0, 'positive, pinned outer archive size required')
        self.url, self.size, self.context, self.opener = url, size, context, opener
        self.position = self.metadata_bytes = 0
        self.etag = self.modified = None
        self.requests = []

    def open_range(self, start, length):
        require(0 <= start < self.size and 0 < length <= self.size - start,
                'range leaves the pinned archive')
        headers = {'Range': f'bytes={start}-{start+length-1}', 'Accept-Encoding': 'identity'}
        if self.etag:
            headers['If-Match'] = self.etag
        elif self.modified:
            headers['If-Unmodified-Since'] = self.modified
        response = self.opener(Request(self.url, headers=headers), context=self.context, timeout=90)
        try:
            require(response.status == 206, 'server did not return a partial response')
            require(response.headers.get('Content-Range') == f'bytes {start}-{start+length-1}/{self.size}',
                    'Content-Range differs from the pinned request')
            require(response.headers.get('Content-Length') == str(length), 'range length differs')
            require(response.headers.get('Content-Encoding', 'identity').lower() == 'identity',
                    'encoded HTTP range is not an archive byte range')
            etag = response.headers.get('ETag')
            modified = response.headers.get('Last-Modified')
            if self.requests:
                require((not self.etag or etag == self.etag) and
                        (not self.modified or modified == self.modified), 'archive generation changed')
            else:
                self.etag = etag if etag and not etag.startswith('W/') else None
                self.modified = modified
                require(self.etag or self.modified, 'server supplies no immutable-range validator')
            self.requests.append({'start': start, 'bytes': length, 'status': 206})
            return response
        except BaseException:
            response.close()
            raise

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        require(whence in (0, 1, 2), 'invalid seek origin')
        value = offset + (0 if whence == 0 else self.position if whence == 1 else self.size)
        require(0 <= value <= self.size, 'metadata seek leaves archive')
        self.position = value
        return value

    def read(self, count=-1):
        count = self.size - self.position if count < 0 else min(count, self.size - self.position)
        require(count <= (16 << 20) - self.metadata_bytes, 'ZIP metadata read budget exceeded')
        if count == 0:
            return b''
        with self.open_range(self.position, count) as response:
            result = response.read(count + 1)
        require(len(result) == count, 'truncated or overlong ZIP metadata range')
        self.position += count
        self.metadata_bytes += count
        return result


def member_geometry(source, name):
    path = PurePosixPath(name)
    require(not path.is_absolute() and all(p not in ('', '.', '..') for p in path.parts),
            'noncanonical manifest member')
    with zipfile.ZipFile(source) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename == name]
        require(len(matches) == 1, 'manifest member is absent or duplicated')
        entry = matches[0]
        require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                not entry.flag_bits & (1 | 64), 'unsupported ZIP compression or encrypted member')
        require(entry.compress_type != zipfile.ZIP_STORED or entry.file_size == entry.compress_size,
                'stored ZIP member sizes differ')
        source.seek(entry.header_offset)
        header = source.read(30)
        require(header[:4] == b'PK\x03\x04', 'invalid local ZIP header')
        flags, method = struct.unpack_from('<HH', header, 6)
        name_size, extra_size = struct.unpack_from('<HH', header, 26)
        require(flags == entry.flag_bits and method == entry.compress_type,
                'local/central ZIP flags or method differ')
        raw_name = source.read(name_size)
        require(raw_name.decode('utf-8' if flags & 0x800 else 'cp437') == name,
                'local/central ZIP names differ')
        offset = entry.header_offset + 30 + name_size + extra_size
        require(entry.file_size > 0 and entry.compress_size > 0 and 0 <= offset < source.size and
                entry.compress_size <= source.size - offset, 'member leaves the archive')
        return {'member': name, 'offset': offset, 'bytes': entry.file_size,
                'zip_compressed_bytes': entry.compress_size,
                'zip_compression_method': entry.compress_type, 'crc32': entry.CRC}


def generation(path):
    value = path.stat()
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def stream_member(source, geometry, output, expected_sha384, progress, *,
                  digest_domain='member', plaintext_verifier=None):
    """Publish only after ZIP and the selected complete digest domain agree."""
    require(len(expected_sha384) == 48, 'BuildManifest component digest must be SHA-384')
    require(digest_domain in ('member', 'aea-plaintext'), 'unknown manifest digest domain')
    require((digest_domain == 'aea-plaintext') == callable(plaintext_verifier),
            'AEA plaintext verification requires the authenticated reader')
    method, compressed_bytes = geometry['zip_compression_method'], geometry['zip_compressed_bytes']
    require(method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and compressed_bytes > 0 and
            geometry['bytes'] > 0, 'unsupported ZIP stream geometry')
    require(method != zipfile.ZIP_STORED or compressed_bytes == geometry['bytes'],
            'stored ZIP member sizes differ')
    require(0 <= geometry['offset'] < source.size and compressed_bytes <= source.size - geometry['offset'],
            'ZIP compressed extent leaves archive')
    partial = output.with_name(output.name + '.partial')
    sha384, sha256, compressed_sha256 = hashlib.sha384(), hashlib.sha256(), hashlib.sha256()
    crc, written, fetched = 0, 0, 0
    inflater = zlib.decompressobj(-zlib.MAX_WBITS) if method == zipfile.ZIP_DEFLATED else None
    require(not output.exists() and not output.is_symlink(), 'final output already exists')
    with partial.open('xb') as target:
        def emit(data):
            nonlocal written, crc
            require(len(data) <= geometry['bytes'] - written, 'ZIP output exceeds declared member size')
            target.write(data)
            sha384.update(data)
            sha256.update(data)
            crc = zlib.crc32(data, crc)
            written += len(data)

        while fetched < compressed_bytes:
            take = min(64 << 20, compressed_bytes - fetched)
            with source.open_range(geometry['offset'] + fetched, take) as response:
                remaining = take
                while remaining:
                    data = response.read(min(4 << 20, remaining))
                    require(data and len(data) <= remaining, 'truncated member range')
                    compressed_sha256.update(data)
                    fetched += len(data)
                    remaining -= len(data)
                    if inflater is None:
                        emit(data)
                        continue
                    pending = data
                    while True:
                        # A one-byte excess detects an understated ZIP output
                        # length without allocating or writing an oversized file.
                        limit = min(4 << 20, geometry['bytes'] - written + 1)
                        try:
                            block = inflater.decompress(pending, limit)
                        except zlib.error as error:
                            raise ValueError('invalid raw-DEFLATE member') from error
                        emit(block)
                        require(not inflater.unused_data, 'trailing bytes after raw-DEFLATE stream')
                        tail = inflater.unconsumed_tail
                        if tail:
                            require(block or len(tail) < len(pending), 'raw-DEFLATE stream made no progress')
                            pending = tail
                        elif len(block) == limit:
                            # Drain only through bounded decompress(), never
                            # an unbounded flush of a highly compressible file.
                            pending = b''
                        else:
                            break
            progress(written)
        if inflater is not None:
            require(inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail,
                    'incomplete raw-DEFLATE member')
        require(written == geometry['bytes'], 'decoded ZIP member length mismatch')
        target.flush()
        os.fsync(target.fileno())
    require(crc == geometry['crc32'], 'original member ZIP CRC32 mismatch')
    require(partial.stat().st_size == geometry['bytes'], 'original member length mismatch')
    result = {'bytes': written, 'sha256': sha256.hexdigest(), 'sha384': sha384.hexdigest(), 'crc32': crc,
              'zip_compression_method': method, 'zip_compressed_bytes': fetched,
              'zip_compressed_sha256': compressed_sha256.hexdigest()}
    if digest_domain == 'member':
        require(sha384.digest() == expected_sha384, 'original member BuildManifest SHA-384 mismatch')
    else:
        with partial.open('rb') as stream:
            require(stream.read(4) == b'AEA1', 'plaintext digest mode requires an actual AEA member')
        before = generation(partial)
        result['plaintext'] = plaintext_verifier(partial, expected_sha384)
        require(generation(partial) == before, 'AEA member changed during plaintext verification')
        require(result['plaintext']['sha384'] == expected_sha384.hex(),
                'authenticated plaintext BuildManifest SHA-384 mismatch')
    result['manifest_digest'] = {'domain': digest_domain, 'sha384': expected_sha384.hex(), 'verified': True}
    partial.rename(output)
    return result


def plaintext_digest(decoded, result, expected_sha384):
    """Accept raw export as plaintext only when no inner container was decoded."""
    require(result.get('schema') == 'route-a-rootfs-export-v1' and
            result.get('complete') is True and result.get('mode') == 'raw-apfs',
            'authenticated reader did not complete a raw export')
    info = result['input']
    require(info['AEA'] is True and info['UDIF'] is False,
            'raw APFS is not the complete AEA plaintext domain')
    raw = decoded / 'root.apfs'
    require(raw.is_file() and not raw.is_symlink(), 'missing original plaintext')
    before = generation(raw)
    require(before[2] == info['DecodedImageBytes'] == info['APFSBytes'],
            'raw APFS export is a subset of AEA plaintext')
    entries = result['artifacts']
    require(len(entries) == 1 and entries[0]['Name'] == 'root.apfs' and
            entries[0]['Bytes'] == before[2], 'unexpected plaintext export artifact')
    sha256, sha384 = hashlib.sha256(), hashlib.sha384()
    with raw.open('rb') as stream:
        while block := stream.read(8 << 20):
            sha256.update(block)
            sha384.update(block)
    require(generation(raw) == before, 'plaintext changed while hashing')
    require(sha256.hexdigest() == entries[0]['SHA256'] == result['raw_apfs_sha256'],
            'plaintext hash differs from authenticated reader output')
    require(sha384.digest() == expected_sha384, 'authenticated plaintext BuildManifest SHA-384 mismatch')
    return {'path': str(raw), 'bytes': before[2], 'sha256': sha256.hexdigest(),
            'sha384': sha384.hexdigest(), 'generation': list(before),
            'aea_authenticated_decode_complete': True, 'udif_decoded': False,
            'global_volume_seal_verified': False, 'apple_root_authentication_verified': False}


def authenticated_plaintext_verifier(reader, reader_sha256, decoded, max_bytes,
                                    max_read_bytes, *, ca_file=None):
    """Pin the real decoder; preserve its complete output and failure receipt."""
    require(len(reader_sha256) == 64 and all(c in '0123456789abcdef' for c in reader_sha256),
            'a lowercase SHA-256 pin for the reader is required')
    require(max_bytes > 0 and max_read_bytes > 0, 'positive plaintext budgets are required')
    require(reader.is_file() and not reader.is_symlink(), 'reader must be a regular file')
    require(hashlib.sha256(reader.read_bytes()).hexdigest() == reader_sha256, 'reader identity differs')

    def verify(partial, expected):
        before = generation(reader)
        require(hashlib.sha256(reader.read_bytes()).hexdigest() == reader_sha256, 'reader changed')
        require(not decoded.exists() and not decoded.is_symlink(), 'fresh decoded output required')
        argv = [str(reader), '--local', str(partial), '--mode', 'raw-apfs', '--output', str(decoded),
                '--max-output-bytes', str(max_bytes), '--max-read-bytes', str(max_read_bytes)]
        environment = dict(os.environ, GOMAXPROCS='1', GOMEMLIMIT='1536MiB')
        if ca_file is not None:
            environment['SSL_CERT_FILE'] = str(ca_file)
        # The decoder creates its own fresh directory. Logs live beside it and
        # are exclusive creations too; a repeated invocation cannot overwrite.
        with decoded.with_name(decoded.name + '.stdout').open('xb') as stdout, \
             decoded.with_name(decoded.name + '.stderr').open('xb') as stderr:
            process = subprocess.run(argv, env=environment, stdout=stdout, stderr=stderr, check=False)
        require(generation(reader) == before and
                hashlib.sha256(reader.read_bytes()).hexdigest() == reader_sha256, 'reader changed during decode')
        require(process.returncode == 0, 'authenticated reader failed; original partial media preserved')
        receipt = decoded / 'result.json'
        raw = receipt.read_bytes()
        result = json.loads(raw)
        require(result['input']['Local'] == str(partial), 'reader input differs from the original member')
        value = plaintext_digest(decoded, result, expected)
        value.update(reader_sha256=reader_sha256, argv=argv,
                     reader_receipt_sha256=hashlib.sha256(raw).hexdigest())
        return value
    return verify


def select_component(parsed, device, variant, component):
    """A recovery identity is a different OS even for the same device/build."""
    identities = [identity for identity in parsed['BuildIdentities']
                  if identity['Info']['DeviceClass'] == device and
                  identity['Info']['Variant'] == variant]
    require(len(identities) == 1, 'device and exact variant must select one BuildIdentity')
    identity = identities[0]
    require(component in identity['Manifest'], 'selected identity has no requested component')
    value = identity['Manifest'][component]
    return value['Info']['Path'], value['Digest'], identity['Info']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True)
    parser.add_argument('--archive-bytes', required=True, type=int)
    parser.add_argument('--build-manifest', required=True, type=Path)
    parser.add_argument('--device', required=True)
    parser.add_argument('--variant', required=True)
    parser.add_argument('--component', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--digest-domain', choices=('member', 'aea-plaintext'), default='member')
    parser.add_argument('--reader', type=Path, help='built authenticated route-a-rootfs reader')
    parser.add_argument('--reader-sha256')
    parser.add_argument('--decoded-output', type=Path, help='fresh sibling of the encrypted-media directory')
    parser.add_argument('--max-decoded-bytes', type=int, default=0)
    parser.add_argument('--max-source-read-bytes', type=int, default=0)
    args = parser.parse_args()
    manifest = args.build_manifest.resolve(strict=True)
    before = manifest.read_bytes()
    parsed = plistlib.loads(before)
    name, digest, identity_info = select_component(parsed, args.device, args.variant, args.component)
    output = args.output.resolve()
    require(not output.exists() and not args.output.is_symlink(), 'fresh output directory required')
    script = Path(__file__).resolve()
    protected_roots = [manifest.parent, script.parent]
    protected_roots.extend(parent for parent in script.parents if (parent / '.git').exists())
    for protected in protected_roots:
        require(output != protected and protected not in output.parents, 'output overlaps an input tree')
    require(output.parent.is_dir(), 'output parent must already exist')
    verifier, decoded = None, None
    if args.digest_domain == 'aea-plaintext':
        require(args.reader is not None and args.reader_sha256 is not None and args.decoded_output is not None,
                'AEA plaintext mode requires reader, reader pin, and decoded output')
        require(not args.reader.is_symlink(), 'reader symlink is not a pinned input')
        reader, decoded = args.reader.resolve(strict=True), args.decoded_output.resolve()
        require(not decoded.exists() and not args.decoded_output.is_symlink() and decoded.parent.is_dir(),
                'fresh decoded directory with existing parent required')
        for protected in [*protected_roots, reader.parent, output]:
            require(decoded != protected and protected not in decoded.parents,
                    'decoded output overlaps an input or original-media tree')
        require(decoded not in output.parents and output != reader.parent and
                reader.parent not in output.parents, 'media output overlaps another input or output tree')
        verifier = authenticated_plaintext_verifier(reader, args.reader_sha256, decoded,
                    args.max_decoded_bytes, args.max_source_read_bytes, ca_file=args.ca_file)
    else:
        require(args.reader is None and args.reader_sha256 is None and args.decoded_output is None and
                args.max_decoded_bytes == 0 and args.max_source_read_bytes == 0,
                'decoder options require explicit aea-plaintext digest mode')
    source = Ranges(args.url, args.archive_bytes, ssl.create_default_context(cafile=args.ca_file))
    geometry = member_geometry(source, name)
    require(shutil.disk_usage(output.parent).free >= geometry['bytes'] + (64 << 20),
            'insufficient capacity for the complete original member')
    if decoded is not None:
        reserved_media = geometry['bytes'] if decoded.parent.stat().st_dev == output.parent.stat().st_dev else 0
        require(shutil.disk_usage(decoded.parent).free >= args.max_decoded_bytes + reserved_media + (64 << 20),
                'insufficient capacity for original media plus complete plaintext')
    output.mkdir(mode=0o700)
    result = {'schema': 'route-a-original-ipsw-member-v1', 'complete': False,
              'source_url': args.url, 'archive_bytes': args.archive_bytes, 'geometry': geometry,
              'device': args.device, 'component': args.component, 'build': parsed['ProductBuildVersion'],
              'identity_info': identity_info,
              'manifest_sha256': hashlib.sha256(before).hexdigest(), 'expected_sha384': digest.hex(),
              'manifest_digest_domain': args.digest_domain,
              'whole_ipsw_downloaded': False, 'tls_verified': True, 'requests': source.requests}
    started = time.monotonic()

    def progress(written):
        result['bytes_written'] = written
        result['elapsed_seconds'] = time.monotonic() - started
        (output / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')

    try:
        result['file'] = stream_member(source, geometry, output / PurePosixPath(name).name, digest, progress,
                                      digest_domain=args.digest_domain, plaintext_verifier=verifier)
        require(manifest.read_bytes() == before, 'BuildManifest changed during download')
        result['complete'] = True
    except BaseException as exc:
        result['error'] = str(exc)
        raise
    finally:
        result['etag'] = source.etag
        result['last_modified'] = source.modified
        progress(result.get('bytes_written', 0))
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
