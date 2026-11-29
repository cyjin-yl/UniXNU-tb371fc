#!/usr/bin/env python3
"""Fetch only the exact original StaticTrustCache ZIP member with bounded ranges."""
from pathlib import Path
import hashlib
import json
import plistlib
import re
import ssl
import struct
import time
import traceback
import urllib.request
import zlib

D = Path(__file__).resolve().parent / 'original-static01'
D.mkdir(exist_ok=False)
I = Path('/work/ipados27')
provenance = json.loads((I / 'raw-input-provenance.json').read_bytes())
URL = provenance['source_url']
EXPECTED_URL = 'https://updates.cdn-apple.com/2026FallFCS/6074e110-d48d-40c2-b0e8-b611520941a3/iPad17,1,iPad17,2,iPad17,3,iPad17,4_27.0.1_24A446_Restore.ipsw'
assert URL == EXPECTED_URL
MEMBER = 'Firmware/043-68950-668.dmg.aea.trustcache'
manifest_bytes = (I / 'BuildManifest.plist').read_bytes()
manifest = plistlib.loads(manifest_bytes)
assert manifest['ProductBuildVersion'] == '24A446'
matches = [i['Manifest']['StaticTrustCache'] for i in manifest['BuildIdentities']
           if i.get('Manifest', {}).get('StaticTrustCache', {}).get('Info', {}).get('Path') == MEMBER]
digests = {x['Digest'].hex() for x in matches}
assert len(digests) == 1 and len(next(iter(digests))) == 96
EXPECTED = next(iter(digests))
assert EXPECTED == '5b833188b0b3df1095af18c795d616542489369f53ba4f731986140b893dd9a54d03b0b95aad5762b0020aeb9376f8a5'
report = {'schema': 'original-static-trustcache-range-extraction-v1',
          'url': URL, 'build': '24A446', 'member': MEMBER,
          'source_provenance_sha256': hashlib.sha256((I / 'raw-input-provenance.json').read_bytes()).hexdigest(),
          'build_manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(),
          'expected_manifest_sha384': EXPECTED, 'tls_verified': True,
          'whole_ipsw_downloaded': False, 'os_image_downloaded': False,
          'started': time.time(), 'status': 'running', 'requests': []}


def save():
    (D / 'ranges.json').write_text(json.dumps(report, indent=2) + '\n')


def fetch(start, count, role):
    if not 0 < count <= 16 * 1024 * 1024:
        raise ValueError('Refusing unbounded range')
    value = f'bytes={start}-{start + count - 1}' if start is not None else f'bytes=-{count}'
    req = urllib.request.Request(URL, headers={'Range': value,
          'Accept-Encoding': 'identity', 'User-Agent': 'RouteA-owner-init-evidence/1'})
    with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=45) as r:
        cr = r.headers.get('Content-Range', '')
        m = re.fullmatch(r'bytes (\d+)-(\d+)/(\d+)', cr)
        if r.status != 206 or not m:
            raise ValueError(('Range not honored', r.status, cr))
        low, high, total = map(int, m.groups())
        if total != provenance['ipsw_size'] or high - low + 1 != count:
            raise ValueError('Changed source archive size or response extent')
        if start is not None and low != start:
            raise ValueError('Wrong range start')
        if start is None and high + 1 != total:
            raise ValueError('Wrong archive tail')
        b = r.read(count + 1)
        if len(b) != count:
            raise ValueError('Wrong range body length')
        report['requests'].append({'role': role, 'range': value, 'status': r.status,
                                  'content_range': cr, 'bytes': len(b),
                                  'sha256': hashlib.sha256(b).hexdigest(),
                                  'etag': r.headers.get('ETag'),
                                  'last_modified': r.headers.get('Last-Modified')})
        save()
        print('RANGE', role, cr, flush=True)
        return b, low, total


def der(data, at):
    if at + 2 > len(data):
        raise ValueError('Truncated DER')
    tag, length = data[at:at + 2]
    begin = at + 2
    if length & 128:
        n = length & 127
        if not 1 <= n <= 4 or begin + n > len(data):
            raise ValueError('Invalid DER length')
        length = int.from_bytes(data[begin:begin + n], 'big')
        begin += n
    end = begin + length
    if end > len(data):
        raise ValueError('DER exceeds member')
    return tag, begin, end


try:
    save()
    tail, tail_start, total = fetch(None, 65557, 'zip-tail')
    (D / 'zip-tail.bin').write_bytes(tail)
    e = tail.rfind(b'PK\x05\x06')
    if e < 20:
        raise ValueError('Missing ZIP EOCD')
    _, disk, cd_disk, disk_count, count, cdsize, cdoff, comment = struct.unpack_from('<4s4H2IH', tail, e)
    if disk or cd_disk or e + 22 + comment != len(tail):
        raise ValueError('Multipart or invalid ZIP tail')
    if cdsize == 0xffffffff or cdoff == 0xffffffff or count == 0xffff:
        loc = struct.unpack_from('<4sIQI', tail, e - 20)
        if loc[0] != b'PK\x06\x07' or loc[1] or loc[3] != 1:
            raise ValueError('Invalid ZIP64 locator')
        end64, _, _ = fetch(loc[2], 56, 'zip64-end')
        z = struct.unpack('<4sQ2H2I4Q', end64)
        if z[0] != b'PK\x06\x06' or z[4] or z[5]:
            raise ValueError('Invalid ZIP64 record')
        disk_count, count, cdsize, cdoff = z[6:]
    if count != disk_count or count > 100000 or cdsize > 8 * 1024 * 1024 or cdoff + cdsize > total:
        raise ValueError('Invalid central directory bound')
    cd, _, _ = fetch(cdoff, cdsize, 'central-directory')
    (D / 'central-directory.bin').write_bytes(cd)
    candidates = []
    at = 0
    for _ in range(count):
        if at + 46 > len(cd):
            raise ValueError('Truncated central entry')
        v = struct.unpack_from('<4s6H3I5H2I', cd, at)
        if v[0] != b'PK\x01\x02':
            raise ValueError('Invalid central entry signature')
        _, made, needed, flags, method, mtime, mdate, crc, cs, us, nl, xl, cl, edisk, ia, ea, off = v
        end = at + 46 + nl + xl + cl
        if end > len(cd) or edisk:
            raise ValueError('Invalid central entry extent')
        name = cd[at + 46:at + 46 + nl].decode('utf8' if flags & 0x800 else 'cp437')
        extra = cd[at + 46 + nl:at + 46 + nl + xl]
        fields = {'us': us, 'cs': cs, 'off': off}
        q = 0
        while q < len(extra):
            tag, size = struct.unpack_from('<HH', extra, q)
            data = extra[q + 4:q + 4 + size]
            if len(data) != size:
                raise ValueError('Truncated ZIP extra')
            q += 4 + size
            if tag == 1:
                cursor = 0
                for field in ['us', 'cs', 'off']:
                    if fields[field] == 0xffffffff:
                        fields[field] = struct.unpack_from('<Q', data, cursor)[0]
                        cursor += 8
        if name == MEMBER:
            candidates.append(dict(name=name, flags=flags, method=method,
                                   crc32=crc, **fields))
        at = end
    if at != len(cd) or len(candidates) != 1:
        raise ValueError('Member selection is not exact and unique')
    entry = candidates[0]
    if entry['flags'] & 1 or entry['method'] not in (0, 8) or not 0 < entry['us'] <= 16 * 1024 * 1024:
        raise ValueError('Unsupported or oversized trust cache member')
    head, _, _ = fetch(entry['off'], 30, 'member-local-header')
    h = struct.unpack('<4s5H3I2H', head)
    if h[0] != b'PK\x03\x04' or h[2] != entry['flags'] or h[3] != entry['method']:
        raise ValueError('Local/central header mismatch')
    nl, xl = h[-2:]
    names, _, _ = fetch(entry['off'] + 30, nl + xl, 'member-name-extra')
    if names[:nl].decode('utf8') != MEMBER:
        raise ValueError('Local member name mismatch')
    compressed, _, _ = fetch(entry['off'] + 30 + nl + xl, entry['cs'], 'member-data')
    if entry['method'] == 0:
        member = compressed
    else:
        dec = zlib.decompressobj(-15)
        member = dec.decompress(compressed, entry['us'] + 1)
        if dec.unconsumed_tail or not dec.eof or dec.unused_data:
            raise ValueError('Deflate size or end marker mismatch')
    if len(member) != entry['us'] or zlib.crc32(member) & 0xffffffff != entry['crc32']:
        raise ValueError('ZIP size/CRC mismatch')
    (D / 'original-static.member').write_bytes(member)
    payload = member
    im4p = None
    if member[:1] == b'0':
        tag, begin, end = der(member, 0)
        if tag != 0x30 or end != len(member):
            raise ValueError('Invalid IM4P sequence')
        fields = []
        at = begin
        while at < end:
            tag, begin, finish = der(member, at)
            fields.append((tag, member[begin:finish]))
            at = finish
        if len(fields) < 4 or fields[0][1] != b'IM4P' or fields[3][0] != 4:
            raise ValueError('Invalid IM4P fields')
        payload = fields[3][1]
        im4p = {'type': fields[1][1].decode('ascii'),
                'description': fields[2][1].decode('ascii', errors='replace')}
    member384 = hashlib.sha384(member).hexdigest()
    payload384 = hashlib.sha384(payload).hexdigest()
    domains = [name for name, value in [('member', member384), ('im4p-payload', payload384)] if value == EXPECTED]
    if not domains:
        report['digest_observation'] = {'member_sha384': member384, 'payload_sha384': payload384}
        raise ValueError('Neither preserved member nor its raw IM4P payload matches the pinned manifest digest')
    version, = struct.unpack_from('<I', payload)
    if version not in (0, 1, 2) or len(payload) < 24:
        raise ValueError('Trust cache raw module format unsupported')
    entries, = struct.unpack_from('<I', payload, 20)
    stride = [20, 22, 24][version]
    if len(payload) != 24 + entries * stride:
        raise ValueError('Raw module count/extent mismatch')
    (D / 'original-static.module').write_bytes(payload)
    report.update(status='qualified-original-member', selected_member=entry,
                  zip_crc_verified=True, manifest_digest_verified=True,
                  manifest_digest_domain=domains, im4p=im4p,
                  member_sha384=member384, payload_sha384=payload384,
                  member_sha256=hashlib.sha256(member).hexdigest(),
                  module_sha256=hashlib.sha256(payload).hexdigest(),
                  member_bytes=len(member), module_bytes=len(payload),
                  module_version=version, module_entries=entries,
                  module_uuid=payload[4:20].hex(), original_module_modified=False,
                  loaded_in_guest=False, apple_signature_validation_claimed=False)
except BaseException:
    report.update(status='failed', error=traceback.format_exc())
finally:
    report['finished'] = time.time()
    save()
    print(json.dumps(report, indent=2), flush=True)
raise SystemExit(0 if report['status'] == 'qualified-original-member' else 1)
