#!/usr/bin/env python3
"""Verify the exact candidate manifest and artifacts; never contacts hardware."""
import argparse
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
from elf111 import require, sha256, verify_pair
from build_prod import SCHEMA, CTORS, ROOT, ZIG_VERSION, hashes, configuration, build_tag


def verify_build(dest, root=ROOT):
    dest, root = Path(dest), Path(root)
    manifest = json.loads((dest / 'BUILD.json').read_text(encoding='utf-8'))
    require(manifest.get('schema') == SCHEMA, 'unsupported/missing manifest schema')
    zig = manifest.get('zig')
    require(isinstance(zig, dict) and zig.get('version') == ZIG_VERSION and
            isinstance(zig.get('sha256'), str) and len(zig['sha256']) == 64 and
            all(c in '0123456789abcdef' for c in zig['sha256']), 'invalid compiler identity')
    require(manifest.get('configuration') == configuration(), 'build configuration mismatch')
    expected_inputs = hashes(root / 'native')
    require(manifest.get('input_sha256') == expected_inputs, 'input list or source hashes differ')
    require(manifest.get('input_tag_sha256') == build_tag(expected_inputs), 'input tag differs')
    require(manifest.get('build_tag') == build_tag(expected_inputs)[:8], 'short build tag differs')
    source_manifest = ''.join(h + '  ' + p + '\n' for p, h in sorted(expected_inputs.items()))
    require((dest / 'SOURCES.sha256').read_text(encoding='ascii') == source_manifest, 'SOURCES.sha256 list or hashes differ')
    names = sorted(n for so in CTORS for n in (so, so.replace('.so', '.dbg.so')))
    records = manifest.get('artifacts')
    require(isinstance(records, list) and len(records) == 4 and sorted(r.get('name', '') for r in records) == names,
            'exactly four artifact records required')
    for r in records:
        path = dest / r['name']
        require(path.is_file() and r.get('sha256') == sha256(path) and r.get('bytes') == path.stat().st_size,
                'artifact differs from recorded hash/size: ' + r['name'])
        require(r.get('packaged') == ('.dbg.' not in r['name']), 'incorrect artifact role')
    repro = manifest.get('reproducibility')
    require(isinstance(repro, list) and len(repro) == 4 and sorted(r.get('name', '') for r in repro) == names,
            'reproducibility evidence incomplete')
    for r in repro:
        a, b = dest / 'repro/a' / r['name'], dest / 'repro/b' / r['name']
        require(a.is_file() and b.is_file() and r.get('sha256_a') == sha256(a) == r.get('sha256_b') == sha256(b) == sha256(dest / r['name']),
                'reproducibility mismatch: ' + r['name'])
    protected = manifest.get('protected_sha256')
    require(isinstance(protected, dict), 'missing protected file evidence')
    from build_prod import protected as snapshot
    require(protected == snapshot(root), 'protected file set or content differs')
    pairs = {so: verify_pair(dest / so, dest / so.replace('.so', '.dbg.so'), so, ctors) for so, ctors in CTORS.items()}
    require(manifest.get('functional_type111') == 'experimental_bridge_default_off_not_end_to_end_verified', 'unexpected functional status declaration')
    return {'schema': SCHEMA, 'build_validation': 'PASS', 'artifacts': pairs,
            'reproducibility': '4/4 byte-identical', 'runtime_validation': 'NOT VERIFIED',
            'type111_stream': 'EXPERIMENTAL: native control/video integrated; end-to-end vehicle validation pending', 'installation_approved': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dir', default='native/out/prod', help='build directory relative to project root')
    args = p.parse_args()
    dest = Path(args.dir)
    if not dest.is_absolute():
        dest = ROOT / dest
    try:
        print(json.dumps(verify_build(dest), indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as e:
        print('BUILD VALIDATION FAIL: ' + str(e), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
