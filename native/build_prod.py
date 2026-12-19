#!/usr/bin/env python3
"""Reproducible AK3918 candidate build. No installation or device access."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
sys.dont_write_bytecode = True
from elf111 import sha256, verify_pair

ROOT = Path(__file__).resolve().parent.parent
NATIVE = ROOT / 'native'
SCHEMA, ZIG_VERSION = 1, '0.16.0'
PROD_SRCS = 'observe.c modesdbg.c f1_probe.c setup_features.c rev110.c type111_arm.c service111.c relay111.c hook111.c chacha64.c aes128ctr.c io111.c plan111.c setup111.c phone111.c keepdisp.c'.split()
HU_SRCS = ['huinfo.c', 'altinfo.c']
CTORS = {'native111.so': ['observe_init', 'f1_init', 'sf_init', 'rev110_init', 'type111_init', 'keepdisp_init'], 'huinfo.so': ['huinfo_init']}
DRIVERS = ['build.sh', 'build_prod.sh', 'build_prod.py', 'elf111.py', 'verify_prod.py', 'verify_anchors.py']
FLAGS = ['-target', 'arm-linux-musleabi', '-mcpu=arm926ej_s', '-mfloat-abi=soft',
         '-shared', '-fPIC', '-nostdlib', '-O2', '-g0', '-Wall', '-Wextra',
         '-fno-stack-protector', '-fno-builtin', '-fno-unwind-tables',
         '-DNO_CLOSE_HOOK', '-DNO_S111_REWRITE', '-DNO_CAR111_BENCH',
         '-DNO_ALT111_SETUP', '-DREV110_REQUIRE_ON', '-Wl,--hash-style=both']


def inputs(native=NATIVE):
    pending, found = list(PROD_SRCS + HU_SRCS), set()
    while pending:
        name = pending.pop()
        if name in found:
            continue
        p = native / name
        if Path(name).is_absolute() or '..' in Path(name).parts or p.resolve().parent != native.resolve():
            raise ValueError('project include must be local to native/: ' + name)
        text = p.read_text(encoding='utf-8')
        found.add(name)
        pending.extend(re.findall(r'^\s*#\s*include\s*"([^"\n]+)"', text, re.M))
    return sorted(found | set(DRIVERS))


def hashes(native=NATIVE):
    return {'native/' + n: sha256(native / n) for n in inputs(native)}


def configuration():
    return {'sources': {'native111.so': PROD_SRCS, 'huinfo.so': HU_SRCS},
            'flags': FLAGS, 'allow_s111_rewrite': False,
            'source_profile': 'type111-candidate', 'runtime_approval': False}


def build_tag(source_hashes):
    text = json.dumps({'inputs': source_hashes, 'configuration': configuration()}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(text.encode()).hexdigest()


def protected(root=ROOT):
    files = list((root / 'native/out').glob('*.so'))
    for name in ('installer', '.tmp/rootfs'):
        if (root / name).is_dir():
            files += [p for p in (root / name).rglob('*') if p.is_file()]
    return {p.relative_to(root).as_posix(): sha256(p) for p in sorted(set(files))}


def compiler_environment(cache, lib_dir):
    drop = {'CPATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH', 'CC', 'CFLAGS', 'CPPFLAGS', 'LDFLAGS', 'EXTRA', 'WITH_CLOSE'}
    env = {k: v for k, v in os.environ.items() if not (
        k.upper().startswith(('ZIG_', 'PYTHON', 'NIX_')) or k.upper() in drop)}
    env.update(ZIG_LOCAL_CACHE_DIR=str(cache / 'local'), ZIG_GLOBAL_CACHE_DIR=str(cache / 'global'),
               ZIG_LIB_DIR=str(lib_dir), PYTHONDONTWRITEBYTECODE='1',
               LC_ALL='C', TZ='UTC', SOURCE_DATE_EPOCH='0')
    return env


def compiler(explicit):
    if explicit:
        exe = Path(explicit).resolve(strict=True)
    else:
        spec = importlib.util.find_spec('ziglang')
        if not spec or not spec.origin:
            raise ValueError('ziglang is not installed for this Python interpreter')
        exe = (Path(spec.origin).parent / ('zig.exe' if os.name == 'nt' else 'zig')).resolve(strict=True)
    lib_dir = exe.parent / 'lib'
    if not lib_dir.is_dir():
        raise ValueError('missing Zig lib directory next to compiler')
    version = subprocess.check_output([str(exe), 'version'], text=True).strip()
    if version != ZIG_VERSION:
        raise ValueError('Zig %s required; found %s' % (ZIG_VERSION, version))
    return exe, lib_dir


def destination(value):
    out_root = (NATIVE / 'out').resolve()
    if value is not None and not value.strip():
        raise ValueError('--dir cannot be empty')
    raw = Path(value) if value is not None else out_root / 'prod'
    raw = raw if raw.is_absolute() else ROOT / raw
    result = raw.resolve()
    if result == out_root or not result.is_relative_to(out_root):
        raise ValueError('destination must be a child of native/out/')
    if result == out_root / 'native111-bench' or result.suffix == '.so':
        raise ValueError('destination is a reserved artifact path')
    cur = raw
    while cur != ROOT and cur != cur.parent:
        if cur.is_symlink() or (hasattr(cur, 'is_junction') and cur.is_junction()):
            raise ValueError('symlink destination component is not permitted')
        cur = cur.parent
    if result.exists() and (not result.is_dir() or any(result.iterdir())):
        raise ValueError('destination already exists and is not empty: ' + str(result))
    return result


def build(args):
    if os.environ.get('EXTRA', '').strip() or os.environ.get('WITH_CLOSE', '0') not in ('', '0'):
        raise ValueError('EXTRA/WITH_CLOSE overrides are not accepted for production')
    dest = destination(args.dir)
    before, protected_before = hashes(), protected()
    tag = build_tag(before)
    zig, lib_dir = compiler(args.zig)
    dest.parent.mkdir(parents=True, exist_ok=True)
    lock = dest.parent / ('.' + dest.name + '.lock')
    lock.mkdir()
    owner, stage = uuid.uuid4().hex, None
    try:
        (lock / 'owner').write_text(owner, encoding='ascii')
        stage = Path(tempfile.mkdtemp(prefix='.' + dest.name + '.stage.', dir=dest.parent))
        (stage / 'inputs/native').mkdir(parents=True)
        for rel, expected in before.items():
            shutil.copyfile(ROOT / rel, stage / 'inputs' / rel)
            if sha256(stage / 'inputs' / rel) != expected:
                raise ValueError('input changed while copying: ' + rel)
        print('Zig %s; input tag %s' % (ZIG_VERSION, tag[:8]), flush=True)
        commands, artifacts, repro = [], [], []
        for run in ('a', 'b'):
            d = stage / 'repro' / run
            d.mkdir(parents=True)
            env = compiler_environment(stage / 'cache' / run, lib_dir)
            for soname, sources in (('native111.so', PROD_SRCS), ('huinfo.so', HU_SRCS)):
                for symbols in (False, True):
                    name = soname.replace('.so', '.dbg.so') if symbols else soname
                    argv = [str(zig), 'cc'] + FLAGS + ([] if symbols else ['-s'])
                    argv += ['-DBUILD_TAG="' + tag[:8] + '"', '-Wl,-soname,' + soname,
                             '-o', os.path.relpath(d / name, stage / 'inputs')]
                    argv += ['native/' + s for s in sources]
                    r = subprocess.run(argv, cwd=stage / 'inputs', env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                    (d / (name + '.build.log')).write_text(r.stdout, encoding='utf-8')
                    commands.append({'run': run, 'artifact': name, 'argv': argv, 'exit_code': r.returncode})
                    if r.returncode:
                        raise ValueError('compiler failed for %s/%s:\n%s' % (run, name, r.stdout[-5000:]))
                    print('Compiled %s/%s' % (run, name), flush=True)
            for soname in CTORS:
                verify_pair(d / soname, d / soname.replace('.so', '.dbg.so'), soname, CTORS[soname])
        for soname in CTORS:
            for name in (soname, soname.replace('.so', '.dbg.so')):
                a, b = sha256(stage / 'repro/a' / name), sha256(stage / 'repro/b' / name)
                if a != b:
                    raise ValueError('non-reproducible artifact: ' + name)
                shutil.copyfile(stage / 'repro/a' / name, stage / name)
                repro.append({'name': name, 'sha256_a': a, 'sha256_b': b})
                artifacts.append({'name': name, 'bytes': (stage / name).stat().st_size, 'sha256': a, 'packaged': '.dbg.' not in name})
        if hashes() != before or protected() != protected_before:
            raise ValueError('source/protected files changed during the build')
        manifest = {'schema': SCHEMA, 'zig': {'version': ZIG_VERSION, 'sha256': sha256(zig)},
                    'configuration': configuration(), 'input_sha256': before, 'input_tag_sha256': tag,
                    'build_tag': tag[:8], 'artifacts': artifacts, 'reproducibility': repro,
                    'protected_sha256': protected_before, 'functional_type111': 'experimental_bridge_default_off_not_end_to_end_verified'}
        (stage / 'BUILD.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        (stage / 'SOURCES.sha256').write_text(''.join(h + '  ' + p + '\n' for p, h in sorted(before.items())), encoding='ascii')
        (stage / 'COMPILE_ARGS.json').write_text(json.dumps(commands, indent=2) + '\n', encoding='utf-8')
        from verify_prod import verify_build
        result = verify_build(stage, ROOT)
        (stage / 'REPORT.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        (stage / 'build.log').write_text('BUILD VERIFIED: four artifacts match across isolated caches.\nExperimental native bridge remains default OFF; end-to-end vehicle validation pending.\nNo installation or hardware test performed.\n', encoding='utf-8')
        if hashes() != before or protected() != protected_before:
            raise ValueError('inputs changed before publication')
        if dest.exists():
            dest.rmdir()
        stage.rename(dest)
        stage = None
        print('BUILD VERIFIED: ' + str(dest), flush=True)
        print('Runtime/vehicle approval: pending; no device operation performed.', flush=True)
    finally:
        if stage is not None and stage.exists():
            if stage.parent != dest.parent or not stage.name.startswith('.' + dest.name + '.stage.'):
                raise RuntimeError('unexpected staging path; preserving files')
            failed = dest.parent / (stage.name + '.failed')
            stage.rename(failed)
            print('Failed build retained: ' + str(failed), file=sys.stderr)
        if (lock / 'owner').is_file() and (lock / 'owner').read_text() == owner:
            (lock / 'owner').unlink()
            lock.rmdir()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dir', help='destination relative to project root; default native/out/prod')
    p.add_argument('--zig', help='explicit Zig 0.16.0 executable, recorded by SHA-256')
    args = p.parse_args()
    try:
        build(args)
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        print('BUILD FAILED: ' + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
