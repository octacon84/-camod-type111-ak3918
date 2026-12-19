"""Rebuild the frozen quiet libraries. No network or device access."""
from pathlib import Path
import argparse, hashlib, json, os, subprocess, sys, tempfile

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    meta = json.loads((root/'PERFIL_COMPILACION.json').read_text(encoding='utf8'))
    zig = args.zig.resolve()
    version = subprocess.check_output([str(zig), 'version'], text=True).strip()
    if version != '0.16.0':
        raise RuntimeError('Se requiere Zig 0.16.0; recibido '+version)
    for name, expected in meta['input_sha256'].items():
        if hashlib.sha256((root/'native'/name).read_bytes()).hexdigest() != expected:
            raise RuntimeError('Fuente alterado: '+name)
    sys.path.insert(0, str(root/'native'))
    from build_prod import CTORS, compiler_environment
    from elf111 import verify_pair
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='camod-build-', dir=out) as temporary:
        cache = Path(temporary)
        env = compiler_environment(cache/'zig-cache', zig.parent/'lib')
        env.update(TMP=str(cache), TEMP=str(cache))
        for soname, sources in meta['sources'].items():
            for debug in (False, True):
                name = soname.replace('.so', '.dbg.so') if debug else soname
                command = [str(zig), 'cc', *meta['flags'],
                           *([] if debug else ['-s']),
                           '-DBUILD_TAG="'+meta['build_tag']+'"',
                           '-Wl,-soname,'+soname, '-o', str(out/name),
                           *['native/'+n for n in sources]]
                result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
                (out/(name+'.build.txt')).write_text(result.stdout+result.stderr, encoding='utf8')
                if result.returncode:
                    raise RuntimeError('Compilacion fallida: '+name)
                actual = hashlib.sha256((out/name).read_bytes()).hexdigest()
                if actual != meta['artifacts'][name]:
                    raise RuntimeError('Binario no reproducido: '+name+' '+actual)
            verify_pair(out/soname, out/soname.replace('.so', '.dbg.so'), soname, CTORS[soname])
    (out/'VERIFICADO.json').write_text(json.dumps({'build':meta['build_tag'],
        'zig':version,'identical_to_release':True,'ELF_pairs_verified':True}, indent=2), encoding='utf8')
    print('Binarios identicos y ELF verificados. No se ha instalado nada.')

if __name__ == '__main__':
    main()
