"""CAMOD installer. Standard Python only; importing performs no I/O."""
from pathlib import Path
import argparse, hashlib, io, ipaddress, json, re, sys, tarfile, time, urllib.request, uuid, zipfile
BASE_VERSION = '20260813091900CA'
MOD_VERSION = '20260813091900CAMOD'
PROTOCOL = '20260723224010'
OEM_SHA = 'a4ee31452833cc38cf4a3839adaa75b9b34fd0a9d2ed006e0c9b34ae7539dba3'
OEM_NAMES = {'sdDongle', 'libSdAuto.so', 'libSdCommon.so', 'libSdSampleRate.so', 'libSdUtils.so'}
APP_SHA = 'b2e32b82a37667500ca4f1c8266604bf28cc923ac94343907eb68c843d92e0a1'
MAX_BYTES = 8 * 1024 * 1024

class Stop(Exception):
    pass

class Uncertain(Stop):
    pass

def sha(b):
    return hashlib.sha256(b).hexdigest()

def require(ok, message):
    if not ok:
        raise Stop(message)

def fields(text):
    result = {}
    for key in ('system_version', 'protocol_version', 'platform', 'custom'):
        values = re.findall('(?m)^' + key + ':([^\\r\\n]*)', text)
        require(len(values) == 1, 'Ambiguous device identity: ' + key)
        result[key] = values[0].strip()
    return result

def compatible(f, uninstall=False):
    require(f['platform'] == 'AK3918AN' and f['custom'] == 'suding', 'Unsupported model. Update stopped.')
    require(f['protocol_version'] == PROTOCOL, 'Unsupported protocol version.')
    allowed = (BASE_VERSION, MOD_VERSION) if uninstall else (BASE_VERSION,)
    require(f['system_version'] in allowed, 'Required version: ' + BASE_VERSION + '. CAMOD is already installed if the version ends in CAMOD.')

def read_oem(data):
    require(len(data) == 1507328 and sha(data) == OEM_SHA, 'The original archive does not match the verified base.')
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        ms = t.getmembers()
        require({m.name for m in ms} == OEM_NAMES and len(ms) == 5 and all((m.isfile() for m in ms)), 'Unexpected original archive contents.')
        files = {m.name: t.extractfile(m).read() for m in ms}
    require(sha(files['sdDongle']) == APP_SHA, 'Wrong original application.')
    return files

def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as t:
        app = tarfile.TarInfo('app')
        app.type = tarfile.DIRTYPE
        app.mode = 493
        t.addfile(app)
        for name, data in sorted(files.items()):
            require(name in {'sdDongle', 'app/sdDongle', 'native111.so', 'huinfo.so', 'CAMOD.json'}, 'Unexpected archive member.')
            m = tarfile.TarInfo(name)
            m.size = len(data)
            m.mode = 420 if name.endswith('.json') else 493
            t.addfile(m, io.BytesIO(data))
    return out.getvalue()

def packages(m, stock, folder):
    folder = Path(folder)
    native = {n: (folder / 'payload' / n).read_bytes() for n in ('sdDongle', 'native111.so', 'huinfo.so')}
    vendor = {'app/sdDongle': stock['sdDongle']}
    metadata = json.dumps({'product': 'CAMOD', 'build': m['build'], 'source_base': 'db40f283', 'firmware': BASE_VERSION, 'quiet': True}, indent=2).encode()
    return {'instalar.tar': archive(dict(vendor, **native, **{'CAMOD.json': metadata})), 'desinstalar.tar': archive(dict(vendor, sdDongle=(folder / 'payload/uninstall.sh').read_bytes()))}

class Installer:

    def __init__(self, folder, host='192.168.200.1'):
        self.folder = Path(folder)
        self.cache = self.folder / 'cache'
        ip = ipaddress.ip_address(host)
        require(ip.version == 4 and ip.is_private and (not ip.is_loopback) and (not ip.is_link_local), 'Invalid dongle address.')
        self.base = 'http://' + str(ip)
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, path, data=None, headers=None, timeout=20):
        r = urllib.request.Request(self.base + path, data=data, headers=headers or {})
        with self.http.open(r, timeout=timeout) as response:
            b = response.read(MAX_BYTES + 1)
        require(len(b) <= MAX_BYTES, 'Response limit exceeded.')
        return b

    def manifest(self):
        m = json.loads((self.folder / 'MANIFEST.json').read_text(encoding='utf8'))
        require(m['required_system_version'] == BASE_VERSION and m['required_protocol_version'] == PROTOCOL, 'Incompatible manifest.')
        require(set(m['payload_sha256']) == {'sdDongle', 'native111.so', 'huinfo.so', 'uninstall.sh'}, 'Incomplete manifest.')
        for n, h in m['payload_sha256'].items():
            require(sha((self.folder / 'payload' / n).read_bytes()) == h, 'File checksum mismatch: ' + n)
        return m

    def prepare(self, original=None):
        m = self.manifest()
        self.cache.mkdir(exist_ok=True)
        path = Path(original) if original else self.folder / 'base/original.tar'
        require(path.exists(), 'Supply the verified original archive using --original.')
        data = path.read_bytes()
        stock = read_oem(data)
        (self.cache / 'original.tar').write_bytes(data)
        built = packages(m, stock, self.folder)
        ready = {'manifest_sha256': sha((self.folder / 'MANIFEST.json').read_bytes()), 'original_sha256': OEM_SHA, 'files': {}}
        for name, b in built.items():
            (self.cache / name).write_bytes(b)
            ready['files'][name] = sha(b)
        (self.cache / 'PREPARADO.json').write_text(json.dumps(ready, indent=2), encoding='utf8')
        print('PREPARED. Keep this folder for removal.')
        return ready

    def package(self, name):
        m = self.manifest()
        p = self.cache / 'PREPARADO.json'
        require(p.exists(), 'Run prepare first.')
        r = json.loads(p.read_text())
        require(r['manifest_sha256'] == sha((self.folder / 'MANIFEST.json').read_bytes()), 'Prepare the package again.')
        b = (self.cache / name).read_bytes()
        require(sha(b) == r['files'][name], 'Package altered. Prepare it again.')
        stock = read_oem((self.cache / 'original.tar').read_bytes())
        require(b == packages(m, stock, self.folder)[name], 'Package does not match the complete verified application.')
        return b

    def status(self):
        f = fields(self.request('/cgi-bin/getversion.cgi').decode('utf8', errors='replace'))
        for k, v in f.items():
            print(k + ': ' + v)
        return f

    def boot_index(self):
        data = self.request('/cgi-bin/minizip.cgi?logID=1')
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            indices = [m[1] for name in z.namelist() if (m := re.fullmatch('log_index_([0-4])', name))]
        require(len(indices) == 1, 'Cannot identify the boot marker. Update stopped.')
        return indices[0]

    def chunk(self, name, suffix, b, final=False):
        require(bool(re.fullmatch('camod-[a-f0-9]{32}\\.tar', name)), 'Invalid upload basename.')
        require(suffix in ('.0', '.1') or bool(re.fullmatch(':[a-f0-9]{32}\\.2', suffix)), 'Invalid upload suffix.')
        boundary = '----camod' + uuid.uuid4().hex
        wire = ('--' + boundary + '\r\nContent-Disposition: form-data; name="chunk"; filename="' + name + suffix + '"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + b + ('\r\n--' + boundary + '--\r\n').encode()
        response = self.request('/cgi-bin/downfile.cgi', wire, {'Content-Type': 'multipart/form-data; boundary=' + boundary}).decode('utf8', errors='replace')
        require(bool(re.search('file check success' if final else 'write data-+success', response)), 'Upload not confirmed. Update stopped.')

    def upload(self, b):
        require(0 < len(b) <= MAX_BYTES, 'Package size limit exceeded.')
        name = 'camod-' + uuid.uuid4().hex + '.tar'
        md5 = hashlib.md5(b).hexdigest()
        pieces = [b[i:i + 10240] for i in range(0, len(b), 10240)]
        for i, piece in enumerate(pieces):
            final = i == len(pieces) - 1 and i > 0
            self.chunk(name, ':' + md5 + '.2' if final else '.0' if i == 0 else '.1', piece, final)
        if len(pieces) == 1:
            self.chunk(name, ':' + md5 + '.2', b'', True)
        return name

    def apply(self, name, b):
        try:
            answer = self.request('/cgi-bin/submition.cgi?filename=' + name + '&', timeout=60).decode('utf8', errors='replace').replace('\r', '')
        except Exception as ex:
            raise Uncertain('Application update is uncertain. Keep this folder for recovery. Do not retry automatically.') from ex
        with tarfile.open(fileobj=io.BytesIO(b)) as t:
            expected = {m.name.rstrip('/') for m in t.getmembers()}
        listed = {line.strip().removeprefix('./').rstrip('/') for line in answer.splitlines()}
        if not re.search('(?m)^\\s*success download\\s*$', answer) or not expected <= listed:
            raise Uncertain('Application update not confirmed. Keep this folder for recovery.')

    def wait(self, target, before_index, seconds=160):
        deadline = time.monotonic() + seconds
        seen = None
        while time.monotonic() < deadline:
            try:
                f = fields(self.request('/cgi-bin/getversion.cgi', timeout=4).decode('utf8', errors='replace'))
                if f['system_version'] == target:
                    compatible(f, True)
                    index = self.boot_index()
                    if index != before_index:
                        if seen == index:
                            return dict(f, boot_index=index)
                        seen = index
            except Exception:
                pass
            time.sleep(2)
        raise Stop('Expected boot was not confirmed. Check Wi-Fi. Do not repeat the update automatically.')

    def change(self, remove=False, yes=False):
        b = self.package('desinstalar.tar' if remove else 'instalar.tar')
        before = self.status()
        compatible(before, remove)
        word = 'REMOVE' if remove else 'INSTALL'
        print('This replaces the dongle application. Pairing and personal settings are preserved.')
        if not yes:
            require(input('Type ' + word + ' to continue: ').strip() == word, 'Cancelled.')
        before_index = self.boot_index()
        result = {'build': self.manifest()['build'], 'action': word, 'before': before, 'before_boot_index': before_index, 'state': 'PREPARING'}
        report = self.folder / 'RESULTADO.json'
        report.write_text(json.dumps(result, indent=2), encoding='utf8')
        print('Uploading and checking the package. Keep power connected...')
        try:
            name = self.upload(b)
            result['state'] = 'UPLOADED'
            report.write_text(json.dumps(result, indent=2))
            result['state'] = 'APPLY_REQUESTED_NOT_CONFIRMED'
            report.write_text(json.dumps(result, indent=2))
            self.apply(name, b)
            result['state'] = 'APPLY_CONFIRMED'
            report.write_text(json.dumps(result, indent=2))
            try:
                self.request('/cgi-bin/reboot.cgi', timeout=5)
            except Exception:
                pass
            print('Waiting for reboot. Reconnect to the dongle Wi-Fi if necessary.')
            result['after'] = self.wait(BASE_VERSION if remove else MOD_VERSION, before_index)
            result['state'] = 'BOOT_CONFIRMED'
            result['vehicle_test'] = False
            report.write_text(json.dumps(result, indent=2))
            print('REMOVED.' if remove else 'CAMOD INSTALLED. Vehicle validation is pending.')
            return result
        except (Exception, KeyboardInterrupt) as ex:
            result['state'] = 'STOPPED_CHECK_RESULT'
            result['error'] = str(ex) or 'Operation interrupted. Final state unconfirmed.'
            report.write_text(json.dumps(result, indent=2), encoding='utf8')
            raise

def main(argv=None):
    parser = argparse.ArgumentParser(description='CAMOD installer for one verified firmware base.')
    parser.add_argument('action', choices=['prepare', 'status', 'install', 'remove'])
    parser.add_argument('--host', default='192.168.200.1')
    parser.add_argument('--original', type=Path)
    parser.add_argument('--yes', action='store_true', help='Accept the action while keeping compatibility checks.')
    a = parser.parse_args(argv)
    try:
        require(sys.version_info >= (3, 10), 'Python 3.10 or later is required.')
        i = Installer(Path(__file__).resolve().parent, a.host)
        if a.action == 'prepare':
            i.prepare(a.original)
        elif a.action == 'status':
            compatible(i.status(), True)
            print('Device identity is compatible.')
        else:
            i.change(a.action == 'remove', a.yes)
        return 0
    except (Exception, KeyboardInterrupt) as ex:
        print('\nOPERATION STOPPED: ' + str(ex), file=sys.stderr)
        return 1
if __name__ == '__main__':
    raise SystemExit(main())
