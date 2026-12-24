"""Assemble the verified CAMOD installer locally from this repository."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import zipfile


LIBRARY_ZIP_SHA256 = "8056db888b2d7fab64dcfac189ae7e8092aff06ecff24b3f8ab73ae4f226fd98"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path,
                        help="Separately obtained ak_202610081659.tar")
    parser.add_argument("--out", type=Path, default=Path("camod-installer"),
                        help="New folder to create")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    source = root / "installer"
    spec = importlib.util.spec_from_file_location("camod_local", source / "camod.py")
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    original = args.original.read_bytes()
    client.read_oem(original)
    manifest = json.loads((source / "MANIFEST.json").read_text(encoding="utf8"))
    library_zip = root / "release/camod-ak3918-0f986524-arm-libraries.zip"
    if hashlib.sha256(library_zip.read_bytes()).hexdigest() != LIBRARY_ZIP_SHA256:
        raise ValueError("Library archive checksum mismatch")
    with zipfile.ZipFile(library_zip) as archive:
        files = {name: archive.read(name) for name in ("native111.so", "huinfo.so")}
    for name in ("sdDongle", "uninstall.sh"):
        files[name] = (root / "release/service" / name).read_bytes()
    for name, data in files.items():
        if hashlib.sha256(data).hexdigest() != manifest["payload_sha256"][name]:
            raise ValueError("Payload checksum mismatch: " + name)
    args.out.mkdir(exist_ok=False)
    payload = args.out / "payload"
    payload.mkdir()
    for name, data in files.items():
        (payload / name).write_bytes(data)
    for name in ("camod.py", "MANIFEST.json"):
        shutil.copyfile(source / name, args.out / name)
    shutil.copyfile(root / "LICENSE", args.out / "LICENSE")
    client.Installer(args.out).prepare(args.original)
    print("Installer folder ready: " + str(args.out.resolve()))
    print("Keep this folder private. It contains the vendor application for recovery.")


if __name__ == "__main__":
    main()
