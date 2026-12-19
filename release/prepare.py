"""Prepare CAMOD application and rollback files locally for service use."""

import argparse
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile


OEM_SHA256 = "a4ee31452833cc38cf4a3839adaa75b9b34fd0a9d2ed006e0c9b34ae7539dba3"
APP_SHA256 = "b2e32b82a37667500ca4f1c8266604bf28cc923ac94343907eb68c843d92e0a1"
LIBRARY_ZIP_SHA256 = "8056db888b2d7fab64dcfac189ae7e8092aff06ecff24b3f8ab73ae4f226fd98"
SCRIPT_HASHES = {
    "sdDongle": "3530b3337312b8f3fcadd780bd9e60bf99eb7ff042d57372700bd7cf56fd53d3",
    "uninstall.sh": "6bd2d9ecc8302ef3a9337d87fab6be8f432527a5cb54a4f198c59f70845e8786",
}


def verify(data, expected, description):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"{description} does not match the verified build")
    return data


def write_tree(root, files):
    root.mkdir()
    sums = []
    for name, data in sorted(files.items()):
        destination = root / name
        destination.parent.mkdir(exist_ok=True)
        destination.write_bytes(data)
        destination.chmod(0o755)
        sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    (root / "SHA256SUMS.txt").write_text("".join(sums), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path,
                        help="Vendor application archive obtained separately")
    parser.add_argument("--out", required=True, type=Path,
                        help="New folder for the staged files")
    args = parser.parse_args()
    release = Path(__file__).resolve().parent
    try:
        original = verify(args.original.read_bytes(), OEM_SHA256, "Vendor archive")
        with tarfile.open(fileobj=io.BytesIO(original), mode="r:") as archive:
            member = archive.getmember("sdDongle")
            if not member.isfile():
                raise ValueError("The vendor application is not a regular file")
            with archive.extractfile(member) as application:
                stock = verify(application.read(), APP_SHA256, "Vendor application")
        libraries = verify(
            (release / "camod-ak3918-0f986524-arm-libraries.zip").read_bytes(),
            LIBRARY_ZIP_SHA256, "ARM library archive",
        )
        with zipfile.ZipFile(io.BytesIO(libraries)) as archive:
            files = {name: archive.read(name) for name in ("native111.so", "huinfo.so")}
        scripts = {
            name: verify((release / "service" / name).read_bytes(), expected, name)
            for name, expected in SCRIPT_HASHES.items()
        }
        args.out.mkdir(exist_ok=False)
        write_tree(args.out / "application", {
            "app/sdDongle": stock, "sdDongle": scripts["sdDongle"], **files,
        })
        write_tree(args.out / "rollback", {
            "app/sdDongle": stock, "sdDongle": scripts["uninstall.sh"],
        })
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Preparation failed: {error}\n")
    print("Application and rollback files prepared locally. No device was contacted.")


if __name__ == "__main__":
    main()
