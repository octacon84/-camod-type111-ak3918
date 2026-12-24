"""Download and verify the exact vendor application archive for CAMOD."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import urllib.request


URL = "http://120.79.59.57:8080/device-web/upgrade/downLoad"
SIZE = 1507328
SHA256 = "a4ee31452833cc38cf4a3839adaa75b9b34fd0a9d2ed006e0c9b34ae7539dba3"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("ak_202610081659.tar"))
    args = parser.parse_args()
    if args.out.exists():
        if args.out.is_file() and args.out.stat().st_size == SIZE:
            if hashlib.sha256(args.out.read_bytes()).hexdigest() == SHA256:
                print("Verified archive already present: " + str(args.out.resolve()))
                return 0
        parser.error("Output already exists and is not the verified archive. Choose another --out path.")
    body = json.dumps({
        "version": "ak_202610081659",
        "platform": "AK3918AN",
        "custom": "suding",
    }).encode("utf8")
    request = urllib.request.Request(
        URL, data=body, headers={"Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=30) as response:
            data = response.read(SIZE + 1)
        if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError("The vendor response differs from the verified original archive.")
        with args.out.open("xb") as destination:
            destination.write(data)
    except Exception as error:
        print("Download failed: " + str(error), file=sys.stderr)
        print("Obtain this exact archive from your supplier. Keep the checksum requirement.", file=sys.stderr)
        return 1
    print("Downloaded and SHA-256 verified: " + str(args.out.resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

