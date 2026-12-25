#!/usr/bin/env python3
"""Writes the Synology package source's catalog (packages.json) for one .spk.

    catalog.py SPK BASE_URL > packages.json

BASE_URL is where the source's files are served, such as https://<APT repository>/synology:
the catalog links the .spk and the icon there. The catalog is what DSM 7's Package Center
reads from a package source (Package Center > Settings > Package Sources): it asks for it with
a GET, its details in the query string (arch, build, major, unique, ...), offers an update when
the catalog's version is newer than the installed one, and downloads `link`, checking `md5`
and `size`. Synology doesn't document this; the fields follow SynoCommunity's spkrepo, and were
tried on a DS220+ with DSM 7.2.2 (2026-12-25). Standard library only.
"""

import hashlib
import json
import os
import sys
import tarfile


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    path, base = sys.argv[1], sys.argv[2].rstrip("/")
    if not base.startswith("https://"):
        sys.exit("catalog.py: BASE_URL must be https://")
    with tarfile.open(path) as spk:
        lines = spk.extractfile("INFO").read().decode().splitlines()
    info = {}
    for line in lines:
        key, sep, value = line.partition("=")
        if sep:
            info[key.strip()] = value.strip().strip('"')
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk)
    maintainer = info.get("maintainer", "")
    maintainer_url = info.get("maintainer_url", "")
    package = {
        "package": info["package"],
        "version": info["version"],
        "dname": info.get("displayname", info["package"]),
        "desc": info.get("description", ""),
        "link": f"{base}/{os.path.basename(path)}",
        "md5": md5.hexdigest(),
        "size": os.path.getsize(path),
        "thumbnail": [f"{base}/icon_256.png"],
        "snapshot": [],
        "qinst": True,
        "qupgrade": True,
        "qstart": True,
        "deppkgs": None,
        "conflictpkgs": None,
        "download_count": 0,
        "recent_download_count": 0,
        "maintainer": maintainer,
        "maintainer_url": maintainer_url,
        "distributor": maintainer,
        "distributor_url": maintainer_url,
        "support_url": info.get("support_url", ""),
        "changelog": f"Helios {info['version'].rsplit('-', 1)[0]}: "
        f"https://github.com/kench/helios/releases",
        "beta": False,
    }
    json.dump({"packages": [package]}, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
