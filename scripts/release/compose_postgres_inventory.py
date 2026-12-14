"""Generate an unsigned SPDX 2.3 inventory from trusted local Compose evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate receipt key")
        result[key] = value
    return result


def inventory(receipt, capture):
    report = json.loads(receipt, object_pairs_hook=unique)
    if (not isinstance(report, dict) or report.get("accepted") is not True
            or report.get("stage") != "complete"
            or report.get("architecture") not in ("arm64", "amd64")):
        raise ValueError("expected completed native Compose acceptance")
    arch = report["architecture"]
    image, version, checksum, legacy, count, *rows = capture.decode("ascii").splitlines()
    if image != report.get("postgres_image") or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("image differs from Compose receipt")
    binary = re.fullmatch(r"([0-9a-f]{64})  /usr/lib/postgresql/16/bin/postgres", checksum)
    sha1 = re.fullmatch(r"([0-9a-f]{40})  /usr/lib/postgresql/16/bin/postgres", legacy)
    if count != f"packages={len(rows)}":
        raise ValueError("dpkg record count mismatch")
    server = re.fullmatch(r"postgres \(PostgreSQL\) (16\.[0-9]+) \(Debian ([^ ]+)\)", version)
    if not binary or not sha1 or not server or not server[2].startswith(server[1] + "-"):
        raise ValueError("unexpected PostgreSQL 16 executable or version")
    installed = {}
    for row in rows:
        status, name, machine, revision = row.split("\t")
        if (status != "ii " or machine not in (arch, "all") or name in installed
                or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name)
                or not re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]*", revision)):
            raise ValueError("invalid or duplicate dpkg record")
        installed[name] = (machine, revision)
    if installed.get("postgresql-16") != (arch, server[2]):
        raise ValueError("server and installed package disagree")

    common = dict(downloadLocation="NOASSERTION", filesAnalyzed=False,
                  licenseDeclared="NOASSERTION", licenseConcluded="NOASSERTION",
                  copyrightText="NOASSERTION")
    root = "SPDXRef-Image"
    packages = [dict(common, SPDXID=root, name="postgres", versionInfo=image,
                     primaryPackagePurpose="CONTAINER", comment="Linux " + arch)]
    relationships = []
    for name, (machine, revision) in sorted(installed.items()):
        ref = f"SPDXRef-deb-{len(packages)}"
        packages.append(dict(common, SPDXID=ref, name=name, versionInfo=revision,
                             sourceInfo="dpkg-query, architecture " + machine))
        relationships.append(dict(spdxElementId=root, relationshipType="CONTAINS",
                                  relatedSpdxElement=ref))
    relationships.append(dict(spdxElementId=root, relationshipType="CONTAINS",
                              relatedSpdxElement="SPDXRef-Server"))
    digest = hashlib.sha256(capture).hexdigest()
    return dict(spdxVersion="SPDX-2.3", dataLicense="CC0-1.0", SPDXID="SPDXRef-DOCUMENT",
                name="shapebox-compose-postgres-" + arch,
                documentNamespace="https://spdx.org/spdxdocs/shapebox-compose-" + digest,
                creationInfo=dict(created="1970-01-01T00:00:00Z",
                                  creators=["Tool: compose_postgres_inventory.py"]),
                documentDescribes=[root], packages=packages, relationships=relationships,
                files=[dict(SPDXID="SPDXRef-Server", fileName="./usr/lib/postgresql/16/bin/postgres",
                            checksums=[dict(algorithm="SHA256", checksumValue=binary[1]),
                                       dict(algorithm="SHA1", checksumValue=sha1[1])],
                            licenseConcluded="NOASSERTION", copyrightText="NOASSERTION")])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    try:
        doc = inventory(args.receipt.read_bytes(), args.capture.read_bytes())
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
    print(json.dumps(doc, sort_keys=True, indent=2))
