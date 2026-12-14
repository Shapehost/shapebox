# PostgreSQL inventory for the ARM64 Compose fixture

The [SPDX 2.3 document](evidence/rel12-compose-postgres-2026-12-14.spdx.json)
covers the cached PostgreSQL 16.16 image used in the
[Compose acceptance run](s10-compose-arm64-2026-12-14.md). The image ID
matched the receipt. The [capture](evidence/rel12-compose-postgres-2026-12-14.txt)
contains 121 ARM64 and 24 architecture-independent installed Debian packages.
The executable reported the same Debian revision as the server package,
`16.16-1.pgdg13+1`. Its SHA-256 was
`ecf8d12b341959c965698705d49b7e1f302cb92bc26267636d180badba21b6cd`.
SHA-1 is included for SPDX file compatibility only.

## Reproduction

From the repository root, regenerate from retained data without Docker.

```sh
d=docs/reports/evidence
base="$d/rel12-compose-postgres-2026-12-14"
receipt="$d/s10-compose-arm64-2026-12-14.json"
python3 -I -B scripts/release/compose_postgres_inventory.py "$receipt" "$base.txt" \
  | cmp - "$base.spdx.json"
python3 -I -B scripts/release/test_compose_postgres_inventory.py
```

For a fresh comparison on the original ARM64 Docker context with the
reviewed image cached, use the same variables. This runs the image's
package and version tools without starting a database.

```sh
image=postgres@$(python3 -c 'import json; print(json.load(open("docs/reports/evidence/s10-compose-arm64-2026-12-14.json"))["postgres_image"])')
{
docker --context colima image inspect "$image" --format "{{.Id}}"
docker --context colima run --rm --pull=never --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534 --entrypoint /bin/sh "$image" -ec '
export LC_ALL=C
postgres --version
sha256sum "$(command -v postgres)"
sha1sum "$(command -v postgres)"
echo "packages=$(dpkg-query -W | wc -l)"
dpkg-query -W -f="\${db:Status-Abbrev}\t\${Package}\t\${Architecture}\t\${Version}\\n"
'
} | cmp - "$base.txt"
```

Three offline tests passed under Python 3.9 and 3.12. They cover receipt
substitution, missing and duplicate records, architecture and version
mismatches and byte-for-byte regeneration. Python jsonschema 4.25.1 validated
the document against the [SPDX 2.3 schema](https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json).
The document SHA-256 is
`d0dff0bbcccba4ce2c03f958d3c2466644753867010bd146623851f8af6cee32`.

The [generator](../../scripts/release/compose_postgres_inventory.py) trusts
the local capture and uses the release builder's fixed creation epoch.
Package metadata comes from inside the image. Unmanaged files, transitive
relationships, license review and independent artifact authentication remain
outside scope. This unsigned inventory covers one development image. The separate
[guest inventory](rel12-guest-inventory-2026-12-14.md) covers a historical build.
[REL-12](../security/findings-register.md#rel-12) stays open for current
guest coverage, wider platform coverage and signing.
