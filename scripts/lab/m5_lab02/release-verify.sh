# lab02 QGA payload (mutating, one send): authenticate and extract an uploaded
# signed lab release whose version is a composed input. The M5 copy of
# scripts/lab/m3_lab02_fresh/release-verify.sh, which derives v0.0.0-lab+m3.$REL
# itself and so cannot verify an M5 release; that payload and its pin are
# unchanged. Installs nothing. Prepend:
#   REL=<8 hex>  DAY=<YYYYMMDD>            (the release-stage.sh directory)
#   VER=v0.0.0-lab+m5.$REL                 (or v0.0.0-lab+m3.$REL; the profile
#                                           tag is exactly m3 or m5 and the
#                                           suffix must equal REL)
#   ARCHIVE_SHA=<64 hex>  MANIFEST_SHA=<64 hex>  SIG_SHA=<64 hex>
#   COMPANION_SHA=<64 hex>  KEY_SHA=<64 hex>   (from the Mac build, phase C)
# The stage stays /opt/agents-cloud-lab/release-m3-$REL-$DAY (fresh-cycle
# release-stage.sh creates it; the G3 tool, minimal-admission.sh and
# handoff-stage.sh read its extracted/). Expects
# dist/agents-cloud-$VER-linux-amd64.{tar.gz,manifest.json,manifest.sig,vmctl},
# trust/release-signing-test.pub.pem and tools/verify-bootstrap.py, uploaded with
# upload.py. Order: hashes, distro OpenSSL check, independent bootstrap
# (companion not executed), two wrong-version refusals (an unrelated version and
# the other profile tag's version of the same REL), then the authenticated
# companion's `release verify` and `release extract` into a new extracted/.
# Refuses (exit 2) before any change if a prepended value is malformed, the host
# differs, extracted/ exists or the stage holds anything but the six uploaded
# single-link regular files. Every later failure (a hash, the bootstrap, the
# companion) stops the payload before the next step; the companion never runs
# unless the bootstrap verified it. No secret is read or printed: the stage holds
# only the public key.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${REL-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
ver_re='^v0\.0\.0-lab\+(m3|m5)\.([0-9a-f]{8})$'
[[ ${VER-} =~ $ver_re ]] && [ "${BASH_REMATCH[2]}" = "$REL" ] || refuse 'VER must be prepended as v0.0.0-lab+m5.$REL (or +m3.$REL)'
case $VER in *+m5.*) OTHER=v0.0.0-lab+m3.$REL ;; *) OTHER=v0.0.0-lab+m5.$REL ;; esac
for k in ARCHIVE_SHA MANIFEST_SHA SIG_SHA COMPANION_SHA KEY_SHA; do
  eval "v=\${$k-}"
  [[ $v =~ ^[0-9a-f]{64}$ ]] || refuse "$k must be prepended as 64 lowercase hex digits"
done
# scripts/release/verify-bootstrap.py at the reviewed revision (unchanged since f0544afa).
VERIFY_SHA=34f2592d2625502c0e3983ebd02b2277a0edf529a6e604a331d4088531d749b6
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
T=/opt/agents-cloud-lab/release-m3-$REL-$DAY
V=$VER
B=agents-cloud-$V-linux-amd64
[ -d "$T" ] && [ ! -L "$T" ] && [ "$(stat -c '%u:%a' "$T")" = 0:700 ] || refuse "$T is not the root 0700 release stage"
[ -e "$T/extracted" ] || [ -L "$T/extracted" ] && refuse "$T/extracted already exists"
shopt -s dotglob nullglob
want=" dist/$B.tar.gz dist/$B.manifest.json dist/$B.manifest.sig dist/$B.vmctl trust/release-signing-test.pub.pem tools/verify-bootstrap.py "
for d in dist trust tools; do
  [ -d "$T/$d" ] && [ ! -L "$T/$d" ] || refuse "$T/$d is not a directory"
  for f in "$T/$d"/*; do
    case "$want" in *" $d/${f##*/} "*) ;; *) refuse "unexpected file $d/${f##*/}" ;; esac
    [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c %h "$f")" = 1 ] || refuse "$d/${f##*/} is not a single-link regular file"
  done
done
for f in $want; do [ -f "$T/$f" ] || refuse "$f missing (upload it first)"; done
shopt -u dotglob nullglob
set -e -o pipefail
chown root:root "$T/dist" "$T/trust" "$T/tools" "$T"/dist/* "$T"/trust/* "$T"/tools/*
chmod 0400 "$T"/dist/* "$T"/trust/* "$T"/tools/*
printf '%s\n' "$ARCHIVE_SHA  $T/dist/$B.tar.gz" "$MANIFEST_SHA  $T/dist/$B.manifest.json" \
  "$SIG_SHA  $T/dist/$B.manifest.sig" "$COMPANION_SHA  $T/dist/$B.vmctl" \
  "$KEY_SHA  $T/trust/release-signing-test.pub.pem" "$VERIFY_SHA  $T/tools/verify-bootstrap.py" | sha256sum -c --strict -
dpkg -S /usr/bin/openssl
dpkg -V openssl && echo openssl_package_files_unmodified
echo '== bootstrap (companion not executed)'
python3 -I "$T/tools/verify-bootstrap.py" --trusted-key "$T/trust/release-signing-test.pub.pem" --manifest "$T/dist/$B.manifest.json" \
  --signature "$T/dist/$B.manifest.sig" --companion "$T/dist/$B.vmctl" --version "$V" --openssl /usr/bin/openssl > "$T/bootstrap-receipt.json"
cat "$T/bootstrap-receipt.json"
python3 -I -c 'import json,sys
r=json.load(open(sys.argv[1]))
assert r.get("verified") is True and r.get("executed") is False and r.get("sha256")==sys.argv[2] and r.get("version")==sys.argv[3], r
print("bootstrap_verified_companion", r["sha256"])' "$T/bootstrap-receipt.json" "$COMPANION_SHA" "$V"
for wrong in v0.0.0-lab+other "$OTHER"; do
  echo "== negative: wrong version $wrong"
  if python3 -I "$T/tools/verify-bootstrap.py" --trusted-key "$T/trust/release-signing-test.pub.pem" --manifest "$T/dist/$B.manifest.json" \
    --signature "$T/dist/$B.manifest.sig" --companion "$T/dist/$B.vmctl" --version "$wrong" --openssl /usr/bin/openssl; then
    echo UNEXPECTED_ACCEPT; exit 1
  fi
  echo "refused_as_expected $wrong"
done
install -m 0500 -o root -g root "$T/dist/$B.vmctl" "$T/tools/vmctl-companion"
echo '== companion verify'
"$T/tools/vmctl-companion" release verify --manifest "$T/dist/$B.manifest.json" --signature "$T/dist/$B.manifest.sig" \
  --archive "$T/dist/$B.tar.gz" --trusted-key "$T/trust/release-signing-test.pub.pem" --version "$V" --os linux --arch amd64 > "$T/verify-receipt.json"
sha256sum "$T/verify-receipt.json"
python3 -I -c 'import json,sys;v=json.load(open(sys.argv[1]));print(v.get("operation"),v["manifest"]["source_commit"],v["manifest"]["archive"]["sha256"])' "$T/verify-receipt.json"
echo '== extract'
"$T/tools/vmctl-companion" release extract --manifest "$T/dist/$B.manifest.json" --signature "$T/dist/$B.manifest.sig" \
  --archive "$T/dist/$B.tar.gz" --trusted-key "$T/trust/release-signing-test.pub.pem" --version "$V" --os linux --arch amd64 \
  --destination "$T/extracted" > "$T/extract-receipt.json"
sha256sum "$T/extract-receipt.json"
find "$T/extracted" -printf '%M %u:%g %s %P\n' | sort -k4
cd "$T/extracted" && sha256sum bin/* share/*/* | sort -k2
echo release_verified_and_extracted
