cd /root/release-in; P=/root/release-in
V=v0.0.0-drill.1; B=shapebox-$V-linux-amd64
echo "## step 1 release verify (absolute paths) $(date -u +%FT%TZ)"
echo "## verify-bootstrap-v4"
python3 /root/trusted/verify-bootstrap-v4.py --openssl /usr/bin/openssl --trusted-key /root/release-in/publisher.pem \
  --manifest $P/$B.manifest.json --signature $P/$B.manifest.sig --companion $P/$B.shapebox --version $V; echo rc=$?
echo "## release verify"
$P/$B.shapebox release verify --manifest $P/$B.manifest.json --signature $P/$B.manifest.sig --archive $P/$B.tar.gz \
  --trusted-key /root/release-in/publisher.pem --version $V --os linux --arch amd64 | cut -c1-600; echo rc=${PIPESTATUS[0]}
echo "## release extract"
$P/$B.shapebox release extract --manifest $P/$B.manifest.json --signature $P/$B.manifest.sig --archive $P/$B.tar.gz \
  --trusted-key /root/release-in/publisher.pem --version $V --os linux --arch amd64 --destination /root/release | cut -c1-300; echo rc=${PIPESTATUS[0]}
echo "## manifest share names"
grep -o '"share/[^"]*"' $B.manifest.json | sort
echo "## old-name count in manifest: $(grep -ciE 'agents[-_ ]?cloud' $B.manifest.json)"
grep -o '"source_commit":"[^"]*"\|"format":[0-9]*\|"product":"[^"]*"\|"key_id":"[^"]*"' $B.manifest.json | sort -u
echo "## find old names in tree:"; find /root/release -iname '*agents[-_]cloud*'
echo "## grep share/LICENSE/NOTICE:"; grep -rIiE 'agents[-_ ]?cloud' /root/release/share /root/release/LICENSE /root/release/NOTICE
echo "## end"
find /root/release -type f | sort
sha256sum /root/release/bin/* $B.tar.gz
