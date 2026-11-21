import json, sys, tarfile
da, db, va, vb = sys.argv[1:5]
def load(d, v):
    base = "%s/agents-cloud-%s-linux-amd64" % (d, v)
    m = json.load(open(base + ".manifest.json"))
    return m, {f["path"]: (f["sha256"], f["size"], f["mode"]) for f in m["files"]}, tarfile.open(base + ".tar.gz")
ma, fa, ta = load(da, va); mb, fb, tb = load(db, vb)
names = ("control-plane", "control-plane-recovery", "guest-agent", "node-agent", "vmctl")
supply = {"THIRD_PARTY_NOTICES"} | {"sbom/%s.spdx.json" % n for n in names}
d = sorted(k for k in fa.keys() | fb.keys() if fa.get(k) != fb.get(k))
print("differs", d)
na, nb = fa["bin/node-agent"], fb["bin/node-agent"]
ok = fa.keys() == fb.keys() and set(d) == {"bin/node-agent"} | supply and na[0] != nb[0]
subs = [(vb, va), (mb["source_commit"], ma["source_commit"]), (nb[0], na[0]),
        ("Shipped binary, %d bytes" % nb[1], "Shipped binary, %d bytes" % na[1])]
for p in sorted(supply):
    x = ta.extractfile(p).read().decode(); y = tb.extractfile(p).read().decode()
    for s, r in subs:
        y = y.replace(s, r)
    print(p, "normalized_equal" if x == y else "DIFFERS"); ok = ok and x == y
print("helper_a", na[0]); print("helper_b", nb[0]); sys.exit(0 if ok else 1)
