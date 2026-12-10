package docscheck

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The on-host install surface is Shapebox's (docs/design/rename-shapebox.md
// §4.4, rename slice R8; owner answers Q2, Q3 and Q4): the node, helper,
// network and control-plane units (shapebox-*.service, .timer, the sysusers
// file), the node, service and control-plane paths (/opt/shapebox-node,
// /etc/shapebox-services, /var/lib/shapebox-node, /run/shapebox-helper,
// /etc/shapebox, /opt/shapebox, /var/lib/shapebox-backup, …), the locks, the
// accounts (shapebox for UID 61002, shapebox-cp), the helper's delegated
// cgroup root (system.slice/shapebox-helper.service), the pool host-link alias
// shapebox:<claim ID>, the operator environment (SHAPEBOX_LOG_FORMAT, the
// SHAPEBOX_BACKUP_* hook variables, the compose SHAPEBOX_* settings), the
// compose and example database names and roles, the installer's owner marker,
// the node teardown anchors, the recovery tools' PostgreSQL application
// name and temporary directory, the user CLI's download temporary file
// (.shapebox-download-<random>) and the tests' workspaces on /run. The
// rename release is a fresh reinstall (Q3): nothing reads, adopts or
// migrates an old name, so the old names must not come back in code, tests,
// packaging or live documentation.
//
// Not checked (onHostSkipped): records of the past (dated reports, the M5
// runbooks), the lab tooling and lab infrastructure (scripts/lab/, the CI
// runner hosts, §4.6), the historical teardown and purge packages and their
// frozen layout (§5), the hosted CI workflow (R10), the checksummed
// migrations and the rename plan. onHostAllowed lists, by file and pattern,
// the live files that still name an old on-host name, each with its reason;
// every entry must still match, so the list only shrinks.
var onHostPatterns = []struct {
	name, pattern string
	// before and after are the characters that may not touch the match:
	// a match glued to one of them is part of another name.
	before, after string
	now           string
	// within, when set, limits the pattern to files under these prefixes.
	within []string
}{
	{"unit", `agents-cloud-(?:control-plane-backup|control-plane|node|helper|network)(?:\.service|\.timer|\.conf)?`, onHostIdent, onHostIdent + "-", "shapebox-node.service, shapebox-helper.service, shapebox-network.service, shapebox-control-plane*.service/.timer/.conf", nil},
	{"account", `agents-cloud-cp`, onHostIdent, onHostIdent + "-", "shapebox-cp", nil},
	{"account", "agents-cloud`?,? (?:account|UID)", onHostIdent + "-", "", "the shapebox account (UID/GID 61002)", nil},
	// The runtime account as a command or unit names it.
	{"account", `(?:(?:getent (?:passwd|group|initgroups)|id|sudo -u|runuser -u|chown(?: -R)?) |User=|Group=)agents-cloud`, onHostIdent, onHostIdent + "-", "the shapebox account (UID/GID 61002)", nil},
	{"path", `(?:opt|etc|run|srv|var/lib)/agents-cloud(?:-(?:helper-network\.lock|fleet-identity\.lock|backup-metrics|lnx18-evidence|services|restored|postgres|backup|helper|input|node|init))?`, onHostIdent + ".-", onHostIdent + "-", "/opt/shapebox-node, /etc/shapebox-services, /var/lib/shapebox-node, /run/shapebox-helper, /etc/shapebox, …", nil},
	// The bare runtime account name, in the packages that require or retain it.
	{"account", `"agents-cloud"`, "", "", "the shapebox account (UID/GID 61002)", []string{"internal/serviceinstall/", "internal/nodeteardown/", "internal/installer/"}},
	{"systemd directory", `(?:RuntimeDirectory|StateDirectory)=agents-cloud-`, "", "", "RuntimeDirectory=shapebox-helper, StateDirectory=shapebox-backup", nil},
	{"link alias or account entry", `agents-cloud:`, onHostIdent + "-", "", "shapebox:<claim ID>, shapebox:x:61002:…", nil},
	{"env", `AGENTS_(?:CLOUD_LOG_FORMAT|CLOUD_BACKUP_[A-Z_]*|CONTROL_PLANE_IMAGE|POSTGRES_IMAGE|HTTPS_PORT|PLATFORM)`, onHostIdent, onHostIdent, "SHAPEBOX_LOG_FORMAT, SHAPEBOX_BACKUP_*, SHAPEBOX_CONTROL_PLANE_IMAGE, SHAPEBOX_POSTGRES_IMAGE, SHAPEBOX_HTTPS_PORT, SHAPEBOX_PLATFORM", nil},
	{"database", `agents_cloud(?:_owner|_cp|_backup_verify|_missing_db|_backup\.prom|_probe2|_probe)?`, onHostIdent, onHostIdent + ".", "shapebox, shapebox_owner, shapebox_cp, shapebox_backup_verify, shapebox_backup.prom, shapebox_probe", nil},
	{"marker", `\.agents-cloud-(?:owner|owned-|write-|node-teardown-|download-)`, "", "", ".shapebox-owner, .shapebox-node-teardown-<plan sha256>, .shapebox-download-<random>", nil},
	{"description", `(?:Description=|u shapebox-cp 61003 ")Agents Cloud`, "", "", "Description=Shapebox …, the GECOS \"Shapebox control plane\"", nil},
	// The recovery tools' PostgreSQL application name and temporary directory.
	{"recovery name", `PGAPPNAME=agents-cloud-recovery|agents-cloud-restore-list-`, "", "", "PGAPPNAME=shapebox-recovery, shapebox-restore-list-", nil},
	// The pre-service runtime cgroup roots. No build that can be installed
	// creates the two helper roots, so no live file names them. The M0 root is
	// the lab tools' cgroup parent (scripts/lab/boot_timing.py and others): the
	// forwarding drain verifier walks it, and only the files listed in
	// onHostAllowed may name it, until it is renamed with those lab scripts.
	{"pre-service cgroup root", `agents-cloud-helper-(?:smoke|persistent)`, onHostIdent, onHostIdent + "-", "nothing: the helper's only runtime root is system.slice/shapebox-helper.service", nil},
	{"lab M0 cgroup root", `cgroup/agents-cloud-m0`, "", onHostIdent + "-", "nothing in product code beyond the drain verifier's one constant (serviceinstall.labM0CgroupRoot)", nil},
	// Test workspaces created on the host's /run (the post-R8 slice).
	{"temporary name", `(?:MkdirTemp|CreateTemp)\("/run", "agents-cloud-`, "", "", `os.MkdirTemp("/run", "shapebox-…")`, nil},
}

const onHostIdent = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"

var onHostRE = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range onHostPatterns {
		out = append(out, regexp.MustCompile(p.pattern))
	}
	return out
}()

var onHostSkipped = []string{
	"docs/reports/", "docs/runbooks/m5-", "docs/design/rename-shapebox.md",
	"scripts/lab/", "deploy/ci-runner/", ".github/", "migrations/",
	"internal/m5purge/", "internal/m3purge/", "internal/m3teardown/", "internal/d03teardown/",
	"cmd/lab-m5-", "cmd/lab-m3-", "cmd/lab-d03-teardown/", "internal/legacylayout/",
	// This guard and the other rename guards name the old forms in their
	// patterns and planted cases.
	"internal/docscheck/onhost_names_test.go", "internal/docscheck/metric_names_test.go",
	"internal/docscheck/product_name_test.go", "internal/docscheck/wire_identifiers_test.go",
	"internal/docscheck/release_name_test.go", "internal/docscheck/cli_name_test.go",
	"internal/docscheck/test_env_names_test.go",
}

// onHostAllowed: live files that keep an old on-host name, by pattern name.
var onHostAllowed = map[string]map[string]bool{
	// Records of past lab installations and drills, and the lab runbooks
	// whose tools run pinned pre-rename builds on the lab hosts (§4.6, §5):
	// they name the units, paths and accounts of the installs they describe.
	"docs/architecture/android-counter-fixture.md":           {"path": true},
	"docs/architecture/android-kernel-candidate.md":          {"path": true},
	"docs/architecture/android-persistent-startup.md":        {"path": true},
	"docs/checkpoint-cold-contained-recovery.md":             {"path": true},
	"docs/design/checkpoint-post-pause-recovery.md":          {"unit": true},
	"docs/desktop-implementation.md":                         {"path": true},
	"docs/hetzner-network-endpoint.md":                       {"path": true},
	"docs/lab-capacity-160g.md":                              {"path": true},
	"docs/m5-node-renewal-crash.md":                          {"unit": true},
	"docs/m5-transition-preflight-digest.md":                 {"path": true, "unit": true},
	"docs/reboot-442922-installed-acceptance-plan.md":        {"path": true, "unit": true},
	"docs/reboot-inventory-diagnostic.md":                    {"path": true},
	"docs/retained-e604-archive-recovery.md":                 {"account": true, "path": true},
	"docs/runbooks/android-persistent-acceptance.md":         {"path": true},
	"docs/runbooks/checkpoint-fault-gates.md":                {"unit": true},
	"docs/runbooks/checkpoint-transition-handoff.md":         {"path": true, "unit": true},
	"docs/runbooks/ckp22-host-stack-drill.md":                {"path": true},
	"docs/runbooks/control-plane-dr-drill.md":                {"account": true, "path": true},
	"docs/runbooks/failed-d03-witness-retirement.md":         {"path": true, "unit": true},
	"docs/runbooks/failed-network-witness-retirement.md":     {"path": true},
	"docs/runbooks/historical-recovery-helper.md":            {"unit": true},
	"docs/runbooks/historical-recovery-server.md":            {"path": true, "unit": true},
	"docs/runbooks/lw18-two-host-lab.md":                     {"account": true, "path": true},
	"docs/runbooks/lw4-create-family-kills.md":               {"path": true, "unit": true},
	"docs/runbooks/lw4-create-kill-tool.md":                  {"path": true},
	"docs/runbooks/lw7-oom-drill.md":                         {"path": true, "unit": true},
	"docs/runbooks/m0-baseline-measurement-tools.md":         {"lab M0 cgroup root": true, "path": true},
	"docs/runbooks/m1-follow-on-release-n.md":                {"unit": true},
	"docs/runbooks/m3-lab02-fresh-cycle.md":                  {"account": true, "path": true, "unit": true},
	"docs/runbooks/m3-lab02-installation.md":                 {"account": true, "path": true, "unit": true},
	"docs/runbooks/m3-lab02-teardown.md":                     {"account": true, "path": true, "unit": true},
	"docs/runbooks/m3-persistent-workflow-preparation.md":    {"account": true, "path": true, "unit": true},
	"docs/runbooks/network-checkpoint-witness-controller.md": {"path": true},
	"docs/runbooks/network-endpoint-transition.md":           {"path": true},
	"docs/runbooks/ordinary-recovery-delivery.md":            {"path": true, "unit": true},
	"docs/runbooks/release-n-lab02-install-tooling.md":       {"account": true, "path": true},
	"docs/runbooks/release-n-lab02-install.md":               {"account": true, "path": true, "unit": true},
	"docs/runbooks/release-n-linux-100-cycle.md":             {"account": true, "path": true, "unit": true},
	"docs/runbooks/renewal-allow-probe-retry-lab.md":         {"unit": true},
	"docs/runbooks/retained-d03-installation-teardown.md":    {"link alias or account entry": true, "path": true, "unit": true},
	"docs/runbooks/retained-node-transient-recovery.md":      {"path": true, "unit": true},
	// Rows recording fixed findings and past status quote the names of their day.
	"docs/implementation-tracker.md":     {"path": true, "unit": true},
	"docs/security/findings-register.md": {"database": true, "path": true, "unit": true},
	// The guest image's own /etc/agents-cloud (guest-side names change with
	// the next image rebuild, rename slice R9, §4.5). The drill runbook names
	// it in the list of identifiers its old-name sweep filters out.
	"docs/fork-semantics.md":                      {"path": true},
	"docs/runbooks/r8-fresh-install-drill.md":     {"path": true},
	"internal/guestbootstrap/reset_linux_test.go": {"path": true},
	// The qualified lane captured on lab02 (installation 442922) is a recorded
	// pre-rename host fact; its test binds it to the live helper cgroup root.
	"internal/hostruntime/testdata/reboot-qualified-lane-442922.json": {"path": true, "unit": true},
	"internal/hostruntime/reboot_generation_role_test.go":             {"path": true},
	// The reboot goldens built from that capture keep its recorded paths.
	"internal/hostruntime/testdata/reboot-v1-v2-encodings.json":      {"path": true},
	"internal/hostruntime/testdata/reboot-v1-v2-wire-encodings.json": {"path": true},
	"internal/hostruntime/testdata/reboot-v3-contract.json":          {"path": true},
	// The W4/W5 lab02 preflight.json, rebuilt byte for byte from the record
	// (its digest is the lab file's); the tests translate it to the live layout.
	"internal/localhelper/transition_preflight_repin_test.go": {"path": true},
	// The M5 delivery unit goldens are frozen pre-rename records; the test maps
	// their names to the live ones.
	"internal/serviceinstall/m5_delivery_units_test.go": {"path": true, "unit": true},
	// The M0 lab tools' cgroup parent, a lab-tool name and not a product name:
	// the one constant the forwarding drain verifier walks, the test that pins
	// the verifier's roots, and the lab tools' own runbook. Nothing else may
	// name it (the runbook's entry is with the lab runbooks above).
	"internal/serviceinstall/forwarding_teardown.go":           {"lab M0 cgroup root": true},
	"internal/serviceinstall/forwarding_journal_linux_test.go": {"lab M0 cgroup root": true},
}

func onHostWithin(path string, prefixes []string) bool {
	if prefixes == nil {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func onHostSkip(path string) bool {
	for _, p := range onHostSkipped {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// onHostGlued reports whether text[start:end] touches a character that makes
// it part of another name. A backslash escape before it (`\n` in a Go or
// shell string) is not part of a name.
func onHostGlued(text string, start, end int, before, after string) bool {
	if start > 0 && strings.IndexByte(before, text[start-1]) >= 0 && (start < 2 || text[start-2] != '\\') {
		return true
	}
	return end < len(text) && strings.IndexByte(after, text[end]) >= 0
}

func checkOnHostNames(files []repoText) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		if onHostSkip(f.path) {
			continue
		}
		// A file named for an old unit, such as a restored
		// packaging/systemd/agents-cloud-node.service, is refused by name.
		for i, re := range onHostRE {
			p := onHostPatterns[i]
			if p.within != nil {
				continue
			}
			for _, l := range re.FindAllStringIndex(f.path, -1) {
				if !onHostGlued(f.path, l[0], l[1], p.before, p.after) {
					out = append(out, f.path+": the file name holds the old "+p.name+" "+strconv.Quote(f.path[l[0]:l[1]])+"; the rename release names it "+p.now)
				}
			}
		}
		for i, re := range onHostRE {
			p := onHostPatterns[i]
			if !onHostWithin(f.path, p.within) {
				continue
			}
			for _, l := range re.FindAllStringIndex(f.text, -1) {
				if onHostGlued(f.text, l[0], l[1], p.before, p.after) {
					continue
				}
				if onHostAllowed[f.path][p.name] {
					seen[f.path+"\x00"+p.name] = true
					continue
				}
				line := 1 + strings.Count(f.text[:l[0]], "\n")
				out = append(out, f.path+":"+strconv.Itoa(line)+": "+strconv.Quote(f.text[l[0]:l[1]])+" is the old "+p.name+"; the rename release names it "+p.now+" (fresh reinstall, no old names: Q3)")
			}
		}
	}
	for file, names := range onHostAllowed {
		for name := range names {
			if !seen[file+"\x00"+name] {
				out = append(out, file+": allowed old "+name+" is gone; remove it from onHostAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestOnHostNamesAreShapebox(t *testing.T) {
	if p := checkOnHostNames(readRepoTexts(t)); len(p) != 0 {
		t.Fatalf("old on-host names (rename slice R8):\n%s", strings.Join(p, "\n"))
	}
}

func TestOnHostAllowlistEntriesAreChecked(t *testing.T) {
	for file, names := range onHostAllowed {
		if onHostSkip(file) {
			t.Errorf("%s is allow-listed but skipped", file)
		}
		for name := range names {
			known := false
			for _, p := range onHostPatterns {
				known = known || p.name == name
			}
			if !known {
				t.Errorf("%s: unknown pattern %q", file, name)
			}
		}
	}
}

// TestOnHostNameGuardRefuses runs the guard over planted text: every old
// on-host form is refused outside the skipped and allowed files, a name glued
// into another one is not, and a stale allowlist entry fails.
func TestOnHostNameGuardRefuses(t *testing.T) {
	base := func(extra ...repoText) []repoText {
		var files []repoText
		for file, names := range onHostAllowed {
			var text []string
			for name := range names {
				text = append(text, map[string]string{
					"unit": "agents-cloud-helper.service", "account": "agents-cloud-cp", "path": "/var/lib/agents-cloud",
					"description": "Description=Agents Cloud", "lab M0 cgroup root": "/sys/fs/cgroup/agents-cloud-m0",
					"systemd directory": "RuntimeDirectory=agents-cloud-helper", "link alias or account entry": "agents-cloud:",
					"env": "AGENTS_PLATFORM", "database": "agents_cloud_probe", "marker": ".agents-cloud-owner",
				}[name])
			}
			files = append(files, repoText{file, strings.Join(text, "\n") + "\n"})
		}
		return append(files, extra...)
	}
	clean := base(
		// Skipped records and lab tooling keep the old names.
		repoText{"docs/reports/x-2026-12-01.md", "/etc/agents-cloud-services agents-cloud-node.service\n"},
		repoText{"scripts/lab/x.py", "UNIT = 'agents-cloud-helper.service'\n"},
		repoText{"internal/m3teardown/spec.go", `NodeUnit = "agents-cloud-node.service"` + "\n"},
		repoText{"migrations/0001_x.sql", "-- agents_cloud\n"},
		// Other slices' names and glued names are not on-host names.
		repoText{"internal/x/x.go", strings.Join([]string{
			`"agents-cloud/audit/v1\x00"`, "agents-cloud-node-teardown-plan", "agents-cloud-m0-01", "images/agents-cloud-m0/data.raw",
			"/opt/agents-cloud-lab", "/var/lib/agents-cloud-soak", "/run/agents-cloud-android-display",
			"agents_cloud_test", "agents_cloud.audit_head", "AGENTS_CLOUD_TEST_DATABASE_URL", "AGENTS_PLATFORMS",
			"stop_unit_agents_cloud_node", "agents-cloud-network-witness", "/etc/agents-cloud-network-witness",
			".agents-cloud-recovery-d03", "/var/lib/agents-cloud-recovery", "the agents-cloud cookie", "getent passwd agents-cloud-lab",
			"COMPOSE_PROJECT_NAME=shapebox-dev", "shapebox-helper.service", "/etc/shapebox-services", "Description=Shapebox node",
		}, " ") + "\n"},
	)
	if p := checkOnHostNames(clean); len(p) != 0 {
		t.Fatalf("a skipped, allowed, glued or other-slice name was refused: %v", p)
	}
	only := func(extra ...repoText) []repoText { return append(clean[:len(clean):len(clean)], extra...) }
	for name, c := range map[string]struct {
		files []repoText
		want  string
	}{
		"node unit":          {only(repoText{"internal/installer/service.go", `const NodeServiceName = "agents-cloud-node.service"`}), "old unit"},
		"helper cgroup root": {only(repoText{"internal/hostruntime/cgroup.go", `const DelegatedCgroupRoot = "/sys/fs/cgroup/system.slice/agents-cloud-helper.service"`}), "old unit"},
		"network unit":       {only(repoText{"internal/serviceinstall/forwarding.go", "Before=agents-cloud-helper.service\\nRequires=agents-cloud-network.service"}), "old unit"},
		"unit after escape":  {only(repoText{"internal/serviceinstall/units.go", `"x\nagents-cloud-helper.service\n"`}), "old unit"},
		"bare unit":          {only(repoText{"docs/operator/x.md", "`systemctl restart agents-cloud-node`"}), "old unit"},
		"cp unit":            {only(repoText{"packaging/systemd/x.timer", "systemctl enable --now agents-cloud-control-plane-backup.timer"}), "old unit"},
		"sysusers file":      {only(repoText{"internal/releasebuild/build.go", `"share/sysusers.d/agents-cloud-control-plane.conf"`}), "old unit"},
		"cp account":         {only(repoText{"packaging/systemd/x.service", "User=agents-cloud-cp"}), "old account"},
		"runtime account":    {only(repoText{"docs/operator/install.md", "the `agents-cloud` account (UID/GID 61002)"}), "old account"},
		"passwd entry":       {only(repoText{"internal/serviceinstall/x_test.go", `"agents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin"`}), "old link alias or account entry"},
		"account command":    {only(repoText{"docs/operator/install.md", "`getent passwd agents-cloud`"}), "old account"},
		"account then UID":   {only(repoText{"docs/runbooks/service-install.md", "primary group `agents-cloud`, UID and GID 61002"}), "old account"},
		"unit user":          {only(repoText{"packaging/systemd/x.service", "[Service]\nUser=agents-cloud\n"}), "old account"},
		"account literal":    {only(repoText{"internal/serviceinstall/account.go", `const accountName = "agents-cloud"`}), "old account"},
		"link alias":         {only(repoText{"internal/hostruntime/x_linux.go", `link.Alias != "agents-cloud:"+claim.ID`}), "old link alias"},
		"node path":          {only(repoText{"internal/installer/service.go", `const NodeReleaseRoot = "/opt/agents-cloud-node/releases"`}), "old path"},
		"service path":       {only(repoText{"docs/runbooks/service-install.md", "`/etc/agents-cloud-services/helper.json`"}), "old path"},
		"relative path":      {only(repoText{"internal/x/x_test.go", `filepath.Join(root, "etc/agents-cloud-services")`}), "old path"},
		"data root":          {only(repoText{"docs/operator/x.md", `"data_dir": "/var/lib/agents-cloud",`}), "old path"},
		"cp config":          {only(repoText{"docs/operator/x.md", "--config /etc/agents-cloud/control-plane.json"}), "old path"},
		"backup state":       {only(repoText{"docs/runbooks/x.md", "/var/lib/agents-cloud-backup/status.json"}), "old path"},
		"lock":               {only(repoText{"internal/hostruntime/x_linux.go", `"/run/agents-cloud-helper-network.lock"`}), "old path"},
		"fleet lock":         {only(repoText{"internal/hostruntime/x_linux.go", `"/run/agents-cloud-fleet-identity.lock"`}), "old path"},
		"credentials":        {only(repoText{"internal/nodeclient/x.go", `"/run/credentials/agents-cloud-node.service"`}), "old unit"},
		"compose path":       {only(repoText{"packaging/compose.yaml", "- config:/run/agents-cloud-init/config"}), "old path"},
		"runtime directory":  {only(repoText{"internal/serviceinstall/units.go", "RuntimeDirectory=agents-cloud-helper"}), "old systemd directory"},
		"log env":            {only(repoText{"internal/telemetry/logging.go", `const LogFormatEnv = "AGENTS_CLOUD_LOG_FORMAT"`}), "old env"},
		"backup hook env":    {only(repoText{"internal/cprecovery/schedule.go", `"AGENTS_CLOUD_BACKUP_ENTRY=" + entry`}), "old env"},
		"compose env":        {only(repoText{"packaging/compose.yaml", "image: ${AGENTS_CONTROL_PLANE_IMAGE:?Set}"}), "old env"},
		"compose platform":   {only(repoText{"docs/control-plane-compose.md", "export AGENTS_PLATFORM=linux/arm64"}), "old env"},
		"database default":   {only(repoText{"packaging/compose.yaml", "POSTGRES_DB: agents_cloud"}), "old database"},
		"database role":      {only(repoText{"docs/operator/audit.md", "CREATE ROLE agents_cloud_owner LOGIN"}), "old database"},
		"backup textfile":    {only(repoText{"internal/cprecovery/x_test.go", `"agents_cloud_backup.prom"`}), "old database"},
		"deny probe table":   {only(repoText{"internal/hostruntime/network_deny_probe_linux.go", `const denyProbeTable = "agents_cloud_probe"`}), "old database"},
		"recovery app name":  {only(repoText{"internal/cprecovery/pg.go", `"PGAPPNAME=agents-cloud-recovery",`}), "old recovery name"},
		"restore temp name":  {only(repoText{"internal/cprecovery/restoreprivileges.go", `os.MkdirTemp("", "agents-cloud-restore-list-")`}), "old recovery name"},
		"owner marker":       {only(repoText{"internal/installer/apply.go", `".agents-cloud-owner"`}), "old marker"},
		"helper smoke root":  {only(repoText{"internal/hostruntime/cgroup.go", `const legacySmokeCgroup = "/sys/fs/cgroup/agents-cloud-helper-smoke"`}), "old pre-service cgroup root"},
		"helper persistent":  {only(repoText{"internal/serviceinstall/forwarding_teardown.go", `"/sys/fs/cgroup/agents-cloud-helper-persistent"`}), "old pre-service cgroup root"},
		"M0 root elsewhere":  {only(repoText{"internal/hostruntime/cgroup.go", `const m0Cgroup = "/sys/fs/cgroup/agents-cloud-m0"`}), "old lab M0 cgroup root"},
		"M0 root in a doc":   {only(repoText{"docs/operator/uninstall.md", "remove `/sys/fs/cgroup/agents-cloud-m0`"}), "old lab M0 cgroup root"},
		"download temp":      {only(repoText{"cmd/shapebox/user_file_stream_io.go", `temp := ".agents-cloud-download-" + hex.EncodeToString(random[:])`}), "old marker"},
		"test workspace":     {only(repoText{"internal/serviceinstall/forwarding_journal_linux_test.go", `dir, e := os.MkdirTemp("/run", "agents-cloud-drain-test-")`}), "old temporary name"},
		"teardown anchor":    {only(repoText{"internal/nodeteardown/receipt.go", `AnchorPrefix = ".agents-cloud-node-teardown-"`}), "old marker"},
		"unit description":   {only(repoText{"internal/serviceinstall/units.go", "Description=Agents Cloud privileged local helper"}), "old description"},
		"gecos":              {only(repoText{"packaging/sysusers.d/shapebox-control-plane.conf", `u shapebox-cp 61003 "Agents Cloud control plane" /nonexistent /usr/sbin/nologin`}), "old description"},
		"line number":        {only(repoText{"docs/x.md", "a\nb\nagents-cloud-cp\n"}), `docs/x.md:3: "agents-cloud-cp"`},
		"allowed elsewhere":  {only(repoText{"docs/operator/nodes.md", "agents-cloud-helper.service"}), "old unit"},
		"old unit file":      {only(repoText{"packaging/systemd/agents-cloud-control-plane.service", "[Unit]\n"}), "the file name holds the old unit"},
		"stale allowlist":    {[]repoText{clean[len(clean)-1]}, "is gone; remove it from onHostAllowed"},
	} {
		if p := checkOnHostNames(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
