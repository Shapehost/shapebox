package serviceinstall

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

const networkUnitName = "shapebox-network.service"
const networkConfigPath = configRoot + "/network.json"

type ForwardingSnapshot struct {
	BootID     string         `json:"boot_id"`
	Kernel     string         `json:"kernel"`
	Namespace  string         `json:"namespace"`
	Interfaces map[string]int `json:"interfaces"`
	Values     map[string]int `json:"values"`
}
type ForwardingPlan struct {
	Before ForwardingSnapshot `json:"before"`
	Unit   string             `json:"unit"`
}
type networkConfig struct {
	Version    int    `json:"version"`
	DataDir    string `json:"data_dir"`
	PlanDigest string `json:"plan_sha256"`
}
type networkIntent struct {
	Version      int                `json:"version"`
	ConfigSHA256 string             `json:"config_sha256"`
	Before       ForwardingSnapshot `json:"before"`
}
type networkCompletion struct {
	Version      int                `json:"version"`
	ConfigSHA256 string             `json:"config_sha256"`
	After        ForwardingSnapshot `json:"after"`
}
type forwardingIO interface {
	Observe(context.Context) (ForwardingSnapshot, error)
	Write(string, int) error
}

func forwardingTarget(before ForwardingSnapshot) ForwardingSnapshot {
	out := before
	out.Values = make(map[string]int, len(before.Values))
	for k, v := range before.Values {
		out.Values[k] = v
	}
	if before.Values["ip_forward"] == 0 {
		out.Values["ip_forward"] = 1
		for k := range out.Values {
			if strings.HasSuffix(k, "/forwarding") {
				out.Values[k] = 1
			}
		}
	}
	return out
}
func forwardingPartial(before ForwardingSnapshot) ForwardingSnapshot {
	out := forwardingTarget(before)
	if before.Values["ip_forward"] == 0 {
		out.Values["all/accept_redirects"] = 0
	}
	return out
}
func enableForwarding(ctx context.Context, io forwardingIO, before ForwardingSnapshot) error {
	current, e := io.Observe(ctx)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(current, before) {
		return ErrRecoveryRequired
	}
	if before.Values["ip_forward"] == 0 {
		if e = io.Write("ip_forward", 1); e != nil {
			return e
		}
		current, e = io.Observe(ctx)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(current, forwardingPartial(before)) {
			return ErrRecoveryRequired
		}
		if before.Values["all/accept_redirects"] != 0 {
			if e = io.Write("all/accept_redirects", before.Values["all/accept_redirects"]); e != nil {
				return e
			}
		}
	}
	current, e = io.Observe(ctx)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(current, forwardingTarget(before)) {
		return ErrRecoveryRequired
	}
	return nil
}

func networkUnit(p Plan) string {
	return "[Unit]\nDescription=Shapebox owned IPv4 forwarding preparation\nAfter=systemd-sysctl.service local-fs.target network-online.target\nWants=network-online.target\nBefore=shapebox-helper.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=root\nUMask=0077\nTimeoutStartSec=30s\nExecStart=" + releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent network-prepare --config " + networkConfigPath + "\n"
}
func loadNetworkConfig(path string) (networkConfig, string, error) {
	var c networkConfig
	if path != networkConfigPath {
		return c, "", errors.New("fixed installed network config required")
	}
	b, e := readForwardingPrivate(path, maxJSON)
	if e != nil {
		return c, "", e
	}
	if len(b) > maxJSON || decode(b, &c) != nil || c.Version != 1 || !safePathText(c.DataDir) || !validHash(c.PlanDigest) {
		return c, "", ErrRecoveryRequired
	}
	if e = rootPath(c.DataDir, true); e != nil {
		return c, "", e
	}
	return c, hash(b), nil
}

// PrepareIPv4Forwarding is called by the owned boot unit. Interrupted writes never retry implicitly.
func PrepareIPv4Forwarding(ctx context.Context, path string) error {
	return networkTransaction(ctx, path, false)
}

// RecoverIPv4Forwarding rolls back only a same-boot, unchanged, owned transaction.
// It requires inactive managed services and leaves a tombstone preventing reapplication this boot.
func RecoverIPv4Forwarding(ctx context.Context, path string) error {
	return networkTransaction(ctx, path, true)
}
func networkTransaction(ctx context.Context, path string, recover bool) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	// Select DATA and the configuration digest under the same lock as the journal.
	lock, e := lockData(configRoot)
	if e != nil {
		return e
	}
	defer lock.Close()
	return networkTransactionWithLock(ctx, path, recover, lock)
}

// Standalone callers own the lock for this entire call. Teardown borrows
// one from its caller. Both paths recheck it before journal and sysctl writes.
func networkTransactionLocked(ctx context.Context, path string, recover bool, intact func() bool) error {
	if intact == nil || !intact() {
		return ErrRecoveryRequired
	}
	c, configSHA, e := loadNetworkConfig(path)
	if e != nil {
		return e
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	io, e := newForwardingIO()
	if e != nil {
		return e
	}
	current, e := io.Observe(ctx)
	if e != nil {
		return e
	}
	if recover {
		for _, unit := range []string{nodeUnitName, helperUnitName} {
			s, e := inspect(ctx, unit)
			if e != nil {
				return e
			}
			if s.ActiveState != "inactive" && s.LoadState != "not-found" {
				return errors.New("stop managed services before forwarding recovery")
			}
		}
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	return forwardingJournalTransaction(ctx, c, configSHA, io, current, recover, intact)
}

// The caller holds the installation lock and has checked service inactivity
// for rollback. Only the observed boot can supply the transaction journal.
func forwardingJournalTransaction(ctx context.Context, c networkConfig, configSHA string, io forwardingIO, current ForwardingSnapshot, recover bool, intact func() bool) error {
	if intact == nil || !intact() {
		return ErrRecoveryRequired
	}
	var e error
	root := filepath.Join(c.DataDir, "service-network")
	if _, e = os.Lstat(root); os.IsNotExist(e) {
		if recover {
			return ErrRecoveryRequired
		}
		if !intact() {
			return ErrRecoveryRequired
		}
		if e = os.Mkdir(root, 0700); e != nil {
			return e
		}
		if e = syncDir(c.DataDir); e != nil {
			return e
		}
	} else if e != nil {
		return e
	}
	if e = rootPath(root, true); e != nil {
		return e
	}
	st, e := os.Stat(root)
	if e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		return e
	}
	if len(entries) > 64 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		if !entry.IsDir() || !bootPattern.MatchString(entry.Name()) {
			return ErrRecoveryRequired
		}
	}
	dir := filepath.Join(root, current.BootID)
	if _, e = os.Lstat(dir); os.IsNotExist(e) {
		if recover && len(entries) > 0 {
			return fmt.Errorf("%w: no forwarding journal for current boot %s, rollback cannot use another boot's records", ErrRecoveryRequired, current.BootID)
		}
		if recover || len(entries) >= 64 {
			return ErrRecoveryRequired
		}
		if !intact() {
			return ErrRecoveryRequired
		}
		if e = os.Mkdir(dir, 0700); e != nil {
			return e
		}
		if e = syncDir(root); e != nil {
			return e
		}
		intent := networkIntent{1, configSHA, current}
		b, _ := json.Marshal(intent)
		if !intact() {
			return ErrRecoveryRequired
		}
		if e = exclusive(filepath.Join(dir, "intent.json"), b, 0600); e != nil {
			return e
		}
		if e = enableForwarding(ctx, lockedForwardingIO{io, intact}, current); e != nil {
			return e
		}
		done := networkCompletion{1, configSHA, forwardingTarget(current)}
		b, _ = json.Marshal(done)
		if !intact() {
			return ErrRecoveryRequired
		}
		return exclusive(filepath.Join(dir, "complete.json"), b, 0600)
	} else if e != nil {
		return e
	}
	if e = rootPath(dir, true); e != nil {
		return e
	}
	st, e = os.Stat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	list, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(list) < 1 || len(list) > 2 {
		return ErrRecoveryRequired
	}
	for _, v := range list {
		if v.Name() != "intent.json" && v.Name() != "complete.json" {
			return ErrRecoveryRequired
		}
	}
	read := func(name string, out any) error {
		b, e := readForwardingPrivate(filepath.Join(dir, name), 1<<20)
		if e != nil {
			return e
		}
		return decode(b, out)
	}

	var intent networkIntent
	if e = read("intent.json", &intent); e != nil {
		return ErrRecoveryRequired
	}
	if intent.Version != 1 || intent.ConfigSHA256 != configSHA || !validForwardingSnapshot(intent.Before) {
		return ErrRecoveryRequired
	}
	if intent.Before.BootID != current.BootID {
		if recover {
			return fmt.Errorf("%w: forwarding intent does not belong to current boot %s, preserve the journal for investigation", ErrRecoveryRequired, current.BootID)
		}
		return ErrRecoveryRequired
	}
	if !recover {
		var done networkCompletion
		if e = read("complete.json", &done); e != nil {
			return ErrRecoveryRequired
		}
		if done.Version != 1 || done.ConfigSHA256 != configSHA || !reflect.DeepEqual(done.After, forwardingTarget(intent.Before)) || !reflect.DeepEqual(current, done.After) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !recoverableForwarding(current, intent.Before) {
		return ErrRecoveryRequired
	}
	if e = forwardingRuntimeDrained(ctx); e != nil {
		return e
	}
	// Record rollback intent before touching sysctls. An interrupted rollback is
	// deliberately blocked instead of guessing the last successfully restored key.
	b, _ := json.Marshal(struct {
		Version      int    `json:"version"`
		ConfigSHA256 string `json:"config_sha256"`
	}{1, configSHA})
	if !intact() {
		return ErrRecoveryRequired
	}
	if e = exclusive(filepath.Join(dir, "rollback.json"), b, 0600); e != nil {
		return e
	}
	if e = restoreForwarding(ctx, drainCheckedIO{lockedForwardingIO{io, intact}, ctx}, intent.Before); e != nil {
		return e
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	return exclusive(filepath.Join(dir, "rolled-back.json"), []byte("{\"version\":1}\n"), 0600)
}
func restoreForwarding(ctx context.Context, io forwardingIO, before ForwardingSnapshot) error {
	expected, e := io.Observe(ctx)
	if e != nil {
		return e
	}
	if !recoverableForwarding(expected, before) {
		return ErrRecoveryRequired
	}
	step := func(key string, value int) error {
		now, e := io.Observe(ctx)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(now, expected) {
			return ErrRecoveryRequired
		}
		if now.Values[key] == value {
			return nil
		}
		next := now
		next.Values = map[string]int{}
		for k, v := range now.Values {
			next.Values[k] = v
		}
		next.Values[key] = value
		if key == "ip_forward" {
			for k := range next.Values {
				if strings.HasSuffix(k, "/forwarding") {
					next.Values[k] = value
				}
			}
			next.Values["all/accept_redirects"] = 1 - value
		}
		if e = io.Write(key, value); e != nil {
			return e
		}
		actual, e := io.Observe(ctx)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(actual, next) {
			return ErrRecoveryRequired
		}
		expected = next
		return nil
	}
	if e = step("ip_forward", before.Values["ip_forward"]); e != nil {
		return e
	}
	keys := []string{}
	for k := range before.Values {
		if strings.HasSuffix(k, "/forwarding") && k != "all/forwarding" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if e = step(k, before.Values[k]); e != nil {
			return e
		}
	}
	if e = step("all/accept_redirects", before.Values["all/accept_redirects"]); e != nil {
		return e
	}
	actual, e := io.Observe(ctx)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(actual, before) {
		return ErrRecoveryRequired
	}
	return nil
}

// verifyForwardingCompletion never creates files or writes sysctls. Strict
// inventory equality deliberately refuses unverified runtime-interface drift.
func verifyForwardingCompletion(ctx context.Context, path string) error {
	c, sha, e := loadNetworkConfig(path)
	if e != nil {
		return e
	}
	io, e := newForwardingIO()
	if e != nil {
		return e
	}
	now, e := io.Observe(ctx)
	if e != nil {
		return e
	}
	return verifyForwardingJournal(filepath.Join(c.DataDir, "service-network", now.BootID), sha, now)
}
func verifyForwardingJournal(dir, sha string, now ForwardingSnapshot) error {
	if e := rootPath(dir, true); e != nil {
		return e
	}
	st, e := os.Stat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 2 {
		return ErrRecoveryRequired
	}
	for _, v := range entries {
		if v.Name() != "intent.json" && v.Name() != "complete.json" {
			return ErrRecoveryRequired
		}
	}
	read := func(name string, value any) error {
		b, e := readForwardingPrivate(filepath.Join(dir, name), 1<<20)
		if e != nil {
			return e
		}
		return decode(b, value)
	}

	var intent networkIntent
	var done networkCompletion
	if read("intent.json", &intent) != nil || read("complete.json", &done) != nil || intent.Version != 1 || done.Version != 1 || intent.ConfigSHA256 != sha || done.ConfigSHA256 != sha || !validForwardingSnapshot(intent.Before) || !reflect.DeepEqual(done.After, forwardingTarget(intent.Before)) {
		return fmt.Errorf("%w: the boot's forwarding journal %s is not one completed preparation of this configuration", ErrRecoveryRequired, dir)
	}
	if d := forwardingDifference(done.After, now); d != "" {
		return fmt.Errorf("%w: the live forwarding state differs from the boot's completion record (%s/complete.json), first at %s", ErrRecoveryRequired, dir, d)
	}
	if !reflect.DeepEqual(now, done.After) {
		return fmt.Errorf("%w: the live forwarding state differs from the boot's completion record (%s/complete.json)", ErrRecoveryRequired, dir)
	}
	return nil
}

// forwardingDifference names the first object (in a fixed order: boot,
// kernel, namespace, then interfaces and IPv4 settings by name) where the
// live snapshot got differs from the record want; "" when none does.
func forwardingDifference(want, got ForwardingSnapshot) string {
	switch {
	case want.BootID != got.BootID:
		return fmt.Sprintf("boot_id %q (record %q)", got.BootID, want.BootID)
	case want.Kernel != got.Kernel:
		return fmt.Sprintf("kernel %q (record %q)", got.Kernel, want.Kernel)
	case want.Namespace != got.Namespace:
		return fmt.Sprintf("network namespace %q (record %q)", got.Namespace, want.Namespace)
	}
	for _, name := range unionKeys(want.Interfaces, got.Interfaces) {
		w, inRecord := want.Interfaces[name]
		g, live := got.Interfaces[name]
		switch {
		case !inRecord:
			return fmt.Sprintf("interface %s (ifindex %d), which is not in the record", name, g)
		case !live:
			return fmt.Sprintf("interface %s (ifindex %d in the record), which is gone", name, w)
		case w != g:
			return fmt.Sprintf("interface %s, ifindex %d (record %d)", name, g, w)
		}
	}
	for _, key := range unionKeys(want.Values, got.Values) {
		w, inRecord := want.Values[key]
		g, live := got.Values[key]
		switch {
		case !inRecord:
			return fmt.Sprintf("IPv4 setting %s=%d, which is not in the record", key, g)
		case !live:
			return fmt.Sprintf("IPv4 setting %s (%d in the record), which is gone", key, w)
		case w != g:
			return fmt.Sprintf("IPv4 setting %s=%d (record %d)", key, g, w)
		}
	}
	return ""
}

func unionKeys(a, b map[string]int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range []map[string]int{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// withoutHeldLink is the live snapshot now without exactly the one host
// interface a live held pool allocation adds (HeldPersistentNetwork: the
// veth host end link, at the claim's recorded ifindex, with the alias
// "shapebox:<claim ID>"), and without that interface's IPv4 settings,
// which must be the kernel's copy of the default/ settings (the product
// writes none: network_pool_linux.go setup sets only the host end's IPv6
// disable_ipv6, outside this snapshot). Anything else about the interface
// refuses, naming it; every other difference is left for the unmodified
// journal comparison.
func withoutHeldLink(now ForwardingSnapshot, link string, index int, wantAlias, alias string) (ForwardingSnapshot, error) {
	got, ok := now.Interfaces[link]
	switch {
	case link == "" || index <= 0:
		return now, fmt.Errorf("%w: no held host link to exempt", ErrRecoveryRequired)
	case !ok:
		return now, fmt.Errorf("%w: the held allocation's host link %s (ifindex %d) is not on the host", ErrRecoveryRequired, link, index)
	case got != index:
		return now, fmt.Errorf("%w: interface %s has ifindex %d, not the held allocation's recorded %d", ErrRecoveryRequired, link, got, index)
	case alias != wantAlias:
		return now, fmt.Errorf("%w: interface %s has the alias %q, not the held allocation's %q", ErrRecoveryRequired, link, alias, wantAlias)
	}
	out := ForwardingSnapshot{BootID: now.BootID, Kernel: now.Kernel, Namespace: now.Namespace, Interfaces: map[string]int{}, Values: map[string]int{}}
	for k, v := range now.Interfaces {
		if k != link {
			out.Interfaces[k] = v
		}
	}
	defaults := 0
	for k := range now.Values {
		if strings.HasPrefix(k, "default/") {
			defaults++
		}
	}
	own := 0
	for _, k := range unionKeys(now.Values, nil) {
		v := now.Values[k]
		suffix, held := strings.CutPrefix(k, link+"/")
		if !held {
			out.Values[k] = v
			continue
		}
		d, ok := now.Values["default/"+suffix]
		if !ok || d != v {
			return now, fmt.Errorf("%w: the held host link's IPv4 setting %s=%d is not the default/%s copy (%d, present %t)", ErrRecoveryRequired, k, v, suffix, d, ok)
		}
		own++
	}
	if own != defaults {
		return now, fmt.Errorf("%w: the held host link %s has %d IPv4 settings, not the %d default/ ones", ErrRecoveryRequired, link, own, defaults)
	}
	return out, nil
}

var confKeys = strings.Fields("forwarding mc_forwarding bc_forwarding accept_redirects secure_redirects shared_media rp_filter send_redirects accept_source_route accept_local src_valid_mark proxy_arp medium_id bootp_relay log_martians tag arp_filter arp_announce arp_ignore arp_accept arp_notify arp_evict_nocarrier proxy_arp_pvlan force_igmp_version igmpv2_unsolicited_report_interval igmpv3_unsolicited_report_interval ignore_routes_with_linkdown drop_gratuitous_arp disable_xfrm disable_policy promote_secondaries route_localnet drop_unicast_in_l2_multicast")
var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func validForwardingSnapshot(s ForwardingSnapshot) bool {
	if !bootPattern.MatchString(s.BootID) || !strings.HasPrefix(s.Kernel, "6.8.") || len(s.Kernel) > 128 || !regexp.MustCompile(`^net:\[[0-9]+\]$`).MatchString(s.Namespace) || len(s.Interfaces) > 256 || len(s.Values) > 9000 {
		return false
	}
	allowed := map[string]bool{}
	for _, k := range confKeys {
		allowed[k] = true
	}
	for name, index := range s.Interfaces {
		if !interfaceName.MatchString(name) || name == "all" || name == "default" || index <= 0 {
			return false
		}
	}
	for key, value := range s.Values {
		if key == "ip_forward" {
			if value < 0 || value > 1 {
				return false
			}
			continue
		}
		parts := strings.Split(key, "/")
		if len(parts) != 2 || !allowed[parts[1]] {
			return false
		}
		if parts[0] != "all" && parts[0] != "default" {
			if _, ok := s.Interfaces[parts[0]]; !ok {
				return false
			}
		}
		if parts[1] == "forwarding" || parts[1] == "accept_redirects" {
			if value < 0 || value > 1 {
				return false
			}
		}
	}
	for _, key := range []string{"ip_forward", "all/forwarding", "default/forwarding", "all/accept_redirects"} {
		if _, ok := s.Values[key]; !ok {
			return false
		}
	}
	return s.Values["ip_forward"] == s.Values["all/forwarding"]
}

func recoverableForwarding(current, before ForwardingSnapshot) bool {
	return validForwardingSnapshot(before) && (reflect.DeepEqual(current, before) || reflect.DeepEqual(current, forwardingPartial(before)) || reflect.DeepEqual(current, forwardingTarget(before)))
}

func validateLROFeatures(names, features []byte, count uint32) error {
	if count == 0 || count > 256 || len(names) != int(count)*32 || len(features) != int((count+31)/32)*16 {
		return errors.New("invalid bounded feature response")
	}
	found := false
	for i := uint32(0); i < count; i++ {
		if strings.TrimRight(string(names[i*32:(i+1)*32]), "\x00") != "rx-lro" {
			continue
		}
		if found {
			return errors.New("duplicate LRO feature")
		}
		found = true
		offset := int(i/32) * 16
		mask := uint32(1) << (i % 32)
		requested := binary.NativeEndian.Uint32(features[offset+4:])
		active := binary.NativeEndian.Uint32(features[offset+8:])
		if (requested|active)&mask != 0 {
			return errors.New("requested or active LRO prevents managed forwarding")
		}
	}
	if !found {
		return errors.New("LRO feature identity unavailable")
	}
	return nil
}

type lockedForwardingIO struct {
	forwardingIO
	intact func() bool
}

func (d lockedForwardingIO) Write(key string, value int) error {
	if d.intact == nil || !d.intact() {
		return ErrRecoveryRequired
	}
	return d.forwardingIO.Write(key, value)
}

type drainCheckedIO struct {
	lockedForwardingIO
	ctx context.Context
}

func (d drainCheckedIO) Write(key string, value int) error {
	if e := forwardingRuntimeDrained(d.ctx); e != nil {
		return e
	}
	return d.lockedForwardingIO.Write(key, value)
}

// Read through one verified descriptor and cap allocation even if a file grows.
func readForwardingPrivate(path string, limit int64) ([]byte, error) {
	if limit < 1 || limit > 1<<20 {
		return nil, ErrRecoveryRequired
	}
	if e := rootPath(path, false); e != nil {
		return nil, e
	}
	f, e := readRegular(path, limit)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Mode().Perm() != 0600 {
		return nil, ErrRecoveryRequired
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, ErrRecoveryRequired
	}
	return b, nil
}
