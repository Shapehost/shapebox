package serviceinstall

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

const networkUnitName = "agents-cloud-network.service"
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
	return "[Unit]\nDescription=Agents Cloud owned IPv4 forwarding preparation\nAfter=systemd-sysctl.service local-fs.target network-online.target\nWants=network-online.target\nBefore=agents-cloud-helper.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=root\nUMask=0077\nTimeoutStartSec=30s\nExecStart=" + releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent network-prepare --config " + networkConfigPath + "\n"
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
	c, configSHA, e := loadNetworkConfig(path)
	if e != nil {
		return e
	}
	lock, e := lockData(configRoot)
	if e != nil {
		return e
	}
	defer lock.Close()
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
	root := filepath.Join(c.DataDir, "service-network")
	if _, e = os.Lstat(root); os.IsNotExist(e) {
		if recover {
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
		if recover || len(entries) >= 64 {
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
		if e = exclusive(filepath.Join(dir, "intent.json"), b, 0600); e != nil {
			return e
		}
		if e = enableForwarding(ctx, io, current); e != nil {
			return e
		}
		done := networkCompletion{1, configSHA, forwardingTarget(current)}
		b, _ = json.Marshal(done)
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
	if intent.Version != 1 || intent.ConfigSHA256 != configSHA || intent.Before.BootID != current.BootID || !validForwardingSnapshot(intent.Before) {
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
	if e = exclusive(filepath.Join(dir, "rollback.json"), b, 0600); e != nil {
		return e
	}
	if e = restoreForwarding(ctx, drainCheckedIO{io, ctx}, intent.Before); e != nil {
		return e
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
	if read("intent.json", &intent) != nil || read("complete.json", &done) != nil || intent.Version != 1 || done.Version != 1 || intent.ConfigSHA256 != sha || done.ConfigSHA256 != sha || !validForwardingSnapshot(intent.Before) || !reflect.DeepEqual(done.After, forwardingTarget(intent.Before)) || !reflect.DeepEqual(now, done.After) {
		return ErrRecoveryRequired
	}
	return nil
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

type drainCheckedIO struct {
	forwardingIO
	ctx context.Context
}

func (d drainCheckedIO) Write(key string, value int) error {
	if e := forwardingRuntimeDrained(d.ctx); e != nil {
		return e
	}
	return d.forwardingIO.Write(key, value)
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
