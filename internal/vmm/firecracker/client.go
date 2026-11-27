// Package firecracker implements a deliberately narrow Firecracker 1.16 API client.
// It does not launch processes, allocate host resources, fence runtimes or retry mutations.
package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const MaxResponseBytes = 64 << 10
const maxRequestBytes = 64 << 10

var ErrResponseTooLarge = errors.New("firecracker response exceeds limit")
var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// APIError keeps the bounded upstream fault available for local diagnostics.
// Do not expose Fault to public clients: upstream messages may contain host paths.
type APIError struct {
	Method, Path string
	StatusCode   int
	Fault        string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("firecracker %s %s: HTTP %d", e.Method, e.Path, e.StatusCode)
}

type Client struct {
	http *http.Client
	// snapshot carries only PUT /snapshot/create. Firecracker answers it after
	// it has written the whole guest memory file and the state file, so its
	// duration grows with guest memory and host storage throughput; the short
	// per-call bound of every other request does not apply to it.
	snapshot  *http.Client
	transport *http.Transport
}

// SnapshotCreateTimeout bounds one PUT /snapshot/create exchange, including
// its body. The caller's context still applies and is normally shorter (the
// helper runs a suspend under its checkpoint grant, at most 30 s). It is not
// the client's per-call timeout: a full snapshot of a 512 MiB guest on lab02
// took longer than the 2 s every persistent session passes to New, which left
// the guest paused with a retained suspend intent (W3″, 27 November).
const SnapshotCreateTimeout = 60 * time.Second

// New binds all requests to one protected Unix socket, ignoring proxy environment
// variables and redirects. timeout bounds the entire exchange, including its
// body, of every request except PUT /snapshot/create, which
// SnapshotCreateTimeout (or a larger timeout) bounds instead.
func New(socketPath string, timeout time.Duration) (*Client, error) {
	if !filepath.IsAbs(socketPath) || strings.ContainsRune(socketPath, 0) {
		return nil, errors.New("absolute Unix socket path required")
	}
	if timeout <= 0 {
		return nil, errors.New("positive request timeout required")
	}
	snapshotTimeout := SnapshotCreateTimeout
	if timeout > snapshotTimeout {
		snapshotTimeout = timeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	// The shared transport's header bound is the longest exchange's; each
	// http.Client's Timeout bounds its own requests' whole exchange.
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socketPath)
	}, MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: snapshotTimeout, IdleConnTimeout: 30 * time.Second}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		http:      &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: noRedirect},
		snapshot:  &http.Client{Transport: transport, Timeout: snapshotTimeout, CheckRedirect: noRedirect},
		transport: transport,
	}, nil
}
func (c *Client) Close() { c.transport.CloseIdleConnections() }

func (c *Client) do(ctx context.Context, method, endpoint string, input, output any, expected int) error {
	return c.doWith(ctx, c.http, method, endpoint, input, output, expected)
}
func (c *Client) doWith(ctx context.Context, client *http.Client, method, endpoint string, input, output any, expected int) error {
	var data []byte
	var err error
	if input != nil {
		data, err = json.Marshal(input)
		if err != nil {
			return err
		}
		if len(data) > maxRequestBytes {
			return errors.New("firecracker request exceeds limit")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker %s %s: %w", method, endpoint, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read firecracker response: %w", err)
	}
	if len(body) > MaxResponseBytes {
		return ErrResponseTooLarge
	}
	if response.StatusCode != expected {
		var fault struct {
			Fault string `json:"fault_message"`
		}
		_ = json.Unmarshal(body, &fault)
		return &APIError{Method: method, Path: endpoint, StatusCode: response.StatusCode, Fault: fault.Fault}
	}
	if output != nil {
		if err = json.Unmarshal(body, output); err != nil {
			return fmt.Errorf("decode firecracker response: %w", err)
		}
	}
	return nil
}

// Paths are absolute paths inside the jail. The host helper must additionally
// enforce file ownership, symlink handling and assignment-specific allowlists.
func jailPath(p string) bool {
	return strings.HasPrefix(p, "/") && p != "/" && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}

type MachineConfig struct {
	VCPUCount  int  `json:"vcpu_count"`
	MemSizeMiB int  `json:"mem_size_mib"`
	SMT        bool `json:"smt"`
}
type BootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args,omitempty"`
	InitrdPath      string `json:"initrd_path,omitempty"`
}
type Drive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
	CacheType    string `json:"cache_type,omitempty"`
}
type Vsock struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}
type InstanceInfo struct {
	AppName    string `json:"app_name"`
	ID         string `json:"id"`
	State      string `json:"state"`
	VMMVersion string `json:"vmm_version"`
}
type SnapshotPaths struct {
	MemoryPath string
	StatePath  string
}

// LoadSnapshot deliberately excludes resume_vm, diff snapshots and UFFD. Loading
// returns a paused VM; the controller must validate ownership before Resume.
type NetworkOverride struct {
	IfaceID     string `json:"iface_id"`
	HostDevName string `json:"host_dev_name"`
}
type LoadSnapshot struct {
	NetworkOverrides []NetworkOverride
	MemoryPath       string
	StatePath        string
	ClockRealtime    bool
	VsockPath        string
}

func (c *Client) ConfigureMachine(ctx context.Context, cfg MachineConfig) error {
	if cfg.VCPUCount < 1 || cfg.VCPUCount > 32 || (cfg.VCPUCount != 1 && cfg.VCPUCount%2 != 0) || cfg.MemSizeMiB < 1 || (cfg.SMT && cfg.VCPUCount%2 != 0) {
		return errors.New("invalid machine configuration")
	}
	return c.do(ctx, http.MethodPut, "/machine-config", cfg, nil, http.StatusNoContent)
}
func (c *Client) ConfigureBoot(ctx context.Context, cfg BootSource) error {
	if !jailPath(cfg.KernelImagePath) || (cfg.InitrdPath != "" && !jailPath(cfg.InitrdPath)) {
		return errors.New("invalid jailed boot path")
	}
	return c.do(ctx, http.MethodPut, "/boot-source", cfg, nil, http.StatusNoContent)
}
func (c *Client) ConfigureDrive(ctx context.Context, cfg Drive) error {
	if !identifier.MatchString(cfg.DriveID) || !jailPath(cfg.PathOnHost) || (cfg.CacheType != "" && cfg.CacheType != "Unsafe" && cfg.CacheType != "Writeback") {
		return errors.New("invalid drive configuration")
	}
	return c.do(ctx, http.MethodPut, "/drives/"+cfg.DriveID, cfg, nil, http.StatusNoContent)
}

type NetworkInterface struct {
	IfaceID     string `json:"iface_id"`
	HostDevName string `json:"host_dev_name"`
	GuestMAC    string `json:"guest_mac"`
}

func (c *Client) ConfigureNetwork(ctx context.Context, cfg NetworkInterface) error {
	mac, err := net.ParseMAC(cfg.GuestMAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || !identifier.MatchString(cfg.IfaceID) || !identifier.MatchString(cfg.HostDevName) || len(cfg.HostDevName) > 15 {
		return errors.New("invalid fixed smoke network configuration")
	}
	return c.do(ctx, http.MethodPut, "/network-interfaces/"+cfg.IfaceID, cfg, nil, http.StatusNoContent)
}
func (c *Client) ConfigureVsock(ctx context.Context, cfg Vsock) error {
	if cfg.GuestCID < 3 || cfg.GuestCID == ^uint32(0) || !jailPath(cfg.UDSPath) {
		return errors.New("invalid vsock configuration")
	}
	return c.do(ctx, http.MethodPut, "/vsock", cfg, nil, http.StatusNoContent)
}
func (c *Client) Start(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/actions", struct {
		Action string `json:"action_type"`
	}{"InstanceStart"}, nil, http.StatusNoContent)
}
func (c *Client) Inspect(ctx context.Context) (InstanceInfo, error) {
	var info InstanceInfo
	if err := c.do(ctx, http.MethodGet, "/", nil, &info, http.StatusOK); err != nil {
		return info, err
	}
	if info.ID == "" || info.AppName == "" || info.VMMVersion == "" || (info.State != "Running" && info.State != "Paused" && info.State != "Not started") {
		return InstanceInfo{}, errors.New("invalid instance info")
	}
	return info, nil
}
func (c *Client) Pause(ctx context.Context) error  { return c.setState(ctx, "Paused") }
func (c *Client) Resume(ctx context.Context) error { return c.setState(ctx, "Resumed") }
func (c *Client) setState(ctx context.Context, state string) error {
	return c.do(ctx, http.MethodPatch, "/vm", struct {
		State string `json:"state"`
	}{state}, nil, http.StatusNoContent)
}
func (c *Client) CreateFullSnapshot(ctx context.Context, cfg SnapshotPaths) error {
	if !jailPath(cfg.MemoryPath) || !jailPath(cfg.StatePath) || cfg.MemoryPath == cfg.StatePath {
		return errors.New("invalid snapshot paths")
	}
	request := struct {
		Memory string `json:"mem_file_path"`
		State  string `json:"snapshot_path"`
		Type   string `json:"snapshot_type"`
	}{cfg.MemoryPath, cfg.StatePath, "Full"}
	return c.doWith(ctx, c.snapshot, http.MethodPut, "/snapshot/create", request, nil, http.StatusNoContent)
}
func (c *Client) LoadSnapshot(ctx context.Context, cfg LoadSnapshot) error {
	if len(cfg.NetworkOverrides) > 1 || (len(cfg.NetworkOverrides) == 1 && (cfg.NetworkOverrides[0].IfaceID != "eth0" || cfg.NetworkOverrides[0].HostDevName != "tap0")) {
		return errors.New("invalid checkpoint network override")
	}
	if !jailPath(cfg.MemoryPath) || !jailPath(cfg.StatePath) || cfg.MemoryPath == cfg.StatePath || (cfg.VsockPath != "" && !jailPath(cfg.VsockPath)) {
		return errors.New("invalid snapshot load paths")
	}
	type backend struct {
		Type string `json:"backend_type"`
		Path string `json:"backend_path"`
	}
	type vsock struct {
		Path string `json:"uds_path"`
	}
	request := struct {
		Network []NetworkOverride `json:"network_overrides,omitempty"`
		Backend backend           `json:"mem_backend"`
		State   string            `json:"snapshot_path"`
		Resume  bool              `json:"resume_vm"`
		Clock   bool              `json:"clock_realtime"`
		Vsock   *vsock            `json:"vsock_override,omitempty"`
	}{Network: cfg.NetworkOverrides, Backend: backend{"File", cfg.MemoryPath}, State: cfg.StatePath, Clock: cfg.ClockRealtime}
	if cfg.VsockPath != "" {
		request.Vsock = &vsock{cfg.VsockPath}
	}
	return c.do(ctx, http.MethodPut, "/snapshot/load", request, nil, http.StatusNoContent)
}
