// Command preview-dns-review compares two pinned JSON lines offline. It cannot
// verify that the export is complete, the addresses are still assigned to the
// gateway, or the public DNS answers agree with the export.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

const maxInput = 1 << 20

type expected struct {
	Dashboard string   `json:"dashboard"`
	Base      string   `json:"base"`
	Addresses []string `json:"addresses"`
}

// Shared is mandatory in the pinned customer input, even when no shared
// gateway exists. The command mode and the reviewed schema must agree.
type customerExpected struct {
	expected
	Shared string `json:"shared"`
}

type record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type inventory struct {
	Records []record `json:"records"`
}

type report struct {
	Scope              string `json:"scope"`
	ExpectedSHA256     string `json:"expected_sha256"`
	InventorySHA256    string `json:"inventory_sha256"`
	A                  int    `json:"a"`
	AAAA               int    `json:"aaaa"`
	BaseIsPublicSuffix bool   `json:"base_is_public_suffix"`
	Admission          bool   `json:"admission"`
}

// Require the exact compact struct encoding plus LF. This also rejects
// duplicate keys, alternate key casing and provider fields lost in decoding.
func pinned(line []byte, pin string, dst any) bool {
	sum := sha256.Sum256(line)
	if hex.EncodeToString(sum[:]) != pin || json.Unmarshal(line, dst) != nil {
		return false
	}
	raw, err := json.Marshal(dst)
	return err == nil && bytes.Equal(append(raw, '\n'), line)
}

func review(args []string, in io.Reader) (report, bool) {
	customer := len(args) == 3 && args[0] == "--customer"
	if customer {
		args = args[1:]
	}
	if len(args) != 2 {
		return report{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil || len(raw) > maxInput {
		return report{}, false
	}
	i := bytes.IndexByte(raw, '\n')
	var want expected
	var got inventory
	if i < 0 || !pinned(raw[i+1:], args[1], &got) {
		return report{}, false
	}
	scope := "offline_preview_dns_comparison"
	if customer {
		var assignment customerExpected
		if !pinned(raw[:i+1], args[0], &assignment) {
			return report{}, false
		}
		want = assignment.expected
		if _, err := previeworigin.CustomerRegistration(want.Dashboard, assignment.Shared, want.Base); err != nil {
			return report{}, false
		}
		scope = "offline_customer_preview_dns_comparison"
	} else if !pinned(raw[:i+1], args[0], &want) {
		return report{}, false
	}
	policy, err := previeworigin.New(want.Dashboard, want.Base)
	if err != nil || len(want.Addresses) == 0 || len(got.Records) != len(want.Addresses) {
		return report{}, false
	}
	base, err := url.Parse(policy.BaseOrigin())
	if err != nil {
		return report{}, false
	}
	name := "*." + base.Hostname()
	result := report{Scope: scope, ExpectedSHA256: args[0],
		InventorySHA256: args[1], BaseIsPublicSuffix: policy.BaseIsPublicSuffix(), Admission: false}

	// Consume each approved address exactly once. Never resolve a name or
	// discard unmatched records when normalizing the provider export.
	remaining := make(map[string]string, len(want.Addresses))
	for _, value := range want.Addresses {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.String() != value || ip.Zone() != "" || ip.Is4In6() ||
			!ip.IsGlobalUnicast() || ip.IsPrivate() || remaining[value] != "" {
			return report{}, false
		}
		if ip.Is4() {
			remaining[value] = "A"
			result.A++
		} else {
			remaining[value] = "AAAA"
			result.AAAA++
		}
	}
	for _, rr := range got.Records {
		family, ok := remaining[rr.Value]
		if !ok || rr.Name != name || rr.Type != family {
			return report{}, false
		}
		delete(remaining, rr.Value)
	}
	return result, len(remaining) == 0
}

func run(args []string, in io.Reader, out, stderr io.Writer) int {
	result, ok := review(args, in)
	if !ok {
		fmt.Fprintln(stderr, "offline preview DNS comparison refused")
		return 1
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
