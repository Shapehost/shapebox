package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/revs3frozen"
)

// T24 (wire half) and T27: the helper's smoke and lookup replies carrying
// the largest retried receipt decode through the node's one strict decoder
// within its bound; a REV_S3 node refuses them, and accepts a reply
// without a retry.
func TestHelperRepliesCarryRetryRecord(t *testing.T) {
	receipt := allowretryfixture.LargestReceipt()
	if !receipt.ValidQualificationEvidence() {
		t.Fatal("fixture")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+receipt.OperationID+`"}`))
	r.Header.Set("Content-Type", "application/json")
	serveSmoke(w, r, func(context.Context, string) (hostruntime.Receipt, error) { return receipt, nil })
	if w.Code != 200 || w.Body.Len() > responseLimit {
		t.Fatal(w.Code, w.Body.Len())
	}
	var smoke SmokeResponse
	if e := decodeHelperResponse(w.Body.Bytes(), &smoke); e != nil || !reflect.DeepEqual(smoke.Receipt, receipt) {
		t.Fatal("smoke reply", e)
	}
	var frozenSmoke revs3frozen.SmokeResponse
	if revs3frozen.Decode(w.Body.Bytes(), &frozenSmoke) == nil {
		t.Fatal("REV_S3 node accepted a retried smoke reply")
	}
	w = httptest.NewRecorder()
	serveLookup(w, httptest.NewRequest("GET", "/v1/linux-smoke/receipts/"+receipt.OperationID, nil), func(context.Context, string) (hostruntime.Receipt, error) { return receipt, nil })
	var lookup LookupResponse
	if e := decodeHelperResponse(w.Body.Bytes(), &lookup); e != nil || !lookup.Found || lookup.Receipt == nil || !reflect.DeepEqual(*lookup.Receipt, receipt) {
		t.Fatal("lookup reply", w.Code, e)
	}
	var frozenLookup revs3frozen.LookupResponse
	if revs3frozen.Decode(w.Body.Bytes(), &frozenLookup) == nil {
		t.Fatal("REV_S3 qualification-recover accepted a retried lookup reply")
	}
	// The provenance reply embeds the receipt too.
	raw, _ := json.Marshal(QualificationProvenanceResponse{Provenance: &hostruntime.QualificationProvenance{Version: 1, Receipt: receipt}})
	var provenance QualificationProvenanceResponse
	if e := decodeHelperResponse(raw, &provenance); e != nil || provenance.Provenance.Receipt.Evidence.Network.AllowRetry == nil {
		t.Fatal("provenance reply", e)
	}
	// Without a retry the REV_S3 node reads the same reply.
	receipt.Evidence.Network.AllowRetry = nil
	plain, _ := json.Marshal(SmokeResponse{Version: ProtocolVersion, Scope: SmokeScope, Receipt: receipt})
	if e := revs3frozen.Decode(plain, &frozenSmoke); e != nil {
		t.Fatal(e)
	}
}

// The helper's retry event is one JSON line on the service journal.
func TestLogQualificationProbeRetryIsOneJSONLine(t *testing.T) {
	var logs bytes.Buffer
	old, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() { log.SetOutput(old); log.SetFlags(flags); log.SetPrefix(prefix) }()
	code := 1
	logQualificationProbeRetry(hostruntime.AllowProbeRetryEvent{Version: 1, Event: "qualification_probe_retry", OperationID: strings.Repeat("a", 32), Stage: "dns-allow", Outcome: "refused", Refusal: "counters_changed", ChangedCounters: []string{"ns/other_drops"}, FirstExitCode: &code, FirstDurationMS: 3012})
	want := `{"version":1,"event":"qualification_probe_retry","operation_id":"` + strings.Repeat("a", 32) + `","stage":"dns-allow","outcome":"refused","refusal":"counters_changed","changed_counters":["ns/other_drops"],"first_exit_code":1,"first_duration_ms":3012}` + "\n"
	if logs.String() != want {
		t.Fatalf("%q", logs.String())
	}
}
