package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// SNP-33: the node publication journal frees a terminal record only after
// the control plane confirms the publication's settled outcome
// (journal-retire), oldest first, above a keep window, and reports a
// cancellation it cannot journal as a typed refusal.

var retentionBase = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

// retentionRecord is terminal record i. Its terminal time is a permutation
// of i, so ID order and age order differ. Even records were released after a
// verified upload, odd records were canceled after dispatch.
func retentionRecord(i, n int) publicationState {
	command := nodePublicationCommand()
	command.PublicationID = fmt.Sprintf("a%031x", i)
	command.OperationID = fmt.Sprintf("b%031x", i)
	at := retentionBase.Add(time.Duration((i*7919)%n) * time.Minute)
	if i%2 == 1 {
		s := terminalCanceledPublication(i)
		released := at.Add(2 * time.Second)
		s.CancelCompletion.DrainedAt = at
		s.CancelReleased.DrainedAt = at
		s.CancelReleased.ReleasedAt = &released
		return s
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: strings.Repeat("9", 64)}
	result := machines.PublicationResult{Command: command, ManifestSHA256: decision.ManifestSHA256}
	completion := machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", Decision: decision, CompletedAt: at}
	helper := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "released", Decision: &decision}
	released := completion
	releasedAt := at.Add(time.Second)
	released.State, released.ReleasedAt = "released", &releasedAt
	return publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true, Result: &result, Completion: &completion, HelperReleased: &helper, Released: &released}
}

func retentionTerminalAt(s publicationState) time.Time {
	if s.Released != nil {
		return *s.Released.ReleasedAt
	}
	return *s.CancelReleased.ReleasedAt
}

// writeRetentionJournal writes records directly (one fsync per record is not
// what is under test) and returns them.
func writeRetentionJournal(t *testing.T, c *Client, records []publicationState) {
	t.Helper()
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	if e := c.ensureCommandInbox(dir); e != nil {
		t.Fatal(e)
	}
	for _, s := range records {
		if !validPublicationState(s) {
			t.Fatal("fixture record invalid", s.Command.PublicationID)
		}
		raw, _ := json.Marshal(s)
		if e := os.WriteFile(filepath.Join(dir, s.Command.PublicationID+".json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func retentionRecords(n int) []publicationState {
	out := make([]publicationState, n)
	for i := range out {
		out[i] = retentionRecord(i, n)
	}
	return out
}

// retentionCP is the control plane's view: the settled outcome and receipt
// digest of every terminal publication, and the retirements it accepted.
type retentionCP struct {
	t          *testing.T
	mu         sync.Mutex
	settled    map[string]machines.PublicationJournalRetirementRequest
	retired    map[string]machines.PublicationJournalRetirement
	refuse     map[string]int
	status     int  // non-zero: every retire answers this status
	dropReply  bool // commit, then answer 503 (lost reply)
	badReceipt bool // answer a confirmation with another receipt digest
	badAck     bool // acknowledge a cancellation refusal for another publication
	retires    []string
	refusals   []machines.PublicationCancellationRefusalRequest
	persist    string
}

func newRetentionCP(t *testing.T, records []publicationState) *retentionCP {
	cp := &retentionCP{t: t, settled: map[string]machines.PublicationJournalRetirementRequest{}, retired: map[string]machines.PublicationJournalRetirement{}, refuse: map[string]int{}}
	for _, s := range records {
		in, ok := retirementRequest(s)
		if !ok {
			t.Fatal("fixture record not terminal")
		}
		cp.settled[s.Command.PublicationID] = in
	}
	return cp
}

// retirementRequest is what a correct node sends for a terminal record.
func retirementRequest(s publicationState) (machines.PublicationJournalRetirementRequest, bool) {
	switch {
	case s.Released != nil && s.HelperReleased != nil:
		return machines.PublicationJournalRetirementRequest{PublicationID: s.Command.PublicationID, CommandSHA256: s.CommandSHA256, Outcome: "released", Receipt: *s.HelperReleased}, true
	case s.CancelReleased != nil && s.CancelHelperReleased != nil:
		return machines.PublicationJournalRetirementRequest{PublicationID: s.Command.PublicationID, CommandSHA256: s.CommandSHA256, Outcome: "canceled", Receipt: *s.CancelHelperReleased}, true
	}
	return machines.PublicationJournalRetirementRequest{}, false
}

func (cp *retentionCP) serve(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/nodes/publications/journal-retire":
		var in machines.PublicationJournalRetirementRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return true
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		cp.retires = append(cp.retires, in.PublicationID)
		if cp.status != 0 {
			http.Error(w, "status", cp.status)
			return true
		}
		if status := cp.refuse[in.PublicationID]; status != 0 {
			http.Error(w, "refused", status)
			return true
		}
		want, ok := cp.settled[in.PublicationID]
		if !ok || want.CommandSHA256 != in.CommandSHA256 || want.Outcome != in.Outcome || machines.PublicationReceiptSHA256(want.Receipt) != machines.PublicationReceiptSHA256(in.Receipt) {
			http.Error(w, "conflict", 409)
			return true
		}
		v, replayed := cp.retired[in.PublicationID]
		if !replayed {
			v = machines.PublicationJournalRetirement{PublicationID: in.PublicationID, CommandSHA256: in.CommandSHA256, Outcome: in.Outcome, ReceiptSHA256: machines.PublicationReceiptSHA256(in.Receipt), RetiredAt: time.Now().UTC()}
			cp.retired[in.PublicationID] = v
			cp.save()
		}
		if cp.dropReply {
			http.Error(w, "lost", 503)
			return true
		}
		if cp.badReceipt {
			v.ReceiptSHA256 = strings.Repeat("0", 64)
		}
		json.NewEncoder(w).Encode(map[string]any{"retirement": v, "replayed": replayed})
		return true
	case "/v1/nodes/publications/cancellation-refused":
		var in machines.PublicationCancellationRefusalRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return true
		}
		cp.mu.Lock()
		cp.refusals = append(cp.refusals, in)
		cp.mu.Unlock()
		now := time.Now().UTC()
		id := in.Cancellation.Command.PublicationID
		if cp.badAck {
			id = strings.Repeat("0", 32)
		}
		json.NewEncoder(w).Encode(map[string]any{"refusal": machines.PublicationCancellationRefusal{PublicationID: id, NodeID: commandTestNode, CancelOperationID: in.Cancellation.CancelOperationID, Reason: in.Reason, JournalRecords: in.JournalRecords, Refusals: 1, FirstRefusedAt: now, LastRefusedAt: now}})
		return true
	}
	return false
}

// save persists the accepted retirements for a child-process test, with the
// durability of a committed database transaction.
func (cp *retentionCP) save() {
	if cp.persist == "" {
		return
	}
	raw, _ := json.Marshal(cp.retired)
	f, e := os.CreateTemp(filepath.Dir(cp.persist), ".cp-")
	if e == nil {
		_, e = f.Write(raw)
		if e == nil {
			e = f.Sync()
		}
		f.Close()
		if e == nil {
			e = os.Rename(f.Name(), cp.persist)
		}
	}
	if e != nil {
		panic(e)
	}
}

func (cp *retentionCP) retireCalls() []string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return append([]string(nil), cp.retires...)
}

// idleRetentionCP answers the rest of one idle poll: no cancellation, no new
// export, no collection.
func idleRetentionCP(t *testing.T, cp *retentionCP) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/publications/collection-next":
			json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	})
}

func reconcilingClient(t *testing.T, open func() *Client) *Client {
	t.Helper()
	c := open()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	return c
}

func journalIDs(t *testing.T, c *Client) map[string]bool {
	t.Helper()
	records, e := c.readPublications(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	out := map[string]bool{}
	for id := range records {
		out[id] = true
	}
	return out
}

// oldestFirst returns record IDs ordered by terminal time, then ID.
func oldestFirst(records []publicationState) []string {
	sorted := append([]publicationState(nil), records...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := retentionTerminalAt(sorted[i]), retentionTerminalAt(sorted[j])
		return a.Before(b) || a.Equal(b) && sorted[i].Command.PublicationID < sorted[j].Command.PublicationID
	})
	out := make([]string, len(sorted))
	for i, s := range sorted {
		out[i] = s.Command.PublicationID
	}
	return out
}

func TestPublicationJournalRetiresOldestTerminalRecordsAboveKeepWindow(t *testing.T) {
	const n = 600
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	order := oldestFirst(records)
	for poll, want := range []int{536, 512, 512} {
		if e := c.ReconcilePublications(context.Background()); e != nil {
			t.Fatal(poll, e)
		}
		ids := journalIDs(t, c)
		if len(ids) != want {
			t.Fatalf("poll %d: journal has %d records, want %d", poll, len(ids), want)
		}
		// Exactly the oldest are gone, and each was confirmed first.
		for i, id := range order {
			if gone := !ids[id]; gone != (i < n-want) {
				t.Fatalf("poll %d: record %s (age rank %d) gone=%v", poll, id, i, gone)
			}
			if !ids[id] {
				cp.mu.Lock()
				_, confirmed := cp.retired[id]
				cp.mu.Unlock()
				if !confirmed {
					t.Fatal("record freed without a control-plane retirement", id)
				}
			}
		}
	}
	if calls := cp.retireCalls(); len(calls) != n-512 {
		t.Fatal("retire calls", len(calls))
	}
}

func TestPublicationJournalRetirementSkipsRefusedRecordsWithoutStarving(t *testing.T) {
	const n = 520
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	order := oldestFirst(records)
	// The CP has no settled outcome for the four oldest (for example after
	// restoring an older control-plane backup): it refuses them, with each
	// typed status. A 404 (publication unknown, or an older control plane
	// without the route) must not stop the batch either.
	typed := []int{400, 403, 404, 409}
	for i, id := range order[:len(typed)] {
		cp.refuse[id] = typed[i]
	}
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	// The refusal is reported once, when it happens.
	if e := c.ReconcilePublications(context.Background()); !errors.Is(e, errPublicationRetirementRefused) {
		t.Fatal("refusal not reported", e)
	}
	ids := journalIDs(t, c)
	if len(ids) != 512 {
		t.Fatal("refused records starved later retirements", len(ids))
	}
	for i, id := range order {
		if want := i < len(typed) || i >= len(typed)+8; ids[id] != want {
			t.Fatalf("record %s (age rank %d) present=%v", id, i, ids[id])
		}
	}
	// Refused records are not asked about again in every poll.
	before := len(cp.retireCalls())
	if e := c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal(e)
	}
	if after := len(cp.retireCalls()); after != before {
		t.Fatal("refused retirements retried at once", after-before)
	}
}

func TestPublicationJournalRetirementStopsWhenControlPlaneUnavailable(t *testing.T) {
	const n = 600
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	cp.status = 503
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	e := c.ReconcilePublications(context.Background())
	if e == nil {
		t.Fatal("unavailable control plane not reported")
	}
	if calls := cp.retireCalls(); len(calls) != 1 {
		t.Fatal("retirement kept calling an unavailable control plane", len(calls))
	}
	if ids := journalIDs(t, c); len(ids) != n {
		t.Fatal("record freed without a confirmation", len(ids))
	}
}

func TestPublicationJournalRetirementRefusesMismatchedConfirmation(t *testing.T) {
	const n = 513
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	cp.badReceipt = true
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	if e := c.ReconcilePublications(context.Background()); e == nil || !strings.Contains(e.Error(), "retirement") {
		t.Fatal("mismatched confirmation accepted", e)
	}
	if ids := journalIDs(t, c); len(ids) != n {
		t.Fatal("record freed on a mismatched confirmation", len(ids))
	}
}

// SNP-33 follow-ups of #637: a full journal that cannot shrink reports the
// unrecordable cancellation to the control plane as a typed refusal and
// still flushes the node's own pending record in the same poll.
func TestFullJournalRefusalIsTypedAndPendingRecordStillFlushes(t *testing.T) {
	records := retentionRecords(publicationInboxLimit - 1)
	cp := newRetentionCP(t, records)
	cp.status = 409 // no record can be retired
	pending := terminalCanceledPublication(5000)
	pending.CancelReleased = nil // the control-plane acknowledgement is the only step left
	unjournaled := nodePublicationCommand()
	unjournaled.PublicationID, unjournaled.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	cancellation := machines.PublicationCancellation{Command: unjournaled, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	var released int
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/cancellation-released":
			released++
			done := *pending.CancelCompletion
			at := done.DrainedAt.Add(time.Second)
			done.State, done.ReleasedAt = "released", &at
			json.NewEncoder(w).Encode(map[string]any{"completion": done, "replayed": false})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, append(records, pending))
	e := c.ReconcilePublications(context.Background())
	if !errors.Is(e, errPublicationInboxFull) {
		t.Fatal("unrecordable cancellation accepted", e)
	}
	cp.mu.Lock()
	refusals := append([]machines.PublicationCancellationRefusalRequest(nil), cp.refusals...)
	cp.mu.Unlock()
	if len(refusals) != 1 || refusals[0].Reason != "node_journal_full" || refusals[0].JournalRecords != publicationInboxLimit || refusals[0].Cancellation.Command.SHA256() != unjournaled.SHA256() || refusals[0].Cancellation.CancelOperationID != cancellation.CancelOperationID {
		t.Fatalf("typed refusal not reported: %+v", refusals)
	}
	if released != 1 {
		t.Fatal("pending record blocked behind an unrecordable cancellation", released)
	}
	if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "publications", unjournaled.PublicationID+".json")); !os.IsNotExist(e) {
		t.Fatal("cancellation journaled past the bound", e)
	}
}

// A full journal of settled records frees space first, so the same poll
// journals the cancellation it would otherwise refuse.
func TestFullJournalRetirementMakesCancellationRecordable(t *testing.T) {
	records := retentionRecords(publicationInboxLimit)
	cp := newRetentionCP(t, records)
	unjournaled := nodePublicationCommand()
	unjournaled.PublicationID, unjournaled.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	cancellation := machines.PublicationCancellation{Command: unjournaled, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/drained":
			http.Error(w, "later", 503) // the drain itself is not under test
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	if e := c.ReconcilePublications(context.Background()); e == nil || errors.Is(e, errPublicationInboxFull) {
		t.Fatal("cancellation not journaled after retirement", e)
	}
	got, e := c.readPublications(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	s, ok := got[unjournaled.PublicationID]
	if !ok || s.Cancellation == nil || !s.Drained || len(got) != publicationInboxLimit-64+1 {
		t.Fatal("cancellation not recorded", ok, len(got))
	}
	cp.mu.Lock()
	refused := len(cp.refusals)
	cp.mu.Unlock()
	if refused != 0 {
		t.Fatal("recordable cancellation reported as refused")
	}
}

// A control plane that refuses every retirement is asked about each record
// once per retry interval: the next poll moves on to records not yet asked.
func TestPublicationJournalRefusedRecordsAreNotAskedAgainEachPoll(t *testing.T) {
	const n = 600
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	cp.status = 409
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	for poll := 0; poll < 2; poll++ {
		if e := c.ReconcilePublications(context.Background()); !errors.Is(e, errPublicationRetirementRefused) {
			t.Fatal("refusal not reported", poll, e)
		}
	}
	calls := cp.retireCalls()
	asked := map[string]bool{}
	for _, id := range calls {
		if asked[id] {
			t.Fatal("refused record asked again within the retry interval", id)
		}
		asked[id] = true
	}
	if len(calls) != 2*publicationRetireBatch {
		t.Fatal("retire calls", len(calls))
	}
	if ids := journalIDs(t, c); len(ids) != n {
		t.Fatal("refused record freed", len(ids))
	}
}

// A refused record is skipped only for the retry interval: once it expires
// the record is asked about again and, if the control plane now settles it,
// freed. While it is skipped, PublicationJournalRecords counts it, so a
// refusal that persists is visible to an operator.
func TestPublicationJournalRefusalExpiresAndIsCounted(t *testing.T) {
	const n = 520
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	cp.status = 409
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	if _, _, ok := c.PublicationJournalRecords(); ok {
		t.Fatal("journal size reported before the first poll")
	}
	writeRetentionJournal(t, c, records)
	if e := c.ReconcilePublications(context.Background()); !errors.Is(e, errPublicationRetirementRefused) {
		t.Fatal("refusal not reported", e)
	}
	// Every refused record asked in the batch is counted (a refusal does not
	// use up the excess, so the batch asks up to publicationRetireBatch).
	if got, refused, ok := c.PublicationJournalRecords(); !ok || got != n || refused != publicationRetireBatch {
		t.Fatal("refusals not counted", got, refused, ok)
	}
	// (TestPublicationJournalRefusedRecordsAreNotAskedAgainEachPoll covers
	// the interval itself.) The interval passes and the control plane now settles them.
	c.publicationMu.Lock()
	for id := range c.publicationRetireRefused {
		c.publicationRetireRefused[id] = time.Now().Add(-publicationRetireRetry)
	}
	c.publicationMu.Unlock()
	cp.mu.Lock()
	cp.status = 0
	cp.mu.Unlock()
	before := len(cp.retireCalls())
	if e := c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal(e)
	}
	if after := len(cp.retireCalls()); after != before+n-publicationJournalKeep {
		t.Fatal("expired refusals not asked again", after-before)
	}
	if ids := journalIDs(t, c); len(ids) != publicationJournalKeep {
		t.Fatal("expired refusals not retired", len(ids))
	}
	if got, refused, ok := c.PublicationJournalRecords(); !ok || got != publicationJournalKeep || refused != 0 {
		t.Fatal("counts after retirement", got, refused, ok)
	}
}

// The record is re-read before the unlink: one that no longer holds the
// exact confirmed receipt is kept, even though the control plane confirmed.
func TestPublicationJournalRecordChangedAfterConfirmationIsKept(t *testing.T) {
	const n = publicationJournalKeep + 1
	records := retentionRecords(n)
	cp := newRetentionCP(t, records)
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	writeRetentionJournal(t, c, records)
	oldest := oldestFirst(records)[0]
	changed := records[indexOfRecord(records, oldest)]
	if changed.Released == nil {
		t.Fatal("fixture: oldest record is not a released one")
	}
	decision := changed.Completion.Decision
	decision.ManifestSHA256 = strings.Repeat("8", 64)
	result, completion, helper, released := *changed.Result, *changed.Completion, *changed.HelperReleased, *changed.Released
	result.ManifestSHA256, completion.Decision, released.Decision, helper.Decision = decision.ManifestSHA256, decision, decision, &decision
	changed.Result, changed.Completion, changed.HelperReleased, changed.Released = &result, &completion, &helper, &released
	if !validPublicationState(changed) {
		t.Fatal("fixture: changed record invalid")
	}
	path := filepath.Join(c.cfg.StateDirectory, "publications", oldest+".json")
	c.publicationJournalFault = func(point, id string) error {
		if point == "retire-confirmed" && id == oldest {
			raw, _ := json.Marshal(changed)
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
		}
		return nil
	}
	if e := c.ReconcilePublications(context.Background()); e == nil || !strings.Contains(e.Error(), "changed before retirement") {
		t.Fatal("changed record not refused", e)
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal("changed record removed", e)
	}
}

// A refusal acknowledgement for another publication is not accepted.
func TestPublicationCancellationRefusalAcknowledgementIsChecked(t *testing.T) {
	cp := newRetentionCP(t, nil)
	cp.badAck = true
	open, _ := commandClientFixture(t, idleRetentionCP(t, cp))
	c := reconcilingClient(t, open)
	defer c.Close()
	command := nodePublicationCommand()
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	if e := c.refusePublicationCancellation(context.Background(), cancellation, publicationInboxLimit); e == nil {
		t.Fatal("acknowledgement for another publication accepted")
	}
	cp.badAck = false
	if e := c.refusePublicationCancellation(context.Background(), cancellation, publicationInboxLimit); e != nil {
		t.Fatal(e)
	}
}
