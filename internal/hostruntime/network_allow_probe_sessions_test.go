package hostruntime

import "testing"

// sessionNetwork is a complete persistent-session network proof whose
// counters also satisfy a retry record, so a refusal below is the
// AllowRetry rule alone.
func sessionNetwork(retry bool) *NetworkEvidence {
	n := validRetryNetwork()
	if !retry {
		n.AllowRetry = nil
	}
	return n
}

// T33: session status and the checkpoint network checks refuse evidence
// with a retry record; sessions and resume never retry an allow probe.
func TestSessionAndCheckpointEvidenceRefuseAllowRetry(t *testing.T) {
	if !sessionNetwork(true).Passed() || !qualificationNetworkPassed(sessionNetwork(true)) || persistentNetworkPassed(sessionNetwork(true)) || !persistentNetworkPassed(sessionNetwork(false)) {
		t.Fatal("fixture")
	}
	// Persistent status (persistent_status.go).
	s := observationFixture()
	s.NetworkMode = "restricted_ipv4_egress"
	s.Evidence.Network = sessionNetwork(false)
	if !s.StartedSuccessfully() || !s.ValidObservation() || !stoppedObservation(s).ValidObservation() {
		t.Fatal("session proof without a record refused")
	}
	s.Evidence.Network = sessionNetwork(true)
	if s.StartedSuccessfully() || s.ValidObservation() || stoppedObservation(s).ValidObservation() {
		t.Fatal("session status accepted a retry record")
	}
	// Checkpoint resume (checkpoint_network.go).
	c, p := networkRestoreProofFixture()
	e := Evidence{NetworkRebind: true, Network: sessionNetwork(false), CheckpointNetwork: &p}
	if !checkpointNetworkResumeValid(c, e) {
		t.Fatal("resume proof without a record refused")
	}
	e.Network = sessionNetwork(true)
	if checkpointNetworkResumeValid(c, e) {
		t.Fatal("checkpoint resume accepted a retry record")
	}
	// Checkpoint-transition resume (checkpoint_transition_execution.go).
	tc, _ := transitionNetworkExecutionFixture(t)
	_, q := networkRestoreProofFixture()
	q.Stage.OperationID = tc.Identity.OperationID
	q.Stage.Config = persistentPoolAddresses(q.Request.TargetConfig.Slot).PersistentNetworkConfig
	q.Activation.Stage = q.Stage
	q.Request.ResumeOperationID = tc.Identity.OperationID
	q.Request.RuntimeID = tc.Identity.OperationID
	q.Request.ResumeCommandSHA256 = tc.SHA256()
	q.Acknowledgement.RequestSHA256 = q.Request.SHA256()
	te := Evidence{NetworkRebind: true, Network: sessionNetwork(false), CheckpointNetwork: &q}
	if !transitionNetworkResumeValid(tc, te) {
		t.Fatal("transition resume proof without a record refused")
	}
	te.Network = sessionNetwork(true)
	if transitionNetworkResumeValid(tc, te) {
		t.Fatal("transition resume accepted a retry record")
	}
}
