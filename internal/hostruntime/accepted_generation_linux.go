package hostruntime

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// VerifyAcceptedQualificationGenerationAt returns the historical lane digest
// for one exact qualification challenge and signed receipt digest. The caller
// retains the workspace pin, holds the drain locks throughout and supplies
// the installed fleet profile. It must independently authenticate the node ID,
// execution key and challenge and verify the review signature.
// The profile is hashed only. All lookups are relative to the descriptor.
// This proves neither current eligibility nor that this was the latest grant.
func VerifyAcceptedQualificationGenerationAt(ctx context.Context, workspace *os.File, profile Profile, nodeID, public, challengeID, receiptSHA256 string) (string, error) {
	if ctx == nil || workspace == nil || nodeID == "" || public == "" || !operationPattern.MatchString(challengeID) || !digestPattern.MatchString(receiptSHA256) {
		return "", ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	st, err := journalStat(workspace)
	if err != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 {
		return "", ErrRecoveryRequired
	}
	r := deletedSnapshotReader{ctx: ctx, root: workspace, stats: map[string]unix.Stat_t{".": st}}
	prefix := qualificationProvenanceDirectory + "/" + challengeID
	var p QualificationProvenance
	var a AcceptedQualificationProvenance
	capture, err := r.record(prefix + ".capture.json")
	if err != nil || len(capture) > qualificationCaptureMaxBytes || !nodeHeldDecode(capture, &p) {
		return "", ErrRecoveryRequired
	}
	accepted, err := r.record(prefix + ".accepted.json")
	if err != nil || len(accepted) > qualificationAcceptanceMaxBytes || !nodeHeldDecode(accepted, &a) {
		return "", ErrRecoveryRequired
	}
	lane, err := r.open("qualification", true)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer lane.Close()
	laneStat := r.stats["qualification"]
	if st.Ino != p.Root.WorkspaceInode || laneStat.Ino != p.Lane.WorkspaceInode ||
		!workspaceMatchesFD(int(workspace.Fd()), p.Root, st.Dev) || !workspaceMatchesFD(int(lane.Fd()), p.Lane, laneStat.Dev) {
		return "", ErrRecoveryRequired
	}
	operation := "qualification/operations/" + challengeID
	command, err := r.record(operation + ".intent.json")
	if err != nil {
		return "", ErrRecoveryRequired
	}
	receipt, err := r.record(operation + ".receipt.json")
	if err != nil {
		return "", ErrRecoveryRequired
	}
	digest, err := acceptedGenerationDigest(profile, nodeID, public, challengeID, receiptSHA256, p, a, command, receipt)
	if err != nil {
		return "", err
	}
	if err = r.unchanged(); err != nil {
		return "", err
	}
	return digest, nil
}
