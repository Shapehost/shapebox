package serviceinstall

// Compare two independently validated unit observations. Only the node is
// expected to start. Preserve the helper executable and process start ticks
// even when systemd reports the same PID and the binary has the same digest.
func (s stoppedUpgradeUnits) sameStartHelper(r runningUpgradeUnits) bool {
	return bootPattern.MatchString(s.bootID) && s.bootID == r.bootID &&
		s.process.pinned() && validHash(s.process.digest) && s.process == r.process &&
		s.helper.MainPID == s.process.pid && s.helper.changed != 0 &&
		s.helper == r.helper && s.forwarding == r.forwarding
}
