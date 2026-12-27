package cprecovery

// CheckKeySet is CheckKeys for a control plane that also loads verify-only
// node CAs (config node_ca_verify_cert_files, OPS-05 K2,
// docs/design/authority-key-rotation.md §2.2-§2.3). Without a verify-only CA
// it is exactly CheckKeys: the active CA must be the receipt's.
//
// With one, the receipt's node CA must be exactly one member of the loaded
// set, either the active CA (a successor staged as verify-only, phase R1) or
// the verify-only CA (the successor made active, R2-R3). The execution key
// check is unchanged. The other member is a CA the restore never saw. That
// is what a rotation is, so it is allowed, and nodepki.NewTrustSet has
// already refused a member equal to the active CA or sharing its key. After
// a fenced restore (v2 receipt, OPS-05 K1) no member may be the source
// installation's CA: the two installations never share an authority key,
// as active or as verify-only. When the receipt records the source CA's key
// identity (node_ca_spki_sha256), that also refuses a CA re-signed with the
// source CA's key. A receipt written before that field existed compares the
// certificate hash only, as before.
//
// A configuration that has dropped the receipt's CA altogether (R4) is still
// refused. Accepting it needs the rotation state of K2's later part to
// record that CA as retired by this installation; until then the receipt's
// CA has to stay listed as verify-only, which is harmless once it expires.
func (r Receipt) CheckKeySet(activeCACertPEM []byte, verifyOnlyCACertPEMs [][]byte, executionSigningPublicKey string) error {
	if err := r.checkOverlap(activeCACertPEM, verifyOnlyCACertPEMs); err != nil {
		return err
	}
	if len(verifyOnlyCACertPEMs) == 0 {
		return r.CheckKeys(activeCACertPEM, executionSigningPublicKey)
	}
	if len(activeCACertPEM) == 0 || r.Keys.NodeCACertSHA256 == "" {
		return errStartup
	}
	var member []byte
	matched := 0
	for _, p := range append([][]byte{activeCACertPEM}, verifyOnlyCACertPEMs...) {
		id, err := loadedCA(p)
		if err != nil {
			return errStartup
		}
		if list, err := r.excludedSigners(); err != nil || !id.acceptsExclusions(list) {
			return errStartup
		}
		if r.SourceKeys != nil && id.sharesKey(*r.SourceKeys) {
			return errStartup
		}
		if id.NodeCACertSHA256 == r.Keys.NodeCACertSHA256 {
			matched++
			member = p
		}
	}
	if matched != 1 {
		return errStartup
	}
	return r.CheckKeys(member, executionSigningPublicKey)
}
