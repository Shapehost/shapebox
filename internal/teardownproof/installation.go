package teardownproof

// Installation is the local part of one offline ownership comparison.
// It carries neither a ticket nor an approval. Its origin and freshness
// must be established separately under the original DATA lock.
type Installation struct {
	NodeID, PlanDigest, PlanFile, Intent, Complete string
	DataIdentity                                   [32]byte
}
