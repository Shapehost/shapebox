package checkpointpublication

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"testing"
)

// Test-only model of §2.5. Grants are opaque in-memory capabilities, never
// serialized with the retained object. The external manager outlives a
// simulated loss of control-plane grants. It has no provider or I/O.
type fixtureKeyScope struct {
	Deployment, Project, Checkpoint string
}

func (s fixtureKeyScope) binding(version int) []byte {
	data, err := json.Marshal(struct {
		Domain  string
		Scope   fixtureKeyScope
		Version int
	}{"synthetic-checkpoint-key/v1", s, version})
	if err != nil {
		panic(err)
	}
	return data
}

type fixtureKeyGrant struct {
	node  string
	scope fixtureKeyScope
	issue bool
}

type fixtureKeyManager struct {
	deployment string
	current    int
	versions   map[int]cipher.AEAD
	grants     map[*fixtureKeyGrant]fixtureKeyGrant
	approved   map[fixtureKeyGrant]bool
	revoked    map[string]bool
}

type fixtureWrappedKey struct {
	version int
	body    []byte
}

func (m *fixtureKeyManager) authorize(node string, scope fixtureKeyScope, issue bool) *fixtureKeyGrant {
	g := &fixtureKeyGrant{node, scope, issue}
	if scope.Deployment != m.deployment || !m.approved[*g] || m.revoked[node] {
		return nil
	}
	m.grants[g] = *g
	return g
}

func (m *fixtureKeyManager) allowed(g *fixtureKeyGrant, issue bool) bool {
	issued, ok := m.grants[g]
	return ok && issued == *g && m.approved[issued] && !m.revoked[issued.node] && issued.issue == issue
}

func fixtureDataCipher(t *testing.T, data []byte) cipher.AEAD {
	t.Helper()
	defer clear(data)
	if len(data) != 32 {
		t.Fatal("unexpected data key length")
	}
	block, err := aes.NewCipher(data)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (m *fixtureKeyManager) generate(t *testing.T, g *fixtureKeyGrant) (cipher.AEAD, fixtureWrappedKey) {
	k := m.versions[m.current]
	if !m.allowed(g, true) || k == nil {
		return nil, fixtureWrappedKey{}
	}
	var data [32]byte
	rand.Read(data[:])
	wrapped := k.Seal(nil, nil, data[:], g.scope.binding(m.current))
	return fixtureDataCipher(t, data[:]), fixtureWrappedKey{m.current, wrapped}
}

func (m *fixtureKeyManager) recover(t *testing.T, g *fixtureKeyGrant, w fixtureWrappedKey) cipher.AEAD {
	k := m.versions[w.version]
	if !m.allowed(g, false) || k == nil {
		return nil
	}
	data, err := k.Open(nil, nil, w.body, g.scope.binding(w.version))
	if err != nil {
		return nil
	}
	return fixtureDataCipher(t, data)
}

func TestSyntheticCheckpointKeyLifecycle(t *testing.T) {
	e, in := publicationFixture()
	scope := fixtureKeyScope{"alpha", e.Local.Source.ProjectID, e.Local.CheckpointID}
	other := scope
	other.Checkpoint += "-new"
	m := fixtureKeyManager{
		deployment: scope.Deployment, current: 1,
		versions: map[int]cipher.AEAD{1: ephemeralCheckpointKey(t)},
		grants:   make(map[*fixtureKeyGrant]fixtureKeyGrant),
		revoked:  make(map[string]bool),
		approved: map[fixtureKeyGrant]bool{
			{"source", scope, true}:       true,
			{"target", scope, false}:      true,
			{"replacement", scope, false}: true,
			{"new-source", other, true}:   true,
			{"new-target", other, false}:  true,
		},
	}
	source := m.authorize("source", scope, true)
	key, w := m.generate(t, source)
	raw := make([]byte, 4096)
	if _, err := in.Memory.ReadAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	b := syntheticBinding{scope.Project, scope.Checkpoint, "memory", 0, int64(len(raw))}
	body, err := b.seal(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	pin := sumBytes(body)
	if m.authorize("storage", scope, false) != nil || m.authorize("storage", scope, true) != nil {
		t.Fatal("storage access conferred key authority")
	}
	// Anyone holding the object can copy its public scope and wrapped
	// bytes. Neither that copy nor an issuance grant authorizes recovery.
	noKey := func(g *fixtureKeyGrant, candidate fixtureWrappedKey) {
		t.Helper()
		if m.recover(t, g, candidate) != nil {
			t.Fatal("unexpected data key release")
		}
	}
	noKey(&fixtureKeyGrant{"storage", scope, false}, w)
	noKey(source, w)
	target := m.authorize("target", scope, false)
	verify := func(g *fixtureKeyGrant) {
		t.Helper()
		out, err := b.open(m.recover(t, g, w), "aead-v1", pin, body)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatal("retained checkpoint recovery failed")
		}
	}
	verify(target)
	m.revoked["source"], m.revoked["target"] = true, true
	noKey(target, w)
	if k, other := m.generate(t, source); k != nil || other.body != nil ||
		m.authorize("source", scope, true) != nil || m.authorize("target", scope, false) != nil {
		t.Fatal("revocation allowed fresh key access")
	}

	// Restoring the control plane cannot restore grants. Rotate the
	// manager independently and retain the old version for recovery.
	stale := m.authorize("replacement", scope, false)
	verify(stale)
	clear(m.grants)
	noKey(stale, w)
	m.current = 2
	newSource := m.authorize("new-source", other, true)
	if k, failed := m.generate(t, newSource); k != nil || failed.body != nil {
		t.Fatal("unavailable wrapping key allowed issuance")
	}
	m.versions[2] = ephemeralCheckpointKey(t)
	replacement := m.authorize("replacement", scope, false)
	verify(replacement)
	newKey, next := m.generate(t, newSource)
	if newKey == nil || next.version != 2 || m.recover(t, m.authorize("new-target", other, false), next) == nil {
		t.Fatal("new checkpoint did not use the rotated key")
	}
	noKey(replacement, next)
	if out, err := b.open(newKey, "aead-v1", pin, body); err == nil || out != nil {
		t.Fatal("data key reused across checkpoints")
	}
	foreign := scope
	foreign.Deployment = "beta"
	m.approved[fixtureKeyGrant{"foreign", foreign, false}] = true
	if m.authorize("foreign", foreign, false) != nil {
		t.Fatal("foreign deployment admitted")
	}
	// Even if two deployments share wrapping material by mistake, the
	// envelope itself must authenticate all three scope dimensions.
	wrongProject := scope
	wrongProject.Project += "-other"
	for _, wrong := range []fixtureKeyScope{foreign, wrongProject, other} {
		if out, err := m.versions[w.version].Open(nil, nil, w.body, wrong.binding(w.version)); err == nil || out != nil {
			t.Fatal("wrong key scope authenticated")
		}
	}
	bad := fixtureWrappedKey{w.version, bytes.Clone(w.body)}
	bad.body[len(bad.body)-1] ^= 1
	noKey(replacement, bad)
	// Even an alias of the right wrapping key has the wrong version.
	m.versions[3] = m.versions[1]
	noKey(replacement, fixtureWrappedKey{3, w.body})
	delete(m.versions, 3)
	old := m.versions[1]
	delete(m.versions, 1)
	noKey(replacement, w)
	m.versions[1] = old
	verify(replacement)
}
