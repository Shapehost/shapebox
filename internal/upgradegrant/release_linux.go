package upgradegrant

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
)

// The installer creates a fresh challenge only after durable verification.
// The different kind prevents a reflected release from confirming itself.
type releasePacket struct {
	Version  int         `json:"version"`
	Kind     string      `json:"kind"`
	PID      int         `json:"pid"`
	Nonce    string      `json:"nonce"`
	Verified Publication `json:"verified"`
}

func (p releasePacket) send(ctx context.Context, conn *net.UnixConn) error {
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > publicationLimit || ctx.Err() != nil {
		return errStartChannel
	}
	n, err := conn.Write(raw)
	if err != nil || n != len(raw) || conn.CloseWrite() != nil || ctx.Err() != nil {
		return errStartChannel
	}
	return nil
}

// Each direction ends with exactly one canonical final packet and EOF.
func readReleasePacket(ctx context.Context, conn *net.UnixConn) (releasePacket, error) {
	var raw [publicationLimit + 1]byte
	n, err := conn.Read(raw[:])
	var packet releasePacket
	if err != nil || n == 0 || n > publicationLimit || json.Unmarshal(raw[:n], &packet) != nil ||
		packet.Version != startVersion || !receiptDigest.MatchString(packet.Nonce) {
		return releasePacket{}, errStartChannel
	}
	canonical, err := json.Marshal(packet)
	if err != nil || !bytes.Equal(raw[:n], canonical) || ctx.Err() != nil {
		return releasePacket{}, errStartChannel
	}
	if n, err := conn.Read(raw[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return releasePacket{}, errStartChannel
	}
	return packet, nil
}

// SendRelease waits for the agent to finish checking the original files
// before the installer can replace them. Never retry an uncertain release.
func SendRelease(ctx context.Context, conn *net.UnixConn, pid int, p Publication) error {
	return serviceAccounts().sendRelease(ctx, conn, pid, p)
}

func (a startAccounts) sendRelease(ctx context.Context, conn *net.UnixConn, pid int, p Publication) error {
	if !p.Valid() || os.Geteuid() != int(a.installerUID) || os.Getegid() != int(a.installerGID) {
		return errStartChannel
	}
	peer, stop, err := publicationPeer(ctx, conn, a.nodeUID, a.nodeGID)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	if peer != pid || conn.LocalAddr() == nil || conn.LocalAddr().String() != startAddress(p.Ack.Pending) {
		return errStartChannel
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errStartChannel
	}
	packet := releasePacket{startVersion, "release", pid, hex.EncodeToString(nonce[:]), p}
	if packet.send(ctx, conn) != nil {
		return errStartChannel
	}
	packet.Kind = "confirmed"
	got, err := readReleasePacket(ctx, conn)
	if err != nil || got != packet || ctx.Err() != nil {
		return errStartChannel
	}
	return nil
}

// AwaitRelease keeps qualification and workers behind the installer check.
// intact is the agent's last check of the pending marker and acknowledgement.
// After confirmation those names can change even before this call returns.
func AwaitRelease(ctx context.Context, conn *net.UnixConn, p Publication, intact func() bool) error {
	return serviceAccounts().awaitRelease(ctx, conn, p, intact)
}

func (a startAccounts) awaitRelease(ctx context.Context, conn *net.UnixConn, p Publication, intact func() bool) error {
	if intact == nil || !p.Valid() || os.Geteuid() != int(a.nodeUID) || os.Getegid() != int(a.nodeGID) {
		return errStartChannel
	}
	_, stop, err := publicationPeer(ctx, conn, a.installerUID, a.installerGID)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	if conn.RemoteAddr() == nil || conn.RemoteAddr().String() != startAddress(p.Ack.Pending) {
		return errStartChannel
	}
	packet, err := readReleasePacket(ctx, conn)
	if err != nil || packet.Kind != "release" || packet.PID != os.Getpid() || packet.Verified != p || ctx.Err() != nil || !intact() {
		return errStartChannel
	}
	packet.Kind = "confirmed"
	return packet.send(ctx, conn)
}
