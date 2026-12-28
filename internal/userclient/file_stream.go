package userclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestfilestream"
)

type FileTransferInput struct {
	Action        string `json:"action"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	ContentSHA256 string `json:"content_sha256"`
	MaxBytes      int64  `json:"max_bytes"`
}
type FileTransfer struct {
	ID         string                      `json:"id"`
	Input      FileTransferInput           `json:"input"`
	Command    *guestfilestream.Command    `json:"command,omitempty"`
	Descriptor *guestfilestream.Descriptor `json:"descriptor,omitempty"`
	Receipt    *guestfilestream.Receipt    `json:"receipt,omitempty"`
	Phase      string                      `json:"phase"`
	ExpiresAt  time.Time                   `json:"expires_at"`
}

func validTransferInput(in FileTransferInput) bool {
	if !guestfile.ValidName(in.Name) {
		return false
	}
	switch in.Action {
	case "put":
		h, e := hex.DecodeString(in.ContentSHA256)
		return e == nil && len(h) == 32 && hex.EncodeToString(h) == in.ContentSHA256 && in.Size >= 0 && in.Size <= guestfilestream.MaxFileBytes && in.MaxBytes == 0
	case "get":
		return in.Size == 0 && in.ContentSHA256 == "" && in.MaxBytes > 0 && in.MaxBytes <= guestfilestream.MaxFileBytes
	}
	return false
}
func transferPath(project, machine, id string) (string, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || (id != "" && !identifier.MatchString(id)) {
		return "", errors.New("invalid transfer identifiers")
	}
	p := "/v1/projects/" + project + "/machines/" + machine + "/file-transfers"
	if id != "" {
		p += "/" + id
	}
	return p, nil
}
func validateTransfer(t FileTransfer, project, machine, id string) error {
	switch t.Phase {
	case "pending_discovery", "ready", "allocated", "prepared", "committed", "releasing", "released", "canceled":
	default:
		return errors.New("unknown transfer phase")
	}
	if t.Phase == "canceled" && (t.Command != nil || t.Descriptor != nil || t.Receipt != nil) {
		return errors.New("never-dispatched cancellation has guest state")
	}
	if !identifier.MatchString(t.ID) || (id != "" && t.ID != id) || !validTransferInput(t.Input) {
		return errors.New("invalid transfer metadata")
	}
	if (t.Phase == "allocated" || t.Phase == "prepared" || t.Phase == "committed") && (t.Command == nil || t.Descriptor == nil) {
		return errors.New("transfer stage metadata missing")
	}
	if t.Phase == "committed" && (t.Receipt == nil || t.Receipt.State != "committed") {
		return errors.New("committed receipt missing")
	}
	if t.Phase == "released" && (t.Receipt == nil || t.Receipt.State != "released") {
		return errors.New("released receipt missing")
	}
	if t.Receipt != nil && t.Phase != "committed" && t.Phase != "released" && !(t.Phase == "releasing" && t.Receipt.State == "committed") {
		return errors.New("unexpected terminal receipt")
	}
	if t.Command != nil {
		c := t.Command
		if c.Validate() != nil || c.TransferID != t.ID || c.ProjectID != project || c.MachineID != machine || c.Action != t.Input.Action || c.Name != t.Input.Name || c.Size != t.Input.Size || c.MaxBytes != t.Input.MaxBytes || c.ContentSHA256 != t.Input.ContentSHA256 {
			return errors.New("transfer command binding differs")
		}
		if t.Descriptor != nil && !t.Descriptor.ValidFor(*c) {
			return errors.New("transfer descriptor differs")
		}
		if t.Receipt != nil {
			if !t.Receipt.ValidFor(*c) {
				return errors.New("transfer receipt differs")
			}
			if t.Descriptor != nil {
				h, _ := t.Descriptor.SHA256()
				if h != t.Receipt.DescriptorSHA256 {
					return errors.New("receipt digest differs")
				}
			} else if t.Receipt.DescriptorSHA256 != "" || t.Receipt.State != "released" {
				return errors.New("receipt descriptor missing")
			}
		}
	} else if t.Descriptor != nil || t.Receipt != nil {
		return errors.New("transfer command missing")
	}
	return nil
}

// ErrTransferBinding indicates a mismatch with a previously validated
// transfer. Authentication and local request storage failures are separate.
var ErrTransferBinding = errors.New("transfer binding changed; inspect transfer before retry")

// TransferPersistenceError reports a fresh, validated admission whose local
// record could not be updated. Only that ID may be used for best-effort
// cancellation. Replays and unverified replies never return this error.
type TransferPersistenceError struct {
	TransferID string
	cause      error
}

func (e *TransferPersistenceError) Error() string {
	return "could not save admitted transfer; retry the same request"
}
func (e *TransferPersistenceError) Unwrap() error { return e.cause }

// Older stream records contain only fileRequestIdentity. Keep the same
// request key and extend that record as discovery and preparation finish.
type streamRequestIdentity struct {
	fileRequestIdentity
	TransferID       string `json:"transfer_id,omitempty"`
	CommandSHA256    string `json:"command_sha256,omitempty"`
	DescriptorSHA256 string `json:"descriptor_sha256,omitempty"`
}

func streamInputHash(in FileTransferInput) string {
	raw, _ := json.Marshal(in)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s streamRequestIdentity) matches(c *Client, project, machine string) bool {
	validHex := func(value string) bool {
		raw, err := hex.DecodeString(value)
		return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == value
	}
	return validHex(s.Key) && s.Version == 1 && s.Kind == "file_stream" &&
		s.Origin == c.cfg.Origin && s.UserID == c.session.UserID && s.Project == project && s.Machine == machine && validHex(s.InputSHA256) &&
		(s.TransferID == "" || identifier.MatchString(s.TransferID)) &&
		(s.CommandSHA256 == "" || (s.TransferID != "" && validHex(s.CommandSHA256))) &&
		(s.DescriptorSHA256 == "" || (s.CommandSHA256 != "" && validHex(s.DescriptorSHA256)))
}

// Call only after validating the response, before returning or acting on it.
func (s streamRequestIdentity) pin(store *storage, file string, t FileTransfer) error {
	next := s
	next.TransferID = t.ID
	var err error
	if t.Command != nil {
		next.CommandSHA256, err = t.Command.SHA256()
		if err != nil {
			return err
		}
	}
	if t.Descriptor != nil {
		next.DescriptorSHA256, err = t.Descriptor.SHA256()
		if err != nil {
			return err
		}
	}
	if (s.TransferID != "" && s.TransferID != t.ID) ||
		(s.CommandSHA256 != "" && (t.Command == nil || s.CommandSHA256 != next.CommandSHA256)) ||
		(s.DescriptorSHA256 != "" && (t.Descriptor == nil || s.DescriptorSHA256 != next.DescriptorSHA256)) {
		return ErrTransferBinding
	}
	if next == s {
		return nil
	}
	return store.write(file, next)
}

// PinFileTransfer records the command and descriptor learned at Prepare.
// Never create an identity here, even if the request record is missing.
func (c *Client) PinFileTransfer(request, project, machine string, t FileTransfer) error {
	if err := c.authenticated(); err != nil {
		return err
	}
	if !identifier.MatchString(request) {
		return errors.New("invalid request name")
	}
	file := "request-stream-" + request + ".json"
	var saved streamRequestIdentity
	if err := c.store.read(file, &saved); err != nil {
		return err
	}
	if saved.TransferID == "" || !saved.matches(c, project, machine) {
		return errors.New("missing or invalid saved transfer identity")
	}
	if saved.InputSHA256 != streamInputHash(t.Input) || validateTransfer(t, project, machine, saved.TransferID) != nil {
		return ErrTransferBinding
	}
	return saved.pin(c.store, file, t)
}

func (c *Client) CreateFileTransfer(ctx context.Context, request, project, machine string, in FileTransferInput) (FileTransfer, error) {
	var out FileTransfer
	if e := c.authenticated(); e != nil {
		return out, e
	}
	if !identifier.MatchString(request) || !validTransferInput(in) {
		return out, errors.New("invalid transfer request")
	}
	path, e := transferPath(project, machine, "")
	if e != nil {
		return out, e
	}
	hash := streamInputHash(in)
	file := "request-stream-" + request + ".json"
	var saved streamRequestIdentity
	e = c.store.read(file, &saved)
	fresh := errors.Is(e, os.ErrNotExist)
	if fresh {
		if e = c.store.requestBudget(); e != nil {
			return out, e
		}
		var key [32]byte
		if _, e = rand.Read(key[:]); e != nil {
			return out, e
		}
		saved.fileRequestIdentity = fileRequestIdentity{1, "file_stream", c.cfg.Origin, c.session.UserID, project, machine, hex.EncodeToString(key[:]), hash}
		if e = c.store.write(file, saved); e != nil {
			return out, e
		}
	} else if e != nil {
		return out, e
	}
	if !saved.matches(c, project, machine) || saved.InputSHA256 != hash {
		return out, errors.New("request name bound to different transfer or identity")
	}
	body, _ := json.Marshal(struct {
		Key string `json:"key"`
		FileTransferInput
	}{saved.Key, in})
	data, _, e := c.request(ctx, path, "POST", body, true)
	if e != nil {
		return out, e
	}
	var result struct {
		Transfer FileTransfer `json:"transfer"`
		Replayed *bool        `json:"replayed"`
	}
	// A repeated field can change both the pinned transfer and whether a
	// failed pin write permits cleanup. Check nested fields before decoding.
	if !uniqueKeys(data) || json.Unmarshal(data, &result) != nil {
		return out, errors.New("invalid transfer response")
	}
	out = result.Transfer
	if out.Input != in {
		return FileTransfer{}, ErrTransferBinding
	}
	if e = validateTransfer(out, project, machine, ""); e != nil {
		return FileTransfer{}, e
	}
	if e = saved.pin(c.store, file, out); e != nil {
		// The production API explicitly identifies a newly created row.
		// A missing replay flag or legacy retry conveys no cleanup authority.
		if fresh && result.Replayed != nil && !*result.Replayed && out.Phase == "pending_discovery" && out.Command == nil && !errors.Is(e, ErrTransferBinding) {
			return FileTransfer{}, &TransferPersistenceError{TransferID: out.ID, cause: e}
		}
		return FileTransfer{}, e
	}
	return out, nil
}

// relayRetries bounds automatic repeats of a request the control plane
// answered with 503 node_relay_reconnecting: the node relay connection that
// carried it ended, for example during certificate rotation. relayBackoff is
// the advertised Retry-After; repeats wait relayBackoff, then twice that.
const relayRetries = 2

var relayBackoff = time.Second

// idempotentRequest repeats only requests that are safe to repeat for the same
// transfer: status reads, prepare (which looks up an acknowledged guest stage
// first) and stream tickets. Admission, commit and release never use it.
func (c *Client) idempotentRequest(ctx context.Context, path, method string, body []byte) (json.RawMessage, error) {
	for attempt := 0; ; attempt++ {
		data, _, e := c.request(ctx, path, method, body, true)
		var rejected *APIError
		if e == nil || attempt >= relayRetries || !errors.As(e, &rejected) || rejected.Status != http.StatusServiceUnavailable || rejected.Code != "node_relay_reconnecting" {
			return data, e
		}
		timer := time.NewTimer(relayBackoff << attempt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, e
		case <-timer.C:
		}
	}
}
func (c *Client) FileTransferAction(ctx context.Context, project, machine, id, action string) (FileTransfer, error) {
	var out FileTransfer
	path, e := transferPath(project, machine, id)
	if e != nil {
		return out, e
	}
	method := "POST"
	body := []byte("{}")
	switch action {
	case "":
		method = "GET"
		body = nil
	case "prepare", "commit", "release":
		path += "/" + action
	default:
		return out, errors.New("unsupported transfer action")
	}
	var data json.RawMessage
	if action == "" || action == "prepare" {
		data, e = c.idempotentRequest(ctx, path, method, body)
	} else {
		data, _, e = c.request(ctx, path, method, body, true)
	}
	if e != nil {
		return out, e
	}
	if !uniqueKeys(data) || json.Unmarshal(data, &out) != nil {
		return FileTransfer{}, errors.New("invalid transfer response")
	}
	if e := validateTransfer(out, project, machine, id); e != nil {
		return FileTransfer{}, e
	}
	return out, nil
}
func (c *Client) StreamFileTransfer(ctx context.Context, project, machine string, t FileTransfer, source io.Reader, destination io.Writer) (guestfilestream.Status, error) {
	var status guestfilestream.Status
	if e := validateTransfer(t, project, machine, t.ID); e != nil {
		return status, e
	}
	if t.Command == nil || t.Descriptor == nil {
		return status, errors.New("transfer not prepared")
	}
	if (t.Input.Action == "put" && (source == nil || destination != nil)) || (t.Input.Action == "get" && (source != nil || destination == nil)) {
		return status, errors.New("invalid transfer stream direction")
	}
	path, e := transferPath(project, machine, t.ID)
	if e != nil {
		return status, e
	}
	raw, e := c.idempotentRequest(ctx, path+"/tickets", "POST", []byte("{}"))
	if e != nil {
		return status, e
	}
	var ticket struct {
		Ticket    string    `json:"ticket"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(raw, &ticket) != nil || ticket.Ticket == "" || !time.Now().Before(ticket.ExpiresAt) {
		return status, errors.New("invalid transfer ticket")
	}
	headers := http.Header{}
	headers.Set("Origin", c.cfg.Origin)
	headers.Set("Cookie", (&http.Cookie{Name: c.cookieName(), Value: c.session.Cookie}).String())
	// Reuse pinned TLS/redirect policy but not the metadata client's 20s timeout.
	client := *c.http
	client.Timeout = 0
	ws, _, e := websocket.Dial(ctx, strings.Replace(strings.Replace(c.cfg.Origin, "https://", "wss://", 1), "http://", "ws://", 1)+path+"/stream", &websocket.DialOptions{HTTPClient: &client, HTTPHeader: headers, Subprotocols: []string{"shapebox-file-stream-v2"}})
	if e != nil {
		return status, errors.New("transfer stream connection failed")
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != "shapebox-file-stream-v2" {
		return status, errors.New("transfer protocol differs")
	}
	first, _ := json.Marshal(struct {
		Ticket string `json:"ticket"`
	}{ticket.Ticket})
	if e = ws.Write(ctx, websocket.MessageText, first); e != nil {
		return status, errors.New("transfer ticket delivery failed")
	}
	stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer stream.Close()
	ws.SetReadLimit(guestfilestream.MaxChunkBytes + guestfilestream.MaxMetadataBytes)
	if t.Input.Action == "put" {
		e = guestfilestream.SendPayload(stream, source, *t.Descriptor)
	} else {
		e = guestfilestream.ReceivePayload(destination, stream, *t.Descriptor)
	}
	if e != nil {
		return status, errors.New("transfer payload failed; inspect transfer status before retry")
	}
	if e = guestfilestream.ReadMetadata(stream, &status); e != nil {
		return status, errors.New("transfer final status missing; inspect transfer status")
	}
	if !status.ValidFor(*t.Command) || status.Descriptor == nil || *status.Descriptor != *t.Descriptor {
		return guestfilestream.Status{}, errors.New("stream status binding differs; inspect transfer status")
	}
	if t.Input.Action == "put" && status.State != "prepared" {
		return guestfilestream.Status{}, errors.New("upload not prepared; inspect transfer status")
	}
	if t.Input.Action == "get" && status.State != "streamed" {
		return guestfilestream.Status{}, errors.New("download receipt missing; inspect transfer status")
	}
	return status, nil
}
