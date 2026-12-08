package userclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/machines"
)

type FileInput = machines.FileInput

type fileRequestIdentity struct {
	Version     int    `json:"version"`
	Kind        string `json:"kind"`
	Origin      string `json:"origin"`
	UserID      string `json:"user_id"`
	Project     string `json:"project"`
	Machine     string `json:"machine"`
	Key         string `json:"key"`
	InputSHA256 string `json:"input_sha256"`
}

// File retains only opaque request identity and a digest, never command inputs
// or output. An exact retry requires resupplying the same file input.
func (c *Client) File(ctx context.Context, name, project, machine string, input FileInput) (json.RawMessage, error) {
	input.Data = append([]byte(nil), input.Data...)
	if err := c.authenticated(); err != nil {
		return nil, err
	}
	if !identifier.MatchString(name) || !identifier.MatchString(project) || !identifier.MatchString(machine) {
		return nil, errors.New("request, project and machine identifiers required")
	}
	// Validate caller-controlled file operation fields using the shared command
	// policy before binding a request name or transmitting anything. Internal
	// assignment fields are placeholders; the server validates the final full
	// envelope once it resolves the actual node and incarnation metadata.
	issued := time.Unix(1, 0).UTC()
	const opaqueID = "00000000000000000000000000000000"
	const opaqueHash = opaqueID + opaqueID
	candidate := guestfile.Command{Version: 1, FileID: opaqueID, ProjectID: project,
		MachineID: machine, AssignmentID: opaqueID, StartOperationID: opaqueID,
		StartCommandSHA256: opaqueHash, NodeID: "n", NodeGenerationSHA256: opaqueHash,
		MachineGeneration: 1, AssignmentEpoch: 1, Action: input.Action, Name: input.Name,
		Size: input.Size, ContentSHA256: input.ContentSHA256, Data: input.Data, TimeoutMS: input.TimeoutMS,
		IssuedAt: issued, ExpiresAt: issued.Add(guestfile.CommandLifetime)}
	if candidate.Validate() != nil {
		return nil, errors.New("invalid bounded file input")
	}
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > guestfile.MaxEnvelopeBytes {
		return nil, errors.New("file input exceeds bound")
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	file := "request-file-" + name + ".json"
	var saved fileRequestIdentity
	err = c.store.read(file, &saved)
	if errors.Is(err, os.ErrNotExist) {
		if err = c.store.requestBudget(); err != nil {
			return nil, err
		}
		var key [32]byte
		if _, err = rand.Read(key[:]); err != nil {
			return nil, err
		}
		saved = fileRequestIdentity{1, "guest_file", c.cfg.Origin, c.session.UserID, project, machine, hex.EncodeToString(key[:]), hash}
		if err = c.store.write(file, saved); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(saved.Key)
	if err != nil || len(key) != 32 || hex.EncodeToString(key) != saved.Key || saved.Version != 1 || saved.Kind != "guest_file" || saved.Origin != c.cfg.Origin || saved.UserID != c.session.UserID || saved.Project != project || saved.Machine != machine || saved.InputSHA256 != hash {
		return nil, errors.New("request name is already bound to different file inputs or identity")
	}
	body, err := json.Marshal(struct {
		Key string `json:"key"`
		FileInput
	}{saved.Key, input})
	if err != nil {
		return nil, errors.New("invalid file input")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/files", "POST", body, true)
	if err != nil {
		return nil, err
	}
	var response struct {
		File     machines.FileRecord `json:"file"`
		Replayed bool                `json:"replayed"`
	}
	if json.Unmarshal(data, &response) != nil || response.File.ID == "" || response.File.ProjectID != project || response.File.MachineID != machine {
		return nil, errors.New("invalid file admission binding")
	}
	return data, nil
}
func (c *Client) FileResult(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || !identifier.MatchString(id) {
		return nil, errors.New("project, machine and file identifiers required")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/files/"+id, "GET", nil, true)
	if err != nil {
		return nil, err
	}
	var r machines.FileRecord
	if json.Unmarshal(data, &r) != nil || r.ID != id || r.ProjectID != project || r.MachineID != machine {
		return nil, errors.New("invalid file result binding")
	}
	switch r.Status {
	case "pending", "completed", "unknown", "rejected", "expired":
	default:
		return nil, errors.New("invalid file status")
	}
	if r.Status == "completed" && (r.Result == nil || r.Result.Status != "completed") {
		return nil, errors.New("missing completed file result")
	}
	if r.Status == "pending" && r.Result != nil {
		return nil, errors.New("pending file has terminal result")
	}
	if r.Result != nil {
		v := r.Result
		if v.Version != 1 || v.FileID != id || v.CommandSHA256 != r.CommandSHA256 || v.CompletedAt.IsZero() || v.Size < 0 || v.Size > guestfile.MaxFileBytes || len(v.Data) > guestfile.MaxFileBytes {
			return nil, errors.New("invalid private file result")
		}
		if v.Status == "completed" {
			decoded, err := hex.DecodeString(v.ContentSHA256)
			if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != v.ContentSHA256 || v.StartedAt.IsZero() || v.CompletedAt.Before(v.StartedAt) || v.ErrorCode != "" {
				return nil, errors.New("invalid completed file result")
			}
			if len(v.Data) > 0 && (v.Size != len(v.Data) || v.ContentSHA256 != guestfile.ContentHash(v.Data)) {
				return nil, errors.New("invalid file content digest")
			}
		} else if (v.Status != "unknown" && v.Status != "rejected") || v.Size != 0 || len(v.Data) != 0 || v.ContentSHA256 != "" {
			return nil, errors.New("invalid failed file result")
		}
	}
	return data, nil
}
func (c *Client) WaitFile(ctx context.Context, project, machine, id string, interval time.Duration) (json.RawMessage, error) {
	if interval < time.Second || interval > 30*time.Second {
		return nil, errors.New("file poll interval must be 1s..30s")
	}
	for {
		data, err := c.FileResult(ctx, project, machine, id)
		if err == nil {
			var r machines.FileRecord
			json.Unmarshal(data, &r)
			if r.Status != "pending" {
				return data, nil
			}
		} else {
			var api *APIError
			if !errors.Is(err, errReadTransport) && !(errors.As(err, &api) && (api.Status == 429 || api.Status >= 500)) {
				return nil, err
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
