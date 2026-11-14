package userclient

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
)

// RefreshCheckpointDiscovery is a compare-and-swap operation. On an ambiguous
// reply callers fetch checkpoint status; they never blindly rotate a new challenge.
func (c *Client) RefreshCheckpointDiscovery(ctx context.Context, project, id, hash string) (json.RawMessage, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	decoded, e := hex.DecodeString(hash)
	if !identifier.MatchString(project) || !identifier.MatchString(id) || e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != hash {
		return nil, errors.New("project, checkpoint and exact discovery hash required")
	}
	body, _ := json.Marshal(map[string]string{"discovery_sha256": hash})
	data, _, e := c.request(ctx, "/v1/projects/"+url.PathEscape(project)+"/checkpoints/"+url.PathEscape(id)+"/discovery-refresh", "POST", body, true)
	return data, e
}
