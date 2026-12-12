package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/shapehost/shapebox/internal/machines"
)

// MachineInventory returns one page when requested, otherwise preserving the
// complete machines document for existing scripts. Each page is a new read.
func (c *Client) MachineInventory(ctx context.Context, project, view, after string, limit int, singlePage bool) (json.RawMessage, error) {
	if !identifier.MatchString(project) {
		return nil, errors.New("project ID required")
	}
	q := machines.InventoryQuery{View: view, Limit: limit, After: after}
	if !q.Valid() {
		return nil, errors.New("invalid machine inventory view, limit or cursor")
	}
	path := "/v1/projects/" + url.PathEscape(project) + "/machines?"
	all := []json.RawMessage{}
	const maxPages = 2000
	for i := 0; i < maxPages; i++ {
		query := url.Values{"limit": {strconv.Itoa(limit)}, "view": {view}}
		if q.After != "" {
			query.Set("after", q.After)
		}
		raw, _, err := c.request(ctx, path+query.Encode(), "GET", nil, true)
		if err != nil {
			return nil, err
		}
		var page struct {
			Machines  []json.RawMessage `json:"machines"`
			NextAfter string            `json:"next_after"`
		}
		if json.Unmarshal(raw, &page) != nil || page.Machines == nil || len(page.Machines) > limit {
			return nil, errors.New("invalid machine inventory page")
		}
		if page.NextAfter != "" {
			var last struct {
				ID string `json:"id"`
			}
			if len(page.Machines) == 0 || json.Unmarshal(page.Machines[len(page.Machines)-1], &last) != nil || last.ID != page.NextAfter || q.After >= page.NextAfter {
				return nil, errors.New("invalid machine inventory cursor")
			}
			q.After = page.NextAfter
			if !q.Valid() {
				return nil, errors.New("invalid machine inventory cursor")
			}
		}
		if singlePage {
			return raw, nil
		}
		all = append(all, page.Machines...)
		if page.NextAfter == "" {
			return json.Marshal(map[string]any{"machines": all})
		}
	}
	return nil, errors.New("machine inventory exceeds the client page bound; use --limit and --after")
}
