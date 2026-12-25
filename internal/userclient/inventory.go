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
			NextAfter *string           `json:"next_after"`
		}
		// Omission and an empty string both end pagination. Explicit null
		// must not silently truncate the inventory.
		page.NextAfter = new(string)
		if !uniqueKeys(raw) || json.Unmarshal(raw, &page) != nil || page.NextAfter == nil || page.Machines == nil || len(page.Machines) > limit {
			return nil, errors.New("invalid machine inventory page")
		}
		// Check every row before returning a single page or appending it to
		// the aggregate. Pending deletion stays active until observed.
		last := q.After
		for _, rawMachine := range page.Machines {
			var m struct {
				ID       string `json:"id"`
				Project  string `json:"project_id"`
				Observed string `json:"observed_state"`
			}
			if json.Unmarshal(rawMachine, &m) != nil || m.Project != project || m.Observed == "" || !validInventoryID(m.ID) || m.ID <= last ||
				(view != "all" && (m.Observed == "deleted") != (view == "history")) {
				return nil, errors.New("invalid machine inventory row")
			}
			last = m.ID
		}
		if *page.NextAfter != "" {
			q.After = *page.NextAfter
			if len(page.Machines) == 0 || q.After != last || !q.Valid() {
				return nil, errors.New("invalid machine inventory cursor")
			}
		}
		if singlePage {
			return raw, nil
		}
		all = append(all, page.Machines...)
		if *page.NextAfter == "" {
			return json.Marshal(map[string]any{"machines": all})
		}
	}
	return nil, errors.New("machine inventory exceeds the client page bound; use --limit and --after")
}

func validInventoryID(id string) bool {
	q := machines.InventoryQuery{View: "all", ID: id, Limit: 1}
	return id != "" && q.Valid()
}
