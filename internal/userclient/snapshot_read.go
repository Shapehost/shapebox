package userclient

import "encoding/json"

// Validate the entire view before exposing any row. Snapshot and publication
// rows carry project IDs. Imports carry their IDs under the enclosing project.
func validSnapshotRead(data []byte, resource, project, id string) bool {
	type reference struct {
		Project string `json:"project_id"`
		ID      string `json:"id"`
	}
	valid := func(r reference) bool { return r.Project == project && identifier.MatchString(r.ID) }
	if !uniqueKeys(data) {
		return false
	}
	switch resource {
	case "snapshot":
		var row reference
		return json.Unmarshal(data, &row) == nil && valid(row) && row.ID == id
	case "snapshots":
		var page struct {
			Snapshots []reference `json:"snapshots"`
		}
		if json.Unmarshal(data, &page) != nil || page.Snapshots == nil {
			return false
		}
		for _, row := range page.Snapshots {
			if !valid(row) {
				return false
			}
		}
		return true
	case "snapshot-recovery":
		var view struct {
			Project   string `json:"project_id"`
			Snapshots []struct {
				Snapshot reference `json:"snapshot"`
			} `json:"snapshots"`
			Publications []struct {
				Publication reference `json:"publication"`
			} `json:"publications"`
			NextRestoreBefore *string `json:"next_restore_before"`
			Restores          []struct {
				Machine     string `json:"machine_id"`
				Operation   string `json:"operation_id"`
				Publication string `json:"publication_id"`
			} `json:"restores"`
		}
		// Omission ends the history. An explicit null is not a cursor.
		view.NextRestoreBefore = new(string)
		if json.Unmarshal(data, &view) != nil || view.NextRestoreBefore == nil || view.Project != project || view.Snapshots == nil || view.Publications == nil || view.Restores == nil || len(view.Restores) > 1024 {
			return false
		}
		for _, row := range view.Snapshots {
			if !valid(row.Snapshot) {
				return false
			}
		}
		for _, row := range view.Publications {
			if !valid(row.Publication) {
				return false
			}
		}
		// The page is chronological, so the first operation bounds older rows.
		if next := *view.NextRestoreBefore; next != "" && (!ValidRestoreBefore(next) || len(view.Restores) == 0 || view.Restores[0].Operation != next) {
			return false
		}
		for _, row := range view.Restores {
			if row.Operation == id || !identifier.MatchString(row.Machine) || !identifier.MatchString(row.Operation) || !identifier.MatchString(row.Publication) {
				return false
			}
		}
		return true
	}
	return false
}
