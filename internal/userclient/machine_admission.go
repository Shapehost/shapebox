package userclient

import "encoding/json"

// Read only the identity fields from the response. The original JSON remains
// intact for output and replay, including optional restore disclosures.
type admissionFields map[string]json.RawMessage

func (a admissionFields) text(key string) string {
	var value string
	if json.Unmarshal(a[key], &value) != nil {
		return ""
	}
	return value
}

func (a admissionFields) object(key string) admissionFields {
	var child admissionFields
	if json.Unmarshal(a[key], &child) != nil {
		return nil
	}
	return child
}

func validMachineAdmission(project, action, target string, data []byte, extra map[string]string) bool {
	var field string
	switch action {
	case "suspend", "resume", "checkpoint-delete", "checkpoint-abort", "checkpoint-suspend-abort", "checkpoint-collect", "checkpoint-cancel":
		field = "checkpoint"
	case "checkpoint-cold-recover", "checkpoint-cold-dispose", "checkpoint-cold-recover-uncertain", "checkpoint-cold-recover-contained", "checkpoint-cold-status":
		field = "cold_recovery"
	case "stop":
		field = "stop"
	case "delete":
		field = "deletion"
	case "create", "start", "snapshot-restore", "publication-restore":
		field = "machine"
	case "snapshot-create":
		field = "snapshot"
	case "snapshot-delete":
		field = "operation"
	case "snapshot-publish", "publication-cancel":
		field = "publication"
	case "publication-delete", "publication-delete-revoke":
		field = "tombstone"
	case "publication-collection-reassign":
		field = "assignment"
	case "publication-restore-abort":
		field = "abort"
	default:
		return true
	}
	var a admissionFields
	var replay *bool
	if field == "checkpoint" {
		replay = new(bool)
	}
	if decodeAdmissionEnvelope(data, field, &a, replay) != nil {
		return false
	}
	id, op := a.text("id"), a.text("operation_id")
	switch field {
	case "checkpoint":
		return a.matchesCheckpoint(project, action, target, *replay)
	case "cold_recovery":
		command := a.object("command")
		if a.text("project_id") != project || a.text("machine_id") != target || !identifier.MatchString(a.text("checkpoint_id")) ||
			!identifier.MatchString(op) || command.text("machine_id") != target || command.text("action") != "machine.checkpoint.cold-recover" ||
			command.text("operation_id") != op || command.object("checkpoint_cold_recovery").object("identity").text("operation_id") != op {
			return false
		}
		// The outer operation always identifies the original cold boot.
		// Each subsequent recovery action has its own operation.
		for kind, key := range map[string]string{
			"checkpoint-cold-dispose":           "disposal_command",
			"checkpoint-cold-recover-uncertain": "launch_recovery_command",
			"checkpoint-cold-recover-contained": "contained_recovery_command",
		} {
			if _, present := a[key]; !present && action != kind {
				continue
			}
			follow := a.object(key)
			next := follow.text("operation_id")
			if !identifier.MatchString(next) || next == op || follow.object("cold").object("identity").text("operation_id") != op {
				return false
			}
		}
		return true
	case "machine":
		current := a.text("current_operation_id")
		if a.text("project_id") != project || !identifier.MatchString(id) || !identifier.MatchString(op) || !identifier.MatchString(current) {
			return false
		}
		// Start admits a new incarnation. Create and fork admit the first.
		if action == "start" {
			return id == target && current != op
		}
		return current == op && (action != "create" || a.text("template_id") == target)
	case "stop", "deletion":
		create := a.text("create_operation_id")
		return a.text("machine_id") == target && identifier.MatchString(op) && identifier.MatchString(create) && op != create
	case "publication":
		if a.text("project_id") != project || !identifier.MatchString(id) || !identifier.MatchString(op) {
			return false
		}
		if action == "publication-cancel" {
			cancel := a.text("cancel_operation_id")
			return id == target && identifier.MatchString(cancel) && cancel != op
		}
		return a.text("snapshot_id") == target
	case "assignment", "tombstone":
		if a.text("project_id") != project || a.text("publication_id") != target || !identifier.MatchString(op) {
			return false
		}
		if field == "assignment" {
			previous := a.text("tombstone_operation_id")
			return identifier.MatchString(previous) && previous != op && a.text("to_node_id") == extra["to_node_id"] && a.text("disposition") == extra["disposition"]
		}
		if expected, bound := extra["tombstone_operation_id"]; bound && op != expected {
			return false
		}
		revoke := a.text("revoke_operation_id")
		return action == "publication-delete" || identifier.MatchString(revoke) && revoke != op
	case "abort":
		command, abort := a.object("command"), a.object("abort")
		restore := abort.object("spec").object("restore")
		original, cancel := command.text("operation_id"), abort.text("abort_operation_id")
		return command.text("restore_project_id") == project && command.text("machine_id") == target && identifier.MatchString(original) &&
			restore.text("project_id") == project && restore.text("operation_id") == original && restore.object("identity").text("machine_id") == target &&
			identifier.MatchString(cancel) && cancel != original
	case "snapshot", "operation":
		command := a.object("command")
		if command.text("project_id") != project {
			return false
		}
		if field == "snapshot" {
			op = a.text("create_operation_id")
			if a.text("project_id") != project || !identifier.MatchString(id) || a.text("source_machine_id") != target || command.text("source_machine_id") != target || command.text("action") != "create" {
				return false
			}
		} else {
			id = target
			if a.text("snapshot_id") != id || a.text("action") != "delete" || command.text("action") != "delete" {
				return false
			}
		}
		return identifier.MatchString(op) && command.text("operation_id") == op && command.text("snapshot_id") == id
	}
	return false
}

// A replay may include later checkpoint operations. Match the requested
// action to its own command or summary, not the most recent operation.
func (a admissionFields) matchesCheckpoint(project, action, target string, replayed bool) bool {
	id, machine := a.text("id"), a.text("machine_id")
	if a.text("project_id") != project || !identifier.MatchString(id) || !identifier.MatchString(machine) {
		return false
	}
	if action == "checkpoint-collect" || action == "checkpoint-cancel" {
		if id != target {
			return false
		}
	} else if machine != target {
		return false
	}
	discovery := a.object("discovery")
	source := discovery.object("source")
	start, suspend := source.text("start_operation_id"), source.text("suspend_operation_id")
	if discovery.text("checkpoint_id") != id || source.text("machine_id") != machine || source.text("project_id") != project ||
		!identifier.MatchString(start) || !identifier.MatchString(suspend) || start == suspend {
		return false
	}
	matchesManifest := func(m admissionFields) bool {
		src := m.object("source")
		return m.text("checkpoint_id") == id && src.text("project_id") == project && src.text("machine_id") == machine &&
			src.text("start_operation_id") == start && src.text("suspend_operation_id") == suspend
	}
	validOperation := func(op string) bool {
		return identifier.MatchString(op) && op != start && op != suspend
	}
	switch action {
	case "suspend":
		// The initial reply precedes the suspend command.
		return replayed || (a.text("state") == "discovering" && a["suspend_command"] == nil && a["resume_command"] == nil && a["cleanup_command"] == nil)
	case "resume":
		cmd := a.object("resume_command")
		resume := cmd.object("checkpoint_resume")
		op := cmd.text("operation_id")
		return cmd.text("machine_id") == machine && cmd.text("action") == "machine.resume" &&
			validOperation(op) && resume.object("identity").text("operation_id") == op && matchesManifest(resume.object("manifest"))
	case "checkpoint-abort":
		cmd := a.object("abort_command")
		resume := cmd.object("resume")
		original, abort := resume.object("identity").text("operation_id"), cmd.text("operation_id")
		return validOperation(original) && validOperation(abort) && original != abort && matchesManifest(resume.object("manifest"))
	case "checkpoint-suspend-abort":
		return validOperation(a.object("suspend_abort").text("operation_id"))
	case "checkpoint-collect":
		cmd := a.object("collect_command")
		return cmd.text("machine_id") == machine && validOperation(cmd.text("operation_id")) &&
			matchesManifest(cmd.object("target").object("manifest"))
	case "checkpoint-cancel":
		// Discovery cancellation returns the retired row without a command.
		return a.text("state") == "retired" && a["suspend_command"] == nil && a["suspend_receipt"] == nil
	case "checkpoint-delete":
		// Damage-fenced deletion requests operator disposal without
		// authorizing an ordinary cleanup command.
		if a.text("state") == "damage_fenced" {
			return a["cleanup_command"] == nil
		}
		cmd := a.object("cleanup_command")
		var pins []admissionFields
		if cmd.text("machine_id") != machine || !validOperation(cmd.text("operation_id")) ||
			json.Unmarshal(cmd["checkpoints"], &pins) != nil {
			return false
		}
		for _, pin := range pins {
			if pin.text("checkpoint_id") == id {
				return true
			}
		}
	}
	return false
}
