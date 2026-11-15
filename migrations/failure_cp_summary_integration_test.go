//go:build integration

package migrations

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This executes the actual Python-generated SQL against the canonical migration
// schema. Python receives no database configuration; the bounded JSON-lines bridge
// returns only query output (or a constant error), not connection/error text.
func TestFailureCPSummaryCanonicalSchema(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set isolated AGENTS_CLOUD_TEST_DATABASE_URL")
	}
	python, e := exec.LookPath("python3")
	if e != nil {
		t.Fatal("python3 required for SQL bridge")
	}
	config, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin := stdlib.OpenDB(*config)
	defer admin.Close()
	var random [6]byte
	if _, e = rand.Read(random[:]); e != nil {
		t.Fatal(e)
	}
	schema := "node_smoke_" + hex.EncodeToString(random[:])
	if _, e = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal("create owned schema failed")
	}
	defer func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := admin.ExecContext(c, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error("owned schema cleanup failed")
		}
	}()
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	defer db.Close()
	if e = Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	_, e = db.ExecContext(ctx, `
 BEGIN;
 INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','capture@example.test','unused',true);
 INSERT INTO projects(id,name) VALUES('project','Capture');
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','serial',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour');
 INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64));
 INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','key',decode(repeat('a',64),'hex'),'Linux','lab',repeat('a',32),1,256,64,512,512);
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES('create','project','machine.create','create',decode(repeat('a',64),'hex'),'{"private":"must-not-appear"}','succeeded'),('delete','project','machine.delete','delete',decode(repeat('a',64),'hex'),'{}','pending'),('suspend','project','machine.suspend','suspend',decode(repeat('a',64),'hex'),'{}','pending'),('cold','project','machine.checkpoint.cold-recover','cold',decode(repeat('a',64),'hex'),'{}','pending');
 INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('peer','project','template','create','create','assignment','node',repeat('d',64),1,1,'deleted','stopped');
 INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES('create','peer','node','assignment',1,1,repeat('d',64));
 INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib,compute_released_at) VALUES('peer','node','project',1,320,1024,clock_timestamp());
 INSERT INTO machine_deletions(machine_id,operation_id,create_operation_id,node_id,command_sha256) VALUES('peer','delete','create','node',repeat('e',64));
 INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at) VALUES(repeat('f',32),'project','peer','node','admin','create','suspend','suspended','{}',clock_timestamp());
 INSERT INTO machine_checkpoint_reservations(checkpoint_id,project_id,node_id,disk_mib) VALUES(repeat('f',32),'project','node',4096);
 INSERT INTO machine_checkpoint_cold_recoveries(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,source_disk_mib) VALUES('cold',repeat('f',32),'project','peer','node','admin','{}',1024);
 COMMIT;`)
	if e != nil {
		t.Fatal("canonical fixture seed failed", e)
	}
	conn, e := pgx.ConnectConfig(ctx, config)
	if e != nil {
		t.Fatal("SQL bridge connection failed")
	}
	defer conn.Close(context.Background())
	scripts, e := filepath.Abs("../scripts/lab")
	if e != nil {
		t.Fatal(e)
	}
	const bridge = `import json,sys
sys.path.insert(0,sys.argv[1])
from failure_cp_summary import capture
def sql(statement):
 print(json.dumps({'sql':statement}),flush=True)
 reply=json.loads(sys.stdin.readline())
 if 'error' in reply: raise RuntimeError('query_failed')
 return reply['result']
print(json.dumps({'summary':capture(sql,sys.argv[2])}),flush=True)
`
	cmd := exec.CommandContext(ctx, python, "-c", bridge, scripts, schema)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PYTHONDONTWRITEBYTECODE=1"}
	cmd.WaitDelay = time.Second
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal("Python bridge start failed")
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), 262144)
	requests := 0
	var summary struct {
		Complete bool
		Sections map[string]struct {
			Counts map[string]int
			Rows   []map[string]any
		}
		Errors []any
	}
	for scanner.Scan() {
		var message struct {
			SQL     string          `json:"sql"`
			Summary json.RawMessage `json:"summary"`
		}
		if json.Unmarshal(scanner.Bytes(), &message) != nil {
			t.Fatal("invalid bridge response")
		}
		if message.SQL == "" {
			if json.Unmarshal(message.Summary, &summary) != nil {
				t.Fatal("invalid summary")
			}
			continue
		}
		requests++
		if requests > 7 {
			t.Fatal("query count exceeded")
		}
		results, queryErr := conn.PgConn().Exec(ctx, message.SQL).ReadAll()
		reply := map[string]string{}
		if queryErr != nil {
			t.Errorf("canonical capture SQL failed: %v", queryErr)
			reply["error"] = "query_failed"
		} else {
			values := 0
			for _, result := range results {
				for _, row := range result.Rows {
					if len(row) != 1 {
						t.Fatal("unexpected SQL row width")
					}
					reply["result"] = string(row[0])
					values++
				}
			}
			if values != 1 {
				t.Fatal("unexpected SQL result count")
			}
		}
		raw, _ := json.Marshal(reply)
		if _, e = fmt.Fprintln(in, string(raw)); e != nil {
			t.Fatal("bridge write failed")
		}
	}
	in.Close()
	if scanner.Err() != nil {
		t.Fatal("bounded bridge read failed")
	}
	if e = cmd.Wait(); e != nil {
		t.Fatal("Python bridge failed")
	}
	if requests != 7 || !summary.Complete || len(summary.Sections) != 7 || len(summary.Errors) != 0 {
		t.Fatalf("incomplete canonical capture: queries=%d complete=%v sections=%d errors=%v", requests, summary.Complete, len(summary.Sections), summary.Errors)
	}
	encoded, _ := json.Marshal(summary)
	if strings.Contains(string(encoded), "must-not-appear") {
		t.Fatal("operation payload leaked")
	}
	if len(summary.Sections["machines"].Rows) != 1 || len(summary.Sections["deletions"].Rows) != 1 {
		t.Fatal("seeded machine or deletion missing")
	}
	machine := summary.Sections["machines"].Rows[0]
	deletion := summary.Sections["deletions"].Rows[0]
	if machine["desired_state"] != "deleted" || machine["observed_state"] != "stopped" || machine["current_operation_status"] != "succeeded" || deletion["operation_status"] != "pending" || deletion["completed"] != false {
		t.Fatal("failed peer lifecycle observation lost")
	}
	if summary.Sections["machine_holds"].Counts["disk_held"] != 1 || summary.Sections["machine_holds"].Counts["compute_held"] != 0 || summary.Sections["checkpoint_holds"].Counts["disk_held"] != 1 || summary.Sections["cold_source_holds"].Counts["source_disk_held"] != 1 {
		t.Fatal("typed holds lost")
	}
	var held bool
	if e = db.QueryRowContext(ctx, "SELECT released_at IS NULL AND compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id='peer'").Scan(&held); e != nil || !held {
		t.Fatal("capture changed reservation")
	}
}
