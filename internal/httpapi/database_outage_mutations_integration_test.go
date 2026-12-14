//go:build integration

package httpapi

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/faultnet"
	"github.com/shapehost/shapebox/internal/machines"
)

// Keep the fixture pool direct for independent inspection. With direct auth,
// valid requests reach machine admission even while its pool is cut off.
func mutationOutageProxy(t *testing.T, f *eventFixture, includeAuth bool) *faultnet.Proxy {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	var schema string
	if err = f.db.QueryRowContext(f.ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	proxy, err := faultnet.Listen(net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	host, port, _ := net.SplitHostPort(proxy.Addr())
	n, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks, cfg.ConnectTimeout = host, uint16(n), nil, time.Second
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { pool.Close() })
	f.handler.machines = machines.NewStore(pool)
	if includeAuth {
		f.handler.service = auth.NewService(pool)
	}
	return proxy
}

func TestDatabaseOutageHTTPMutations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		includeAuth bool
	}{
		{"shared_database", true},
		{"machine_admission", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, running, _ := terminalRunningFixture(t)
			proxy := mutationOutageProxy(t, f, tc.includeAuth)
			var template string
			if err := f.db.QueryRowContext(f.ctx, "SELECT template_id FROM machines WHERE id=$1", running).Scan(&template); err != nil {
				t.Fatal(err)
			}
			path := "/v1/projects/" + f.project + "/machines"
			stopPath := path + "/" + running + "/stop"
			create := `{"key":"outage-create","template_id":"` + template + `"}`
			stop := `{"key":"outage-stop"}`

			type state struct {
				operations, machines, reservations, stops, events int
				desired, observed                                 string
			}
			snapshot := func() state {
				t.Helper()
				var s state
				err := f.db.QueryRowContext(f.ctx, `SELECT
				 (SELECT count(*) FROM operations), (SELECT count(*) FROM machines),
				 (SELECT count(*) FROM machine_reservations WHERE released_at IS NULL AND compute_released_at IS NULL),
				 (SELECT count(*) FROM machine_stops), (SELECT count(*) FROM outbox_events),
				 desired_state, observed_state FROM machines WHERE id=$1`, running).Scan(
					&s.operations, &s.machines, &s.reservations, &s.stops, &s.events, &s.desired, &s.observed)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			before := snapshot()
			for _, mode := range []faultnet.Mode{faultnet.Refuse, faultnet.Blackhole} {
				proxy.Set(mode)
				for _, req := range []struct{ path, body string }{{path, create}, {stopPath, stop}} {
					accepted := proxy.Accepted()
					var failure map[string]string
					terminalPOST(t, f, req.path, f.token, req.body, http.StatusServiceUnavailable, &failure)
					if len(failure) != 1 || failure["error"] != "temporarily_unavailable" || proxy.Accepted() <= accepted {
						t.Fatalf("%s mode %v: expected a database attempt and only temporarily_unavailable", req.path, mode)
					}
					if got := snapshot(); got != before {
						t.Fatalf("mode %v: state changed from %+v to %+v", mode, before, got)
					}
				}
			}
			proxy.Set(faultnet.Forward)
			type response struct {
				Machine  machines.Machine
				Stop     machines.StopRequest
				Replayed *bool
			}
			var created machines.Machine
			var stopped machines.StopRequest
			for _, replay := range []bool{false, true} {
				var c, s response
				terminalPOST(t, f, path, f.token, create, http.StatusAccepted, &c)
				terminalPOST(t, f, stopPath, f.token, stop, http.StatusAccepted, &s)
				if c.Replayed == nil || *c.Replayed != replay || s.Replayed == nil || *s.Replayed != replay {
					t.Fatalf("expected both requests to report replayed=%t", replay)
				}
				if !replay {
					created, stopped = c.Machine, s.Stop
					continue
				}
				if c.Machine.ID != created.ID || c.Machine.OperationID != created.OperationID ||
					s.Stop.MachineID != running || stopped.MachineID != running || s.Stop.OperationID != stopped.OperationID {
					t.Fatal("replay changed machine or operation identity")
				}
			}
			after := snapshot()
			if after.operations != before.operations+2 || after.machines != before.machines+1 ||
				after.reservations != before.reservations+1 || after.stops != before.stops+1 ||
				after.desired != "stopped" || after.observed != "running" {
				t.Fatalf("unexpected recovery state: before %+v after %+v", before, after)
			}
			var creates, stops int
			err := f.db.QueryRowContext(f.ctx, `SELECT
			 (SELECT count(*) FROM operations o JOIN machines m ON m.operation_id=o.id
			 JOIN machine_reservations r ON r.machine_id=m.id
			 WHERE o.project_id=$1 AND o.action='machine.create' AND o.idempotency_key='outage-create'
			 AND o.id=$2 AND m.id=$3 AND r.released_at IS NULL),
			 (SELECT count(*) FROM operations o JOIN machine_stops s ON s.operation_id=o.id
			 WHERE o.project_id=$1 AND o.action='machine.stop' AND o.idempotency_key='outage-stop'
			 AND o.id=$4 AND s.machine_id=$5)`,
				f.project, created.OperationID, created.ID, stopped.OperationID, running).Scan(&creates, &stops)
			if err != nil {
				t.Fatal(err)
			}
			if creates != 1 || stops != 1 {
				t.Fatalf("durable matches: create=%d stop=%d", creates, stops)
			}
		})
	}
}
