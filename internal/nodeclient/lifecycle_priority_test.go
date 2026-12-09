package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLifecyclePriorityDeletesBeforeHundredHistoricalProbes(t *testing.T) {
	for _, mode := range []string{"delete", "stop", "grant-refused", "foreign-hint", "duplicate-hint", "changed-running"} {
		t.Run(mode, func(t *testing.T) {
			peer := testAssignedCommand()
			peer.OperationID = strings.Repeat("f", 32)
			var deleted, stopped, probes, grants atomic.Int32
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/commands/next":
					json.NewEncoder(w).Encode(map[string]any{"command": nil})
				case "/v1/nodes/commands/lifecycle-priority":
					ids := []string{peer.OperationID}
					if mode == "foreign-hint" {
						ids = []string{strings.Repeat("e", 32)}
					}
					if mode == "duplicate-hint" {
						ids = append(ids, ids[0])
					}
					json.NewEncoder(w).Encode(map[string]any{"operation_ids": ids})
				case "/v1/nodes/commands/desired":
					d := lifecycleDesired(peer, "deleted")
					d.StopOperationID = ""
					if mode == "stop" {
						d.DesiredState = "stopped"
						d.StopOperationID = strings.Repeat("d", 32)
					}
					if mode == "changed-running" {
						d.DesiredState = "running"
					}
					json.NewEncoder(w).Encode(d)
				case "/v1/nodes/commands/authorize-stop":
					json.NewEncoder(w).Encode(stopAuthorization(peer, strings.Repeat("d", 32)))
				case "/v1/nodes/commands/observe":
					acceptRuntimeReport(t, w, r, peer)
				case "/v1/nodes/commands/stopped":
					json.NewEncoder(w).Encode(map[string]any{"receipt": stopCompletion(peer, strings.Repeat("d", 32)), "replayed": false})
				case "/v1/nodes/commands/authorize-delete":
					grants.Add(1)
					if mode == "grant-refused" {
						http.Error(w, "refused", 409)
						return
					}
					json.NewEncoder(w).Encode(runningDeleteAuthorization(peer, strings.Repeat("e", 32)))
				case "/v1/nodes/commands/deleted":
					json.NewEncoder(w).Encode(map[string]any{"receipt": runningDeleteCompletion(peer, strings.Repeat("e", 32)), "replayed": false})
				default:
					t.Error(r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			c := open()
			defer c.Close()
			for i := 1; i <= 105; i++ {
				old := peer
				old.OperationID = fmt.Sprintf("%032x", i)
				old.AssignmentID = fmt.Sprintf("%032x", i+200)
				seedRuntimeInbox(t, c, old)
			}
			seedRuntimeInbox(t, c, peer)
			configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				probes.Add(1)
				if mode == "stop" && stopped.Load() != 1 {
					t.Error("historical probe preceded stop")
				}
				if mode == "delete" && deleted.Load() != 1 {
					t.Error("historical probe preceded current deletion")
				}
				return nil, errors.New("historical probe unavailable")
			}, func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
				t.Error("unexpected start")
				return hostruntime.PersistentStatus{}, errors.New("start")
			}, func(_ context.Context, _ string, command machines.Command, _ executiongrant.Grant, _ string) (hostruntime.PersistentStatus, error) {
				if mode == "stop" {
					if probes.Load() != 0 {
						t.Error("stop after probe")
					}
					stopped.Add(1)
					return stoppedRuntime(command), nil
				}
				t.Error("unexpected stop")
				return hostruntime.PersistentStatus{}, errors.New("stop")
			})
			c.SetRuntimeDelete(func(_ context.Context, _ string, command machines.Command, _ executiongrant.Grant, id string) (hostruntime.DeleteReceipt, error) {
				if command.OperationID != peer.OperationID || probes.Load() != 0 {
					t.Error("wrong deletion ordering/binding")
				}
				deleted.Add(1)
				return runningDeleteReceipt(command, id), nil
			})
			if e := c.ReconcileLifecycle(context.Background()); e == nil {
				t.Fatal("historical errors hidden")
			}
			if mode == "delete" {
				if deleted.Load() != 1 || grants.Load() == 0 {
					t.Fatal("peer deletion not completed")
				}
			} else if mode == "stop" {
				if stopped.Load() != 1 || deleted.Load() != 0 {
					t.Fatal("stop did not complete")
				}
			} else if deleted.Load() != 0 {
				t.Fatal("untrusted/stale hint executed")
			}
		})
	}
}

func TestLifecyclePriorityRotatesPastTimedOutHead(t *testing.T) {
	base := testAssignedCommand()
	commands := map[string]machines.Command{}
	for i := 1; i <= 140; i++ {
		c := base
		c.OperationID = fmt.Sprintf("%032x", i)
		c.AssignmentID = fmt.Sprintf("%032x", i+300)
		commands[c.OperationID] = c
	}
	head, next := fmt.Sprintf("%032x", 1), fmt.Sprintf("%032x", 33)
	// The first tick is interrupted while its head is in flight. The interruption
	// is driven by the head request itself rather than a wall-clock budget, so
	// slow pre-hint work (inbox reads under -race) cannot expire the tick before
	// the head is reached and make the assertion vacuous or flaky.
	tickCtx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	var mu sync.Mutex
	var pages []string
	attempts := [2][]string{}
	tick := 0
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/lifecycle-priority":
			var q map[string]string
			json.NewDecoder(r.Body).Decode(&q)
			mu.Lock()
			pages = append(pages, q["after"])
			mu.Unlock()
			start := 1
			if q["after"] != "" {
				fmt.Sscanf(q["after"], "%x", &start)
				start++
			}
			ids := []string{}
			for i := 0; i < 32; i++ {
				ids = append(ids, fmt.Sprintf("%032x", ((start+i-1)%40)+1))
			}
			json.NewEncoder(w).Encode(map[string]any{"operation_ids": ids})
		case "/v1/nodes/commands/desired":
			var q map[string]string
			json.NewDecoder(r.Body).Decode(&q)
			json.NewEncoder(w).Encode(lifecycleDesired(commands[q["operation_id"]], "stopped"))
		case "/v1/nodes/commands/authorize-stop":
			var q map[string]string
			json.NewDecoder(r.Body).Decode(&q)
			mu.Lock()
			attempts[tick] = append(attempts[tick], q["operation_id"])
			mu.Unlock()
			if q["operation_id"] == head {
				// The head never answers: it only ends when the tick is interrupted.
				interrupt()
				<-r.Context().Done()
				return
			}
			http.Error(w, "fresh grant refused", 409)
		default:
			t.Error(r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	defer c.Close()
	for _, command := range commands {
		seedRuntimeInbox(t, c, command)
	}
	configureLifecycle(c, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
		return nil, errors.New("historical")
	}, nil, func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
		t.Error("grant refusal bypassed")
		return hostruntime.PersistentStatus{}, errors.New("unexpected")
	})
	// Configure a nonnil start to enable reconciliation; priority never calls it.
	c.runtimeStart = func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		t.Error("unexpected start")
		return hostruntime.PersistentStatus{}, errors.New("unexpected")
	}
	if e := c.ReconcileLifecycle(tickCtx); e == nil {
		t.Fatal("interrupted head hidden")
	}
	mu.Lock()
	tick = 1
	first := append([]string(nil), attempts[0]...)
	mu.Unlock()
	if len(pages) != 1 || pages[0] != "" || len(first) != 1 || first[0] != head {
		t.Fatalf("first tick did not stop at its interrupted head: pages=%q attempts=%q", pages, first)
	}
	if e := c.ReconcileLifecycle(context.Background()); e == nil {
		t.Fatal("refusals hidden")
	}
	mu.Lock()
	defer mu.Unlock()
	second := attempts[1]
	if len(pages) != 2 || pages[1] != head {
		t.Fatalf("priority page did not advance past interrupted head: pages=%q", pages)
	}
	if len(second) != lifecycleBatchLimit || second[0] != fmt.Sprintf("%032x", 2) || second[len(second)-1] != next {
		t.Fatalf("second tick did not rotate past interrupted head: attempts=%q", second)
	}
	for _, id := range second {
		if id == head {
			t.Fatal("interrupted head retried before later priority items")
		}
	}
}
