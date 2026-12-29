package hostruntime

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestPersistentLaunchContexts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type envelope struct{}
		service, closeService := context.WithCancel(context.WithValue(t.Context(), envelope{}, "manager"))
		defer closeService()
		request, disconnect := context.WithCancel(context.WithValue(t.Context(), envelope{}, "request"))
		defer disconnect()
		launch, preflight, release := persistentLaunchContexts(service, request)
		defer release()
		for _, c := range []context.Context{launch, preflight} {
			if c.Value(envelope{}) != "manager" {
				t.Fatal("lost service values")
			}
			if d, ok := c.Deadline(); !ok || time.Until(d) != 90*time.Second {
				t.Fatal("wrong launch cap")
			}
		}
		if err := launchAdmissionError(request, launch); err != nil {
			t.Fatal(err)
		}
		disconnect()
		if launchAdmissionError(request, launch) != context.Canceled {
			t.Fatal("dispatched before queued callback")
		}
		synctest.Wait()
		if preflight.Err() != context.Canceled || launch.Err() != nil {
			t.Fatal("disconnect must stop validation but preserve outcome recording")
		}
		_, late, done := persistentLaunchContexts(service, request)
		defer done()
		if late.Err() != context.Canceled {
			t.Fatal("already canceled request admitted")
		}
		closeService()
		if launch.Err() != context.Canceled {
			t.Fatal("service shutdown lost")
		}
	})
}

func TestPersistentLaunchBudgetNotRenewed(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		service, request, want time.Duration
	}{
		{"grant", 120, 45, 45}, {"service", 20, 45, 20}, {"local", 120, 150, 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, stop := context.WithTimeout(t.Context(), tc.service*time.Second)
				defer stop()
				req, cancel := context.WithTimeout(t.Context(), tc.request*time.Second)
				defer cancel()
				launch, preflight, release := persistentLaunchContexts(service, req)
				defer release()
				time.Sleep(tc.want*time.Second - time.Nanosecond)
				if preflight.Err() != nil || launchAdmissionError(req, launch) != nil {
					t.Fatal("admission ended early")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if preflight.Err() == nil || launch.Err() != context.DeadlineExceeded || launchAdmissionError(req, launch) != context.DeadlineExceeded {
					t.Fatal("admission continued after deadline")
				}
			})
		})
	}
}

type launchInspectionBackend struct {
	during func()
}

func (*launchInspectionBackend) Stop() error { return nil }

func (b *launchInspectionBackend) Inspect(ctx context.Context) (Evidence, error) {
	if err := ctx.Err(); err != nil {
		return Evidence{}, err
	}
	b.during()
	return Evidence{VMState: "Running", GuestBootID: "late-boot"}, nil
}

func TestPersistentLaunchFinalInspection(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"grant_deadline", context.DeadlineExceeded},
		{"service_shutdown", context.Canceled},
		{"caller_disconnect", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, shutdown := context.WithCancel(t.Context())
				defer shutdown()
				request, disconnect := context.WithTimeout(t.Context(), time.Second)
				defer disconnect()
				launch, _, release := persistentLaunchContexts(service, request)
				defer release()
				backend := &launchInspectionBackend{during: func() {
					switch tc.name {
					case "grant_deadline":
						time.Sleep(time.Second)
					case "service_shutdown":
						shutdown()
					case "caller_disconnect":
						disconnect()
					}
					synctest.Wait()
				}}
				evidence, err := inspectLaunch(launch, backend)
				if err != tc.want {
					t.Fatal("inspection outcome", err)
				}
				if tc.want != nil {
					if evidence.VMState != "" || evidence.GuestBootID != "" {
						t.Fatal("published expired inspection")
					}
				} else if evidence.VMState != "Running" || evidence.GuestBootID != "late-boot" {
					t.Fatal("disconnect lost successful inspection")
				}
			})
		})
	}
}
