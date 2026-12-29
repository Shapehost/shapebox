package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/telemetry"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// heartbeatInterval is the target spacing between accepted heartbeat attempts in `run`.
var heartbeatInterval = 30 * time.Second

// Count the entire serialized attempt, including qualification and
// reconciliation. After an overrun, skip missed ticks and leave at least
// the initial retry delay before probing again. Tests use shorter intervals.
func acceptedHeartbeatDelay(interval, elapsed time.Duration) time.Duration {
	return max(min(time.Second, interval), interval-elapsed)
}

// overrideQualificationHelpers is nil in the product. Tests set it to replace
// the helper probe and qualification hooks installed from localhelper, which
// need a root-owned helper socket.
var overrideQualificationHelpers func(*nodeclient.Client)

func main() {
	if code := exitStatus(os.Args[1:], run(os.Args[1:]), os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// exitStatus maps run's result to the process exit status. A verified
// revocation (or its durable marker) seen by the service command `run` logs one
// recognisable line and exits with nodeclient.RevokedExitStatus, which the
// service unit neither restarts nor marks failed. Every other command that
// meets a revocation (one-shot operator or lab commands, often started from a
// copy of the node unit that keeps SuccessExitStatus) fails with status 1, so
// systemd never counts the refused operation as a success. Every other error
// keeps status 1.
func exitStatus(args []string, err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, nodeclient.ErrNodeRevoked) && len(args) > 0 && args[0] == "run" {
		fmt.Fprintln(stderr, nodeclient.RevokedMessage)
		// Extra detail only when there is any (an unpersisted marker or a
		// marker naming another identity).
		if err != nodeclient.ErrNodeRevoked {
			fmt.Fprintln(stderr, "revocation detail:", err)
		}
		return nodeclient.RevokedExitStatus
	}
	fmt.Fprintln(stderr, "node agent failed:", err)
	return 1
}

// The managed network oneshot finishes before the helper starts. Report
// only the path type at this instant. Neither a directory nor a failed
// lookup establishes whether any namespaces exist.
func reportNetworkPreparation(preparationErr error, path string, logger *slog.Logger) error {
	if preparationErr != nil {
		return preparationErr
	}
	info, err := os.Lstat(path)
	state := "unexpected_type"
	switch {
	case errors.Is(err, os.ErrNotExist):
		state = "absent"
	case err != nil:
		state = "unavailable"
	case info.IsDir():
		state = "directory"
	}
	logger.Info("network preparation complete", "netns_path_state", state)
	return nil
}

func run(args []string) error {
	component := "node-agent"
	if len(args) > 0 && (args[0] == "helper" || args[0] == "helper-recovery") {
		component = "helper"
	}
	if err := telemetry.ConfigureLogging(component, os.Stderr); err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "diagnostics" {
		return nodeDiagnosticsCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "checkpoint-transition-evidence" || args[0] == "checkpoint-transition-accept") {
		return checkpointTransitionEvidenceCommand(args[0], args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "checkpoint-transition-resume" {
		return checkpointTransitionLaunchCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "checkpoint-transition-deliver" {
		return checkpointTransitionDeliveryCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "retained-stop-reconcile" || args[0] == "retained-delete-deliver") {
		return retainedPeerCommand(args[0], args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "ordinary-resume-recovery-repair-deliver" {
		return ordinaryRecoveryRepairDeliveryCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "ordinary-resume-cleanup-deliver" || args[0] == "ordinary-resume-cleanup-progress" || args[0] == "ordinary-resume-cleanup-repair-deliver") {
		return ordinaryResumeCleanupCommand(args[0], args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "ordinary-resume-disposal-deliver" || args[0] == "ordinary-resume-disposal-repair-deliver" || args[0] == "ordinary-resume-disposal-progress") {
		return ordinaryResumeDisposalCommand(args[0], args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "ordinary-resume-recovery-deliver" {
		return ordinaryResumeRecoveryDeliveryCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && args[0] == "checkpoint-recovery-deliver" {
		return checkpointRecoveryDeliveryCommand(args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "reboot-collect" || args[0] == "reboot-collect-receipt" || args[0] == "reboot-retire-prepared" || args[0] == "reboot-receipt" || args[0] == "reboot-confirm" || args[0] == "reboot-retire" || args[0] == "reboot-observe") {
		return rebootRecoveryCommand(args, os.Stdout)
	}
	if len(args) > 0 && (args[0] == "certificate-recovery-prepare" || args[0] == "certificate-recovery-redeem") {
		return certificateRecoveryCommand(args, os.Stdout)
	}
	if len(args) > 0 && args[0] == "network-prepare" {
		if len(args) != 3 || args[1] != "--config" {
			return errors.New("network-prepare requires --config FILE")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		err := serviceinstall.PrepareIPv4Forwarding(ctx, args[2])
		return reportNetworkPreparation(err, "/run/netns", slog.Default())
	}

	if len(args) > 0 && (args[0] == "helper" || args[0] == "helper-recovery" || args[0] == "doctor" || args[0] == "smoke" || args[0] == "smoke-inspect" || args[0] == "smoke-fence") {
		return helperCommand(args, os.Stdout)
	}
	if len(args) == 0 || (args[0] != "enroll" && args[0] != "heartbeat" && args[0] != "run" && args[0] != "rotate" && args[0] != "qualification-recover" && args[0] != "receive-command" && args[0] != "runtime-start" && args[0] != "runtime-inspect" && args[0] != "runtime-stop" && args[0] != "runtime-reconcile" && args[0] != "runtime-delete" && args[0] != "lifecycle-reconcile") {
		return errors.New("use enroll, heartbeat, rotate, qualification-recover, receive-command, runtime-start/runtime-inspect/runtime-stop/runtime-delete --operation ID, lifecycle-reconcile or run --config FILE")
	}
	flags := flag.NewFlagSet("node-agent", flag.ContinueOnError)
	path := flags.String("config", "", "protected node configuration")
	operation := flags.String("operation", "", "durably received operation ID")
	ensure := flags.Bool("ensure-enrolled", false, "enroll a new identity before running")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *operation != "" && args[0] != "runtime-start" && args[0] != "runtime-inspect" && args[0] != "runtime-stop" && args[0] != "runtime-delete" {
		return errors.New("operation only valid for runtime commands")
	}
	if *path == "" || flags.NArg() != 0 || (*ensure && args[0] != "run") {
		return errors.New("configuration required")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid node configuration")
	}
	client, controlled, err := openNodeCommand(args[0], *path, *ensure, cfg)
	if err != nil {
		return err
	}
	defer client.Close()
	if args[0] == "run" {
		logSecurityFloor(client, os.Stderr)
	}
	// observability is assigned before any worker starts; helper wrappers read
	// it at call time and every nodeMetrics method is nil-safe.
	var observability *nodeMetrics
	client.SetHelperProbe(func(ctx context.Context, path string) (string, error) {
		response, _, _, err := helperCall(observability, ctx, "heartbeat_preflight", telemetry.Correlation{}, func(ctx context.Context) (localhelper.ProbeResponse, error) {
			return localhelper.Probe(ctx, path)
		})
		if err != nil {
			return "", err
		}
		return string(response.Snapshot.Status), nil
	})
	client.SetQualificationHelpers(func(ctx context.Context, path string) (hostruntime.GenerationObservation, error) {
		g, _, _, err := helperCall(observability, ctx, "heartbeat_generation", telemetry.Correlation{}, func(ctx context.Context) (hostruntime.GenerationObservation, error) {
			return localhelper.GenerationForHeartbeat(ctx, path)
		})
		return g, err
	}, func(ctx context.Context, path, id string) (hostruntime.Receipt, error) {
		// Include validation before the journal intent and checks after the
		// receipt. The challenge ID and socket path stay out of telemetry.
		r, _, _, err := helperCall(observability, ctx, "qualification_smoke", telemetry.Correlation{}, func(ctx context.Context) (localhelper.SmokeResponse, error) {
			return localhelper.Smoke(ctx, path, id)
		})
		return r.Receipt, err
	})
	if cfg.RuntimeReconciliation {
		client.SetQualificationProvenanceHelpers(localhelper.LookupQualificationProvenance, localhelper.AcceptQualificationProvenance)
	}
	client.SetQualificationLookup(func(ctx context.Context, path, id string) (hostruntime.Receipt, bool, error) {
		r, e := localhelper.Lookup(ctx, path, id)
		if e != nil {
			return hostruntime.Receipt{}, false, e
		}
		if r.Receipt == nil {
			return hostruntime.Receipt{}, false, nil
		}
		return *r.Receipt, r.Found, nil
	})
	client.SetQualificationFence(localhelper.Fence)
	client.SetQualificationAllowRetryObserver(func(e nodeclient.QualificationAllowRetry) {
		if e.Result == "accepted" {
			fmt.Fprintf(os.Stderr, "Qualification accepted after allow-probe retry: stage=%s first_exit=%d first_timed_out=%t\n", e.Stage, e.FirstExitCode, e.FirstTimedOut)
		}
		observability.allowRetry(e)
	})
	if overrideQualificationHelpers != nil {
		overrideQualificationHelpers(client)
	}
	client.SetRuntimeLookup(localhelper.RuntimeLookup)
	client.SetRuntimeHelpers(func(ctx context.Context, path string, c machines.Command, g executiongrant.Grant) (hostruntime.PersistentStatus, error) {
		s, start, d, e := helperCall(observability, ctx, "runtime_start", commandCorrelation(c), func(ctx context.Context) (hostruntime.PersistentStatus, error) {
			return localhelper.RuntimeStart(ctx, path, localhelper.RuntimeStartRequest{Command: c, Grant: g})
		})
		if e == nil {
			observability.observeStart(start, d, s)
		}
		return s, e
	}, localhelper.RuntimeInspect, localhelper.RuntimeStop)
	client.SetRuntimeDamageStop(localhelper.RuntimeDamageStop)
	client.SetRuntimeDamageStartup(localhelper.RuntimeDamageStartup)
	client.SetRuntimeAuthorizedStop(func(ctx context.Context, path string, command machines.Command, grant executiongrant.Grant, stopID string) (hostruntime.PersistentStatus, error) {
		s, _, _, e := helperCall(observability, ctx, "runtime_stop", telemetry.Correlation{Operation: stopID, Machine: command.MachineID, Node: command.NodeID, Generation: command.Generation}, func(ctx context.Context) (hostruntime.PersistentStatus, error) {
			return localhelper.RuntimeAuthorizedStop(ctx, path, localhelper.RuntimeStopRequest{Command: command, Grant: grant, StopOperationID: stopID})
		})
		if e == nil {
			observability.observeExit(s)
		}
		return s, e
	})
	client.SetRuntimeDelete(func(ctx context.Context, path string, command machines.Command, grant executiongrant.Grant, deletion string) (hostruntime.DeleteReceipt, error) {
		r, _, _, e := helperCall(observability, ctx, "runtime_delete", telemetry.Correlation{Operation: deletion, Machine: command.MachineID, Node: command.NodeID, Generation: command.Generation}, func(ctx context.Context) (hostruntime.DeleteReceipt, error) {
			return localhelper.RuntimeDelete(ctx, path, localhelper.RuntimeDeleteRequest{Command: command, Grant: grant, DeleteOperationID: deletion})
		})
		return r, e
	})
	client.SetRuntimeSnapshot(func(ctx context.Context, path string, command hostruntime.SnapshotCommand, grant executiongrant.Grant) (hostruntime.SnapshotResult, error) {
		r, _, _, e := helperCall(observability, ctx, "snapshot", telemetry.Correlation{Operation: command.OperationID, Machine: command.SourceMachineID}, func(ctx context.Context) (hostruntime.SnapshotResult, error) {
			return localhelper.RuntimeSnapshot(ctx, path, localhelper.RuntimeSnapshotRequest{Command: command, Grant: grant})
		})
		if e == nil && command.Action == "create" && r.Manifest != nil {
			observability.observeArtifact("snapshot", r.OperationID, r.Manifest.Root.Bytes+r.Manifest.Data.Bytes)
		}
		return r, e
	})
	client.SetRuntimeSnapshotLookup(localhelper.RuntimeSnapshotLookup)
	client.SetCheckpointRecoveryObserver(localhelper.RuntimeCheckpointRecoveryProbe)
	client.SetSuspendRecoveryObserver(localhelper.RuntimeSuspendRecoveryProbe)
	client.SetSuspendResidueDisposer(localhelper.RuntimeSuspendResidueDisposal, func(ctx context.Context, socket string, c hostruntime.SuspendResidueDisposalCommand) (*hostruntime.SuspendResidueDisposalResult, bool, error) {
		reply, err := localhelper.RuntimeSuspendResidueDisposalLookup(ctx, socket, c)
		return reply.Result, reply.Intent, err
	})
	client.SetCheckpointRefusalObserver(localhelper.RuntimeCheckpointRefusalProbe)
	client.SetCheckpointDamageObserver(localhelper.RuntimeCheckpointDamageProbe)
	client.SetCheckpointRuntime(nodeclient.CheckpointRuntime{
		TransitionResumePrepare: localhelper.PrepareTransitionResume, TransitionResumeExecute: localhelper.ExecuteTransitionResume, TransitionResumeLookup: localhelper.LookupTransitionResume,
		ResumeDisposalPrepare: localhelper.PrepareCheckpointResumeDisposal, ResumeDisposalExecute: localhelper.DisposeCheckpointResume, ResumeDisposalLookup: localhelper.LookupCheckpointResumeDisposal,
		ResumeRetirementPrepare: localhelper.PrepareCheckpointResumeRetirement, ResumeRetirementExecute: localhelper.RetireCheckpointResume, ResumeRetirementLookup: localhelper.LookupCheckpointResumeRetirement, ResumeRetirementRefusalLookup: localhelper.LookupCheckpointResumeRetirementRefusal,
		Collect: func(ctx context.Context, path string, c hostruntime.CheckpointCollectCommand, g executiongrant.Grant) (hostruntime.CheckpointCollectResult, error) {
			r, _, _, e := helperCall(observability, ctx, "checkpoint_collect", telemetry.Correlation{Operation: c.OperationID, Machine: c.MachineID}, func(ctx context.Context) (hostruntime.CheckpointCollectResult, error) {
				return localhelper.RuntimeCheckpointCollect(ctx, path, localhelper.RuntimeCheckpointCollectRequest{Command: c, Grant: g})
			})
			return r, e
		}, CollectLookup: localhelper.RuntimeCheckpointCollectLookup,
		ColdContainedRecovery: localhelper.RecoverCheckpointColdContained, ColdContainedRecoveryLookup: localhelper.LookupCheckpointColdContainedRecovery,
		ColdLaunchRecovery: localhelper.RecoverCheckpointColdLaunch, ColdLaunchRecoveryLookup: localhelper.LookupCheckpointColdLaunchRecovery,
		ColdDisposal: localhelper.DisposeCheckpointCold, ColdDisposalLookup: localhelper.LookupCheckpointColdDisposal,
		Cold: localhelper.ColdRecoverCheckpoint, ColdLookup: localhelper.LookupCheckpointColdRecovery,
		Abort: localhelper.RuntimeCheckpointAbort, AbortLookup: localhelper.RuntimeCheckpointAbortLookup,
		SuspendAbort: nodeSuspendAbort, SuspendAbortLookup: nodeSuspendAbortLookup,
		DamageFence: localhelper.RuntimeCheckpointDamageFence, DamageFenceLookup: localhelper.RuntimeCheckpointDamageFenceLookup,
		Cleanup: func(ctx context.Context, path string, c hostruntime.CheckpointCleanupCommand, g executiongrant.Grant) (hostruntime.CheckpointCleanupResult, error) {
			r, _, _, e := helperCall(observability, ctx, "checkpoint_cleanup", telemetry.Correlation{Operation: c.OperationID, Machine: c.MachineID}, func(ctx context.Context) (hostruntime.CheckpointCleanupResult, error) {
				return localhelper.RuntimeCheckpointCleanup(ctx, path, localhelper.RuntimeCheckpointCleanupRequest{Command: c, Grant: g})
			})
			return r, e
		},
		CleanupLookup: localhelper.RuntimeCheckpointCleanupLookup,
		Discover: func(ctx context.Context, path string, c hostruntime.CheckpointDiscovery, g executiongrant.Grant) (hostruntime.CheckpointDiscoveryResult, error) {
			return localhelper.RuntimeCheckpointDiscover(ctx, path, localhelper.RuntimeCheckpointDiscoveryRequest{Command: c, Grant: g})
		},
		Suspend: func(ctx context.Context, path string, c hostruntime.SuspendCommand, g executiongrant.Grant) (hostruntime.SuspendResult, error) {
			r, _, _, e := helperCall(observability, ctx, "checkpoint_suspend", telemetry.Correlation{Operation: c.Source.SuspendOperationID, Machine: c.Source.MachineID, Node: c.Source.NodeID, Generation: c.Source.Generation}, func(ctx context.Context) (hostruntime.SuspendResult, error) {
				return localhelper.RuntimeCheckpointSuspend(ctx, path, localhelper.RuntimeCheckpointSuspendRequest{Command: c, Grant: g})
			})
			if e == nil {
				a := r.Manifest.Artifacts
				observability.observeArtifact("checkpoint", c.CheckpointID, a.Root.Bytes+a.Data.Bytes+a.Memory.Bytes+a.State.Bytes)
			}
			return r, e
		},
		Resume: func(ctx context.Context, path string, c machines.Command, g executiongrant.Grant) (hostruntime.ResumeResult, error) {
			r, start, d, e := helperCall(observability, ctx, "checkpoint_resume", commandCorrelation(c), func(ctx context.Context) (hostruntime.ResumeResult, error) {
				return localhelper.RuntimeCheckpointResume(ctx, path, localhelper.RuntimeCheckpointResumeRequest{Command: c, Grant: g})
			})
			if e == nil {
				observability.observeResume(start, d, r)
			}
			return r, e
		},
		SuspendLookup: localhelper.RuntimeCheckpointSuspendLookup, ResumeLookup: localhelper.RuntimeCheckpointResumeLookup,
	})

	var publicationIdentity machines.PublicationBackend
	if cfg.PublicationReconciliation {
		identity, role, report, e := publicationconfig.ReadCollectionSettings(cfg.PublicationBackendFile)
		if e != nil {
			return e
		}
		publicationIdentity = identity
		if e = client.SetPublicationCredentialRole(role); e != nil {
			return e
		}
		if e = client.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) {
			actual, store, err := publicationconfig.Load(cfg.PublicationBackendFile)
			if err != nil {
				return nil, nil, err
			}
			if actual != identity {
				store.Close()
				return nil, nil, errors.New("publication destination identity changed")
			}
			return store, func() { store.Close() }, nil
		}); e != nil {
			return e
		}
		if report != nil {
			if e = client.SetPublicationAccessKeyIDReporter(report); e != nil {
				return e
			}
		}
		if e = client.SetPublicationRuntime(nodeclient.PublicationRuntime{
			Begin: func(ctx context.Context, path string, c hostruntime.ExportCommand, g executiongrant.Grant) (hostruntime.ExportStatus, error) {
				r, _, _, e := helperCall(observability, ctx, "publication_export_begin", telemetry.Correlation{Operation: c.OperationID, Node: c.NodeID}, func(ctx context.Context) (hostruntime.ExportStatus, error) {
					return localhelper.RuntimeSnapshotExportBegin(ctx, path, localhelper.RuntimeSnapshotExportRequest{Command: c, Grant: g})
				})
				return r, e
			},
			Lookup: localhelper.RuntimeSnapshotExportLookup,
			Reader: func(ctx context.Context, path string, c hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
				return localhelper.NewSnapshotExportReader(ctx, path, c, role, refresh)
			},
			Release: func(ctx context.Context, path string, c hostruntime.ExportCommand, d hostruntime.ExportDecision, g executiongrant.Grant) (hostruntime.ExportStatus, error) {
				r, _, _, e := helperCall(observability, ctx, "publication_export_release", telemetry.Correlation{Operation: c.OperationID, Node: c.NodeID}, func(ctx context.Context) (hostruntime.ExportStatus, error) {
					return localhelper.RuntimeSnapshotExportRelease(ctx, path, localhelper.RuntimeSnapshotExportReleaseRequest{Command: c, Decision: d, Grant: g})
				})
				return r, e
			},
		}); e != nil {
			return e
		}
	}

	if cfg.PublicationReconciliation {
		if e := client.SetPublicationRestoreRuntime(nodeclient.PublicationRestoreRuntime{
			Abort: func(ctx context.Context, path string, c machines.Command, a hostruntime.PublicationImportAbort, g executiongrant.Grant) (hostruntime.PublicationImportAbortReceipt, error) {
				return localhelper.RuntimePublicationRestoreAbort(ctx, path, localhelper.RuntimePublicationRestoreAbortRequest{Command: c, Abort: a, Grant: g})
			},
			AbortLookup: localhelper.RuntimePublicationRestoreAbortLookup,
			Begin: func(ctx context.Context, path string, c machines.Command, g executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
				r, _, _, e := helperCall(observability, ctx, "publication_restore_begin", commandCorrelation(c), func(ctx context.Context) (hostruntime.PublicationImportStatus, error) {
					return localhelper.RuntimePublicationRestoreBegin(ctx, path, localhelper.RuntimePublicationRestoreRequest{Command: c, Grant: g})
				})
				return r, e
			},
			Lookup: localhelper.RuntimePublicationRestoreLookup,
			Writer: func(ctx context.Context, path string, c machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
				return localhelper.NewPublicationRestoreWriter(ctx, path, c, role, refresh)
			},
			Seal: func(ctx context.Context, path string, c machines.Command, g executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
				r, _, _, e := helperCall(observability, ctx, "publication_restore_seal", commandCorrelation(c), func(ctx context.Context) (hostruntime.PublicationImportStatus, error) {
					return localhelper.RuntimePublicationRestoreSeal(ctx, path, localhelper.RuntimePublicationRestoreRequest{Command: c, Grant: g})
				})
				return r, e
			},
		}); e != nil {
			return e
		}
	}

	client.SetRuntimeExecRetirement(func(ctx context.Context, path string, command guestexec.RetirementCommand, grant executiongrant.Grant) (guestexec.RetirementReceipt, error) {
		return localhelper.RuntimeExecRetirement(ctx, path, localhelper.RuntimeExecRetirementRequest{Command: command, Grant: grant})
	})

	client.SetRuntimeExec(func(ctx context.Context, path string, command guestexec.Command, grant executiongrant.Grant) (guestexec.Result, error) {
		r, _, _, e := helperCall(observability, ctx, "exec", telemetry.Correlation{Operation: command.StartOperationID, Machine: command.MachineID, Node: command.NodeID, Generation: command.MachineGeneration}, func(ctx context.Context) (guestexec.Result, error) {
			return localhelper.RuntimeExec(ctx, path, localhelper.RuntimeExecRequest{Command: command, Grant: grant})
		})
		return r, e
	})
	client.SetRuntimeExecJob(func(ctx context.Context, path, action string, command guestexecjob.Command, grant executiongrant.Grant) (guestexecjob.Observation, error) {
		r, _, _, e := helperCall(observability, ctx, "exec_job", telemetry.Correlation{Operation: command.JobID, Machine: command.MachineID, Node: command.NodeID, Generation: command.MachineGeneration}, func(ctx context.Context) (guestexecjob.Observation, error) {
			return localhelper.RuntimeExecJob(ctx, path, localhelper.RuntimeExecJobRequest{Action: action, Command: command, Grant: grant})
		})
		return r, e
	})
	client.SetRuntimeFile(func(ctx context.Context, path string, command guestfile.Command, grant executiongrant.Grant) (guestfile.Result, error) {
		r, _, _, e := helperCall(observability, ctx, "file", telemetry.Correlation{Operation: command.StartOperationID, Machine: command.MachineID, Node: command.NodeID}, func(ctx context.Context) (guestfile.Result, error) {
			return localhelper.RuntimeFile(ctx, path, localhelper.RuntimeFileRequest{Command: command, Grant: grant})
		})
		return r, e
	})
	client.SetFileStreamHelpers(nodeclient.FileStreamHelpers{WarmCleanup: localhelper.FileStreamWarmCleanup, Discover: localhelper.FileStreamDiscover, Control: localhelper.FileStreamControl, Open: localhelper.FileStreamOpen, Renew: localhelper.FileStreamRenew})
	client.SetPreviewHelpers(nodeclient.PreviewHelpers{Discover: localhelper.PreviewDiscover, Open: localhelper.PreviewOpen, Renew: localhelper.PreviewRenew})
	client.SetDesktopHelpers(nodeclient.DesktopHelpers{Discover: localhelper.DesktopDiscover, Open: localhelper.DesktopOpen, Renew: localhelper.DesktopRenew})
	client.SetRuntimePTY(func(ctx context.Context, path string, q guestpty.Request, g executiongrant.Grant) (guestpty.Result, error) {
		return localhelper.RuntimePTY(ctx, path, localhelper.RuntimePTYRequest{Request: q, Grant: g})
	})
	client.SetRuntimePTYDiscovery(func(ctx context.Context, path string, d guestpty.Discovery, g executiongrant.Grant) (guestpty.DiscoveryResult, error) {
		return localhelper.RuntimePTYDiscovery(ctx, path, localhelper.RuntimePTYDiscoveryRequest{Discovery: d, Grant: g})
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "run" && cfg.MetricsListen != "" {
		var stopMetrics func()
		var e error
		volumes := map[string]string{"state": cfg.StateDirectory}
		for name, path := range cfg.MetricsFilesystems {
			volumes[name] = path
		}
		if observability, stopMetrics, e = startNodeMetrics(cfg.MetricsListen, volumes); e != nil {
			return e
		}
		defer stopMetrics()
		client.SetVMMExitObserver(observability.observeClassifiedExit)
		defer client.SetVMMExitObserver(nil)
		nodeclient.SetRelayObserver(observability.relay)
		defer nodeclient.SetRelayObserver(nil)
		nodeclient.SetRelayTrafficObserver(observability.relayTraffic())
		defer nodeclient.SetRelayTrafficObserver(nodeclient.RelayTrafficObserver{})
	}
	if args[0] == "runtime-delete" {
		receipt, e := client.DeleteRuntime(ctx, *operation)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(receipt)
	}
	if args[0] == "lifecycle-reconcile" {
		return client.ReconcileLifecycle(ctx)
	}
	if args[0] == "runtime-reconcile" {
		return client.ReconcileRuntimes(ctx)
	}
	if args[0] == "runtime-start" || args[0] == "runtime-inspect" || args[0] == "runtime-stop" {
		action := args[0][len("runtime-"):]
		status, e := client.RuntimeCommand(ctx, *operation, action)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(status)
	}
	if args[0] == "receive-command" {
		receipt, e := client.ReceiveCommand(ctx)
		if e != nil {
			return e
		}
		result := map[string]any{"received": receipt != nil}
		if receipt != nil {
			result["receipt"] = receipt
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if args[0] == "qualification-recover" {
		return client.RecoverQualification(ctx)
	}
	if args[0] == "enroll" {
		if err = client.Enroll(ctx); err != nil {
			return err
		}
		fmt.Println("Node enrolled; validation remains required")
		return nil
	}
	if args[0] == "rotate" {
		return client.Rotate(ctx)
	}
	var read bucketProtectionReader
	if args[0] == "run" && (cfg.PublicationBucketCheck || cfg.RequireBucketVersioning) {
		// SEC-04: report (and optionally require) bucket versioning and object
		// lock before any publication worker can write or delete.
		read = bucketProtectionFromFile(cfg.PublicationBackendFile, publicationIdentity)
		if _, e := checkBucketProtection(ctx, read, cfg.RequireBucketVersioning, observability); e != nil {
			return e
		}
	}
	var first serviceHeartbeat
	if controlled {
		first, err = controlledHeartbeat(ctx, os.Stderr, client.StartServiceUpgrade)
		if err != nil {
			return err
		}
	}
	if observability != nil && cfg.HelperSocket != "" {
		socket := cfg.HelperSocket
		go observability.pollHelper(ctx, helperPollInterval, func(ctx context.Context) (localhelper.ProcessMetrics, error) {
			return localhelper.ProcessMetricsOf(ctx, socket)
		})
	}
	if read != nil {
		checkCtx, cancelCheck := context.WithCancel(ctx)
		checkDone := make(chan struct{})
		go func() {
			defer close(checkDone)
			runBucketProtectionChecks(checkCtx, read, cfg.RequireBucketVersioning, observability, bucketCheckInterval)
		}()
		defer func() { cancelCheck(); <-checkDone }()
	}
	if args[0] == "run" && cfg.PublicationReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunPublicationWorker(workerCtx, func(storageFull bool) {
				observability.reportPublicationFailure(os.Stderr, storageFull)
			})
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}

	if args[0] == "run" && cfg.PublicationReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			report := observability.onWorkerError("publication_restore", func() {})
			client.RunPublicationRestoreWorkerWithRecovery(workerCtx, func(failures []nodeclient.PublicationRestoreFailure) {
				report()
				reportPublicationRestoreFailures(os.Stderr, failures)
			}, func(f nodeclient.PublicationRestoreFailure) {
				reportPublicationRestoreTerminal(os.Stderr, f)
			})
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.LifecycleReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunSnapshotWorker(workerCtx, observability.onWorkerError("snapshot", func() {
				fmt.Fprintln(os.Stderr, "Snapshot reconciliation incomplete; retaining exact durable operation for retry")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.LifecycleReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunDamageRecoveryWorker(workerCtx, observability.onWorkerError("checkpoint", func() {
				fmt.Fprintln(os.Stderr, "Checkpoint recovery incomplete. Retaining evidence for reconciliation.")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.LifecycleReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunCheckpointWorker(workerCtx, observability.onWorkerError("checkpoint", func() {
				fmt.Fprintln(os.Stderr, "Checkpoint reconciliation incomplete; retaining exact durable operation for retry")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}

	if args[0] == "run" && cfg.LifecycleReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunResumeDisposalWorker(workerCtx, observability.onWorkerError("resume_disposal", func() {
				fmt.Fprintln(os.Stderr, "Checkpoint disposal incomplete; retaining exact durable operation for retry")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.ExecReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunExecWorker(workerCtx, observability.onWorkerError("exec", func() {
				fmt.Fprintln(os.Stderr, "Guest execution reconciliation incomplete; retaining durable work for retry")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
		jobCtx, cancelJobs := context.WithCancel(ctx)
		jobsDone := make(chan struct{})
		go func() {
			defer close(jobsDone)
			client.RunExecJobWorker(jobCtx, observability.onWorkerError("exec_job", func() {
				fmt.Fprintln(os.Stderr, "Guest exec job reconciliation incomplete; retrying by observation")
			}))
		}()
		defer func() { cancelJobs(); <-jobsDone }()
	}
	if args[0] == "run" && cfg.FileReconciliation {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunFileWorker(workerCtx, observability.onWorkerError("file", func() {
				fmt.Fprintln(os.Stderr, "Guest file reconciliation incomplete; retaining durable work for retry")
			}))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.FileStreamRelay {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunFileStreamRelay(workerCtx, observability.onWorkerError("file_stream_relay", func() { fmt.Fprintln(os.Stderr, "File stream relay unavailable; reconnecting without replay") }))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.PreviewRelay {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunPreviewRelay(workerCtx, observability.onWorkerError("preview_relay", func() { fmt.Fprintln(os.Stderr, "Preview relay unavailable; reconnecting without replay") }))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.DesktopRelay {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunDesktopRelay(workerCtx, observability.onWorkerError("desktop_relay", func() { fmt.Fprintln(os.Stderr, "Desktop relay unavailable; reconnecting without replay") }))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	if args[0] == "run" && cfg.TerminalRelay {
		workerCtx, cancelWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			client.RunTerminalRelay(workerCtx, observability.onWorkerError("terminal_relay", func() { fmt.Fprintln(os.Stderr, "Terminal relay unavailable; reconnecting without replay") }))
		}()
		defer func() { cancelWorker(); <-workerDone }()
	}
	backoff := time.Second
	needsEnrollment := *ensure && !controlled
	for {
		var heartbeatStart time.Time
		if controlled {
			heartbeatStart, err = first.started, first.result
			controlled = false
			observability.heartbeat(ctx, heartbeatStart, err)
		} else {
			if needsEnrollment {
				err = client.EnsureEnrolled(ctx)
				if err == nil {
					needsEnrollment = false
				}
			}
			if args[0] == "run" && err == nil {
				var due bool
				due, err = client.RotationDue()
				if err == nil && due {
					err = client.Rotate(ctx)
				}
			}
			if err == nil {
				heartbeatStart = time.Now()
				err = client.Heartbeat(ctx)
				observability.heartbeat(ctx, heartbeatStart, err)
			}
		}
		awaitingRecovery := nodeclient.QualificationRecoveryRequired(err)
		if args[0] == "run" && nodeclient.HeartbeatAccepted(err) {
			fmt.Fprintln(os.Stderr, "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation")
		}
		// Retained progress that only explicit recovery may advance is a
		// durable local state, not a fault of this process: exiting would
		// meet it again on every restart until the start limit stopped the
		// unit, which then could not even receive a revocation. The reason is
		// logged for every command, because the deferral's own message (what a
		// one-shot `heartbeat` exits with) does not carry it.
		if awaitingRecovery {
			fmt.Fprintln(os.Stderr, "Qualification awaiting explicit recovery (node-agent qualification-recover):", errors.Unwrap(err))
		}
		// The same reasoning holds for a control-plane refusal of the
		// qualification challenge or result (the next heartbeat repeats the
		// same idempotent request) and for a smoke reply that could not be
		// retained (no further smoke for that challenge in this process).
		if nodeclient.QualificationRefused(err) {
			fmt.Fprintln(os.Stderr, "Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat:", errors.Unwrap(err))
		}
		// A full node-local qualification history (nothing prunable yet)
		// keeps progress; the next heartbeat repeats the same archive. It
		// used to be a plain error: `run` exited, every restart met the same
		// directory, and the certificate expired once the start limit
		// stopped the unit.
		if nodeclient.QualificationHistoryFull(err) {
			fmt.Fprintln(os.Stderr, "Qualification history full; not Ready, repeating the archive at the next heartbeat:", errors.Unwrap(err))
		}
		if nodeclient.QualificationReceiptUnusable(err) {
			fmt.Fprintln(os.Stderr, "Qualification blocked; not Ready, no further smoke for this challenge:", errors.Unwrap(err))
		}
		// A challenge reply that could not be retained is never stored; the
		// next heartbeat repeats the same idempotent request.
		if nodeclient.QualificationChallengeMalformed(err) {
			fmt.Fprintln(os.Stderr, "Qualification challenge malformed; not Ready, repeating the same request at the next heartbeat:", errors.Unwrap(err))
		}
		// Likewise for a result reply that could not be retained as the
		// acceptance: the next heartbeat re-sends the same retained receipt.
		if nodeclient.QualificationAcceptanceMalformed(err) {
			fmt.Fprintln(os.Stderr, "Qualification acceptance malformed; not Ready, re-sending the same receipt at the next heartbeat:", errors.Unwrap(err))
		}
		// An attempt whose smoke ran on another host generation is archived
		// as generation_changed; the next heartbeat qualifies afresh.
		if nodeclient.QualificationAbandoned(err) {
			fmt.Fprintln(os.Stderr, "Qualification attempt abandoned after host generation change; not Ready, re-qualifying at the next heartbeat:", errors.Unwrap(err))
		}
		// A 200 reply over the response bound to a request whose repetition
		// is safe was not read; the same request is repeated (with bounded
		// backoff, or at the next heartbeat when the heartbeat itself was
		// accepted).
		if o := nodeclient.OversizedReply(err); o != nil {
			fmt.Fprintln(os.Stderr, "Control-plane reply not read; repeating the same request:", o)
		}
		if args[0] == "run" && nodeclient.HeartbeatAccepted(err) {
			err = nil
		}
		if err == nil && args[0] == "run" {
			var reconcileErr error
			if cfg.LifecycleReconciliation {
				reconcileErr = client.ReconcileLifecycle(ctx)
			} else if cfg.RuntimeReconciliation {
				reconcileErr = client.ReconcileRuntimes(ctx)
			}
			if reconcileErr != nil && ctx.Err() == nil {
				if cfg.LifecycleReconciliation {
					observability.workerError("lifecycle_reconcile")
				} else {
					observability.workerError("runtime_reconcile")
				}
				// Helper contention or one damaged assignment must not kill
				// node identity/heartbeats. Durable work retries next tick.
				fmt.Fprintln(os.Stderr, "Runtime reconciliation incomplete; retaining durable work for the next iteration:", reconcileErr)
			}
		}
		observability.observe(client)
		if ctx.Err() != nil {
			return nil
		}
		// A verified revocation is final: return before the next iteration,
		// so the deferred cancels stop every worker and relay.
		if errors.Is(err, nodeclient.ErrNodeRevoked) {
			return err
		}
		if err != nil && (args[0] != "run" || !nodeclient.Retryable(err)) {
			return err
		}
		var wait time.Duration
		if err != nil {
			if nodeclient.RotationInstallFailed(err) {
				fmt.Fprintln(os.Stderr, "Cannot persist rotated identity locally, retrying with bounded backoff")
			} else {
				fmt.Fprintln(os.Stderr, "Control plane unavailable; retrying with bounded backoff")
			}
			wait = backoff
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		} else {
			fmt.Println("Heartbeat accepted")
			wait = acceptedHeartbeatDelay(heartbeatInterval, time.Since(heartbeatStart))
			backoff = time.Second
		}
		if args[0] == "heartbeat" {
			return nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		err = nil
	}
}

func (m *nodeMetrics) reportPublicationFailure(w io.Writer, storageFull bool) {
	m.workerError("publication")
	if storageFull {
		if m != nil {
			m.publicationStorageFull.Inc()
		}
		fmt.Fprintln(w, "Publication storage full; retaining identity and reservations for retry")
		return
	}
	fmt.Fprintln(w, "Publication incomplete; retaining identity and reservations for retry")
}
