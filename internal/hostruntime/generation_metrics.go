package hostruntime

import (
	"context"
	"errors"
	"sync"
	"time"
)

// GenerationMetrics is a process-lifetime, bounded aggregate. It never retains
// request IDs, artifact paths, digests, errors, or individual observations.
type GenerationMetrics struct {
	mu                sync.Mutex
	operations        [4]GenerationMetric
	artifacts         [4][7]GenerationMetric
	active, maxActive uint64
}
type GenerationMetric struct {
	Count                   uint64    `json:"count"`
	Bytes                   uint64    `json:"bytes"`
	Nanoseconds             uint64    `json:"nanoseconds"`
	Outcomes                [4]uint64 `json:"outcomes"`
	DurationBuckets         [8]uint64 `json:"duration_buckets"`
	CancellationNanoseconds uint64    `json:"cancellation_nanoseconds"`
	CancellationSamples     uint64    `json:"cancellation_samples"`
}
type GenerationMetricsSnapshot struct {
	Version    int                    `json:"version"`
	Operations [4]GenerationMetric    `json:"operations"`
	Artifacts  [4][7]GenerationMetric `json:"artifacts"`
	Active     uint64                 `json:"active"`
	MaxActive  uint64                 `json:"max_active"`
}
type generationMetricContext struct {
	collector *GenerationMetrics
	operation int
	role      int
}
type generationMetricKey struct{}

var generationDurationBounds = [7]time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second, 10 * time.Second, time.Minute, 10 * time.Minute}

// Operation indices: observation, export, import, other. Role indices:
// firecracker, jailer, kernel, rootfs, data, initrd, helper. Outcomes: success, error,
// canceled, deadline. Duration buckets are exclusive, final bucket is infinity.
func generationOperationIndex(operation string) int {
	switch operation {
	case "observation":
		return 0
	case "export":
		return 1
	case "import":
		return 2
	default:
		return 3
	}
}
func metricOutcome(err error) int {
	if errors.Is(err, context.DeadlineExceeded) {
		return 3
	}
	if errors.Is(err, context.Canceled) {
		return 2
	}
	if err != nil {
		return 1
	}
	return 0
}
func addGenerationMetric(m *GenerationMetric, elapsed time.Duration, bytes uint64, err error) {
	m.Count++
	m.Bytes += bytes
	m.Nanoseconds += uint64(elapsed)
	m.Outcomes[metricOutcome(err)]++
	bucket := len(generationDurationBounds)
	for i, bound := range generationDurationBounds {
		if elapsed <= bound {
			bucket = i
			break
		}
	}
	m.DurationBuckets[bucket]++
}
func (m *GenerationMetrics) Snapshot() GenerationMetricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return GenerationMetricsSnapshot{Version: 1, Operations: m.operations, Artifacts: m.artifacts, Active: m.active, MaxActive: m.maxActive}
}

// Measure invokes fn exactly once with its original cancellation/deadline. No
// collector lock is held during validation, disk I/O, or cancellation joining.
func (m *GenerationMetrics) Measure(ctx context.Context, operation string, fn func(context.Context) (GenerationObservation, error)) (out GenerationObservation, err error) {
	index := generationOperationIndex(operation)
	start := time.Now()
	m.mu.Lock()
	m.active++
	if m.active > m.maxActive {
		m.maxActive = m.active
	}
	m.mu.Unlock()
	var cancelMu sync.Mutex
	var canceled time.Time
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { cancelMu.Lock(); canceled = time.Now(); cancelMu.Unlock(); close(done) })
	defer func() {
		end := time.Now()
		if !stop() {
			<-done
		}
		cancelMu.Lock()
		when := canceled
		cancelMu.Unlock()
		m.mu.Lock()
		defer m.mu.Unlock()
		m.active--
		v := &m.operations[index]
		addGenerationMetric(v, end.Sub(start), 0, err)
		if !when.IsZero() {
			elapsed := end.Sub(when)
			if elapsed < 0 {
				elapsed = 0
			}
			v.CancellationNanoseconds += uint64(elapsed)
			v.CancellationSamples++
		}
	}()
	return fn(context.WithValue(ctx, generationMetricKey{}, generationMetricContext{collector: m, operation: index, role: -1}))
}
func generationArtifactContext(ctx context.Context, role int) context.Context {
	v, ok := ctx.Value(generationMetricKey{}).(generationMetricContext)
	if !ok {
		return ctx
	}
	v.role = role
	return context.WithValue(ctx, generationMetricKey{}, v)
}
func beginGenerationArtifact(ctx context.Context) func(int64, error) {
	v, ok := ctx.Value(generationMetricKey{}).(generationMetricContext)
	if !ok || v.role < 0 || v.role >= 7 {
		return func(int64, error) {}
	}
	start := time.Now()
	return func(bytes int64, err error) {
		v.collector.mu.Lock()
		defer v.collector.mu.Unlock()
		addGenerationMetric(&v.collector.artifacts[v.operation][v.role], time.Since(start), uint64(bytes), err)
	}
}
