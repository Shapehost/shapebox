package telemetry

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// LogFormatEnv selects the process log format: unset/"default" keeps the
// standard library format, "json" or "text" install a structured slog
// handler (which also captures log.Printf output) tagged with the component.
const LogFormatEnv = "AGENTS_CLOUD_LOG_FORMAT"

// ConfigureLogging applies LogFormatEnv for one binary. The default leaves the
// existing output unchanged; correlated events still carry their attributes
// because Event attaches them explicitly.
func ConfigureLogging(component string, w io.Writer) error {
	return configureLogging(os.Getenv(LogFormatEnv), component, w)
}

func configureLogging(format, component string, w io.Writer) error {
	var h slog.Handler
	switch format {
	case "", "default":
		return nil
	case "json":
		h = slog.NewJSONHandler(w, nil)
	case "text":
		h = slog.NewTextHandler(w, nil)
	default:
		return errors.New("unsupported " + LogFormatEnv + " (default, json or text)")
	}
	if !opaqueToken.MatchString(component) {
		component = "unknown"
	}
	slog.SetDefault(slog.New(h).With("component", component))
	return nil
}

// Middleware installs a per-request correlation holder, accepts a valid
// inbound OperationHeader, starts the request's span, returns RequestHeader,
// and calls done once the request finishes. The span continues an inbound
// traceparent only when trustTrace reports the caller is an authenticated
// agents-cloud component; a nil trustTrace trusts no caller. When the request
// started its own trace and a handler admitted an operation, done sees the
// span re-rooted on the operation ID (admittedTrace).
func Middleware(next http.Handler, trustTrace func(*http.Request) bool, done func(*http.Request, *Request, int, time.Duration)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, holder := NewRequest(ContinueTrace(FromRequest(r), r.Header, trustTrace != nil && trustTrace(r)))
		if c := From(ctx); c.Operation != "" {
			holder.annotate(c, "")
		}
		r = r.WithContext(ctx)
		w.Header().Set(RequestHeader, holder.id)
		rec := &statusWriter{ResponseWriter: w}
		start := time.Now()
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		if done != nil {
			done(r.WithContext(admittedTrace(r.Context(), holder)), holder, status, time.Since(start))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap keeps Flush and Hijack reachable through http.ResponseController.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
