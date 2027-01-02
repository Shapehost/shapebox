//go:build !linux || !integration || !ins01vm || !ins01cycle || !ins01eligible || !ins01launch || !ins01fleet || !ins01report || ins01rollback || ins01interrupt

package main

import (
	"context"
	"net"
	"net/http"
)

// Ordinary binaries never register a first-settlement inspector.
func startInstalledReportInspection(context.Context, http.Handler, *net.UnixConn) (func(), error) {
	return func() {}, nil
}
