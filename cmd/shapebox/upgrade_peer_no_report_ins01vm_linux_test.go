//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (!ins01fleet || !ins01report || ins01rollback || ins01interrupt)

package main

import (
	"context"
	"net"

	"golang.org/x/sys/unix"
)

const ins01ReportChallenges = 0

func ins01ReportSocket(context.Context, string, unix.Stat_t, unix.Stat_t) (*net.UnixConn, *net.UnixConn, error) {
	return nil, nil, nil
}
