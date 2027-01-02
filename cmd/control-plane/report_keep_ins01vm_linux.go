//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt && !ins01retire

package main

import (
	"net"

	"github.com/shapehost/shapebox/internal/httpapi"
)

func ins01SettlementChannel(*net.UnixConn, *net.UnixConn) (httpapi.INS01SettlementDelivery, func(), error) {
	return nil, func() {}, nil
}
