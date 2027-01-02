//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package main

import (
	"context"
	"net"

	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01SettlementChannel(observer, first *net.UnixConn) (httpapi.INS01SettlementDelivery, func(), error) {
	retry, err := ins01ReportConn(5, observer, first)
	if err != nil {
		return nil, nil, err
	}
	send := func(ctx context.Context, pin machines.UpgradeReportObservation, seq int64, ack upgradegrant.SettlementAck) error {
		return machines.PublishINS01Settlement(ctx, retry, pin, seq, ack)
	}
	return send, func() { retry.Close() }, nil
}
