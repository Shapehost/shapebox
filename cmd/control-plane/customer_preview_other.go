//go:build !unix

package main

import (
	"context"
	"github.com/shapehost/shapebox/internal/machines"
)

func (*customerReview) loadAssignment(context.Context, *machines.Store) (*machines.CustomerPreview, error) {
	return nil, errCustomerStartup
}
