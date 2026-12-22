//go:build unix

package main

import (
	"context"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func (r *customerReview) loadAssignment(ctx context.Context, store *machines.Store) (*machines.CustomerPreview, error) {
	scope := previeworigin.CustomerScope{Installation: customerPin(r.Installation), Project: r.Project, Binding: r.Binding, Generation: r.Generation, Origin: r.Preview.BaseOrigin}
	op := machines.CustomerPreviewOperator{Socket: r.OperatorSocket, Key: customerPin(r.OperatorKey), MinimumInvalidThrough: r.MinimumInvalidThrough}
	return store.LoadCustomerPreviewFile(ctx, scope, r.Dashboard, r.Shared, op, r.Assignment, customerPin(r.AssignmentSHA256))
}
