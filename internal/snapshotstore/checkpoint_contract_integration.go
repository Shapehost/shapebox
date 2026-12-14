//go:build integration

package snapshotstore

import (
	"context"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/checkpointpublication"
)

// NewCheckpointContract uses the same bounded S3 transport with a disjoint
// key grammar. Available only for the loopback integration suite. No maintenance,
// deletion or production admission is exposed through this adapter.
func NewCheckpointContract(cfg Config, credentials aws.CredentialsProvider) (*checkpointContract, error) {
	if !cfg.AllowLoopbackHTTP || !strings.HasPrefix(cfg.Endpoint, "http://") {
		return nil, ErrInvalid
	}
	s, err := New(cfg, credentials)
	if err != nil {
		return nil, err
	}
	return &checkpointContract{s: s}, nil
}

type checkpointContract struct{ s *Store }

func (c *checkpointContract) Close() { c.s.Close() }
func (c *checkpointContract) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	limit, digest, err := checkpointpublication.ObjectLimit(key)
	if err != nil || ctx == nil {
		return ErrInvalid
	}
	return c.s.putValidated(ctx, key, body, size, limit, digest)
}
func (c *checkpointContract) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	limit, _, err := checkpointpublication.ObjectLimit(key)
	if err != nil || ctx == nil {
		return nil, ErrInvalid
	}
	return c.s.openValidated(ctx, key, limit)
}
