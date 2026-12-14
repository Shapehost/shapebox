//go:build integration

package checkpointpublication

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func WithContractBucket(t *testing.T, run func(string, string, aws.Credentials)) {
	withSyntheticMinIO(t, func(b checkpointMinIO, endpoint string, creds aws.Credentials) { run(endpoint, *b.bucket, creds) })
}

var ExerciseRoundTrip = exerciseRoundTrip
