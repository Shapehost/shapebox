package main

import (
	"bytes"
	"errors"
	"github.com/shapehost/shapebox/internal/userclient"
	"testing"
)

func TestCommandFailureRetirementProof(t *testing.T) {
	for _, test := range []struct {
		err  error
		exit int
	}{{&userclient.AdmissionPendingError{}, 75}, {&userclient.APIError{Status: 409, Code: "exec_retirement_pending"}, 1}, {errors.New("transport lost"), 1}} {
		var out bytes.Buffer
		if got := commandFailure(test.err, &out); got != test.exit {
			t.Fatal(got)
		}
		if test.exit == 75 && out.String() != `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`+"\n" {
			t.Fatal(out.String())
		}
	}
}
