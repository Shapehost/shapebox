package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

var errQualificationReview = errors.New("Android qualification comparison does not match release review or receipt")

// The independently retained comparison binds one capture to the same full
// service review as the disk readback. It cannot establish current node state.
type qualificationReview struct {
	Target  string `json:"target_sha256"`
	Capture string `json:"capture_sha256"`
	Initrd  string `json:"initrd_sha256"`
	Receipt string `json:"receipt_sha256"`
	Review  string `json:"review_sha256"`
}

func verifyQualificationReview(raw []byte, pin, receipt string, release releaseReadback) (qualificationReview, error) {
	var q, zero qualificationReview
	digest := sha256.Sum256(raw)
	if len(raw) > 4096 || hex.EncodeToString(digest[:]) != pin || json.Unmarshal(raw, &q) != nil ||
		!hex64.MatchString(q.Target) || !hex64.MatchString(q.Capture) || !hex64.MatchString(q.Initrd) || !hex64.MatchString(receipt) ||
		q.Receipt != receipt || !hex64.MatchString(q.Review) || q.Review != release.Review || release.Version != 1 || release.Qualified {
		return zero, errQualificationReview
	}
	// android_qualification_review.py uses sorted keys, default separators
	// and one LF. Require the exact scope, explicit false and no other fields.
	want := fmt.Sprintf(`{"applicable": false, "capture_sha256": %q, "initrd_sha256": %q, "receipt_sha256": %q, "review_sha256": %q, "scope": "offline-android-qualification-comparison", "target_sha256": %q}`+"\n",
		q.Capture, q.Initrd, q.Receipt, q.Review, q.Target)
	if string(raw) != want {
		return zero, errQualificationReview
	}
	return q, nil
}
