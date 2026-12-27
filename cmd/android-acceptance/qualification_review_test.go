package main

import (
	"strings"
	"testing"
)

func TestQualificationReview(t *testing.T) {
	r := releaseReadback{Version: 1, Review: sum([]byte("service review"))}
	capture, initrd, receipt := sum([]byte("capture")), sum([]byte("initrd")), sum([]byte("receipt"))
	target := sum([]byte("target"))
	doc := `{"applicable": false, "capture_sha256": "` + capture + `", "initrd_sha256": "` + initrd +
		`", "receipt_sha256": "` + receipt + `", "review_sha256": "` + r.Review +
		`", "scope": "offline-android-qualification-comparison", "target_sha256": "` + target + `"}` + "\n"
	raw := []byte(doc)
	got, err := verifyQualificationReview(raw, sum(raw), receipt, r)
	if err != nil || got != (qualificationReview{Capture: capture, Initrd: initrd, Receipt: receipt, Review: r.Review, Target: target}) {
		t.Fatal(got, err)
	}
	if _, err := verifyQualificationReview(raw, sum(nil), receipt, r); err != errQualificationReview {
		t.Fatal("wrong comparison digest accepted")
	}
	if _, err := verifyQualificationReview(raw, sum(raw), capture, r); err != errQualificationReview {
		t.Fatal("wrong receipt accepted")
	}
	// Re-pin each mutation so the hash check cannot mask a scope mismatch.
	for name, changed := range map[string]string{
		"target":         strings.Replace(doc, target, "invalid", 1),
		"missing_target": strings.Replace(doc, `, "target_sha256": "`+target+`"`, "", 1),
		"scope":          strings.Replace(doc, "offline-android-qualification-comparison", "other", 1),
		"applicable":     strings.Replace(doc, "false", "true", 1),
		"absent":         strings.Replace(doc, `"applicable": false, `, "", 1),
		"null":           strings.Replace(doc, "false", "null", 1),
		"duplicate":      strings.Replace(doc, "{", `{"applicable": true, `, 1),
		"extra":          strings.Replace(doc, "{", `{"other": false, `, 1),
		"alias":          strings.Replace(doc, "receipt_sha256", "Receipt_sha256", 1),
		"review":         strings.Replace(doc, r.Review, initrd, 1),
		"receipt":        strings.Replace(doc, receipt, capture, 1),
		"capture":        strings.Replace(doc, capture, capture[:63], 1),
		"initrd":         strings.Replace(doc, initrd, "invalid", 1),
		"no_lf":          strings.TrimSuffix(doc, "\n"),
		"trailing":       doc + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte(changed)
			if _, err := verifyQualificationReview(body, sum(body), receipt, r); err != errQualificationReview {
				t.Fatal("invalid qualification accepted")
			}
		})
	}
}
