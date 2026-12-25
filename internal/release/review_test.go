package release

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReviewedRelease(t *testing.T) {
	f, dir := stagedMetadata(t, nil)
	want := faultWant
	want.ExpectedSourceCommit = f.m.SourceCommit
	want.ExpectedArchiveSHA256 = f.m.Archive.SHA256
	ctx := t.Context()
	m, c, d, err := VerifyWithDigests(ctx, f.mp, f.sp, f.ap, f.pub, faultWant)
	if err != nil {
		t.Fatal(err)
	}
	got, compat, digests, err := VerifyWithDigests(ctx, f.mp, f.sp, f.ap, f.pub, want)
	if err != nil || !reflect.DeepEqual(got, m) || !reflect.DeepEqual(compat, c) || digests != d {
		t.Fatal("review changed verification evidence", err)
	}
	dest := filepath.Join(protectedTestParent(t), "release")
	extracted, err := Extract(ctx, f.mp, f.sp, f.ap, f.pub, want, dest)
	if err != nil || !reflect.DeepEqual(extracted, m) {
		t.Fatal("reviewed extraction", err)
	}
	if err := os.Remove(f.ap); err != nil {
		t.Fatal(err)
	}
	original, err := VerifyMetadata(ctx, f.mp, f.sp, dir, f.pub, faultWant)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := VerifyMetadata(ctx, f.mp, f.sp, dir, f.pub, want)
	if err != nil || receipt.ArchiveVerified || !reflect.DeepEqual(receipt, original) {
		t.Fatal("review changed metadata evidence", err)
	}
}

func TestReviewedReleaseRejectsAnotherSignedBuild(t *testing.T) {
	reviewed, _ := stagedMetadata(t, nil)
	want := faultWant
	want.ExpectedSourceCommit = reviewed.m.SourceCommit
	want.ExpectedArchiveSHA256 = reviewed.m.Archive.SHA256
	for _, name := range []string{"commit", "archive"} {
		t.Run(name, func(t *testing.T) {
			var extra map[string][]byte
			if name == "archive" {
				extra = map[string][]byte{CompatPath: []byte(compatGolden)}
			}
			f, dir := stagedMetadata(t, extra)
			f.pub, f.key, f.m.KeyID = reviewed.pub, reviewed.key, reviewed.m.KeyID
			if name == "commit" {
				f.m.SourceCommit = strings.Repeat("b", 40)
			}
			f.sign(t)
			if (f.m.SourceCommit != want.ExpectedSourceCommit) != (name == "commit") ||
				(f.m.Archive.SHA256 != want.ExpectedArchiveSHA256) != (name == "archive") {
				t.Fatal("fixture must change only the selected pin")
			}
			if err := f.verify(); err != nil {
				t.Fatal("alternate build failed ordinary verification", err)
			}
			ctx := t.Context()
			if _, err := VerifyMetadata(ctx, f.mp, f.sp, dir, f.pub, faultWant); err != nil {
				t.Fatal("invalid alternate metadata", err)
			}
			m, c, d, err := VerifyWithDigests(ctx, f.mp, f.sp, f.ap, f.pub, want)
			if err != ErrInvalid || !reflect.DeepEqual(m, Manifest{}) || c != nil || d != (Digests{}) {
				t.Fatal("unexpected candidate verification evidence", err)
			}
			rejectMetadata(t, ctx, f, dir, want, ErrInvalid)
			parent := protectedTestParent(t)
			setFault(t, func(op, _ string) error {
				t.Fatal("review mismatch reached extraction", op)
				return ErrInvalid
			})
			m, c, err = ExtractWithCompat(ctx, f.mp, f.sp, f.ap, f.pub, want, filepath.Join(parent, "release"))
			if err != ErrInvalid || !reflect.DeepEqual(m, Manifest{}) || c != nil {
				t.Fatal("unexpected candidate extraction evidence", err)
			}
			assertNothingPublished(t, parent)
		})
	}
}

func TestReviewedReleaseRequiresBothPins(t *testing.T) {
	f, dir := stagedMetadata(t, nil)
	want := faultWant
	want.ExpectedSourceCommit = f.m.SourceCommit
	want.ExpectedArchiveSHA256 = f.m.Archive.SHA256
	for _, pin := range []*string{&want.ExpectedSourceCommit, &want.ExpectedArchiveSHA256} {
		original := *pin
		for _, invalid := range []string{"", original[1:], strings.ToUpper(original), original + "0"} {
			*pin = invalid
			rejectMetadata(t, t.Context(), f, dir, want, ErrInvalid)
		}
		*pin = original
	}
	// Even a valid signature over matching placeholders cannot authorize them.
	for _, commit := range []bool{true, false} {
		other := f
		if commit {
			other.m.SourceCommit = strings.Repeat("0", 40)
		} else {
			other.m.Archive.SHA256 = strings.Repeat("0", 64)
		}
		other.sign(t)
		want.ExpectedSourceCommit = other.m.SourceCommit
		want.ExpectedArchiveSHA256 = other.m.Archive.SHA256
		rejectMetadata(t, t.Context(), other, dir, want, ErrInvalid)
	}
}
