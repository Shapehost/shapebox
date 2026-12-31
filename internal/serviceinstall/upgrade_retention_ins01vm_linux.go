//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
)

// Only the separately built and approved disposable writer supplies a
// retention. Every other path still requires the original, empty tree.
type ins01Retention interface {
	open(context.Context, string, string) (writerJournalChannels, *os.File, upgradeJournalStamp, error)
	watch(runningUpgradeUnits, func() bool) bool
	observe(context.Context, Plan, string) (runningUpgradeUnits, error)
	input(context.Context, ins01VMFirst, upgradeReleaseArchive, bool) error
	staged() bool
	sourceAfter(context.Context, *os.File, *os.File, writerIntentFiles) bool
	prepare(context.Context) context.Context
	publish(context.Context, *writerJournalClaim, writerJournalSource, ed25519.PrivateKey) string
	inspect(context.Context, writerIntentInspection, writerIntentRequest, upgradeLaunchScope) error
	close(bool) error
	guard(*os.File) error
	changed(upgradeJournalStamp, *upgradeJournalSnapshot) bool
	final(*os.File) error
}

// Only the separately selected stop fixture has a binding. Receipt,
// installation and worker scopes otherwise keep the original live checks.
type ins01VMStop interface {
	matches(context.Context, INS01VMReceipt) bool
	originalRead(context.Context) ([]string, error)
	installation(context.Context, ins01VMFirst, upgradeInitialInstall, upgradeReleaseArchive, ins01VMCheck, func() bool) string
	cycle(context.Context, ins01VMFirst, uint64, func() string) (context.Context, func() string)
	echo(context.Context, ins01VMFirst, func() string) func() string
	mount(ins01VMFirst, upgradeJournalStamp) (uint64, bool)
	adopted() bool
	heldAfterStop(context.Context, *writerJournalClaim) bool
	protected(context.Context) error
	snapshot(context.Context) (upgradeGenesisObservation, error)
}

type ins01StopBindingKey struct{}

func reviewedINS01Stop(ctx context.Context) ins01VMStop {
	v, _ := ctx.Value(ins01StopBindingKey{}).(ins01VMStop)
	return v
}

type ins01RetentionKey struct{}

func reviewedINS01Retention(ctx context.Context) ins01Retention {
	r, _ := ctx.Value(ins01RetentionKey{}).(ins01Retention)
	return r
}

func checkINS01Ending(ctx context.Context, data *os.File) error {
	if r := reviewedINS01Retention(ctx); r != nil {
		return r.final(data)
	}
	return requireNoUpgradeJournal(data)
}
