//go:build !linux

package nodeclient

import (
	"context"
	"os"
)

// Installed service startup requires the Linux descriptor checks.
func OpenService(Config) (*Client, bool, error) { return nil, false, errJournalRequiresLinux }

type terminalSource struct{}

func (*Client) addTerminalReport(context.Context, string, int64, map[string]any) {}

type restartSource struct{}

func (*Client) addRestartObservation(context.Context, string, int64, string, map[string]any) {}

func (*Client) restartIntact(context.Context, string, int64, string) bool { return false }

func readFloorTerminal(*os.File) ([]byte, bool) { return nil, false }
