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

func readFloorTerminal(*os.File) ([]byte, bool) { return nil, false }
