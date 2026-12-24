package main

import (
	"encoding/hex"
	"errors"
	"path"
	"strconv"
	"strings"
)

var errPreviewOperator = errors.New("customer preview operator request refused")

type previewOperatorOptions struct {
	review string
	pin    [32]byte
	floor  int64
}

// Only the three explicit flag/value pairs are accepted. No defaults,
// positionals, aliases or environment lookups can select operator inputs.
func parsePreviewOperator(args []string) (previewOperatorOptions, error) {
	var zero, opts previewOperatorOptions
	if len(args) != 7 || args[0] != "answer" {
		return zero, errPreviewOperator
	}
	var floorSet bool
	for i := 1; i < len(args); i += 2 {
		value := args[i+1]
		switch args[i] {
		case "--review":
			if opts.review != "" || !path.IsAbs(value) || path.Clean(value) != value || value == "/" || strings.ContainsRune(value, 0) {
				return zero, errPreviewOperator
			}
			opts.review = value
		case "--review-sha256":
			if opts.pin != [32]byte{} || len(value) != 64 {
				return zero, errPreviewOperator
			}
			if _, err := hex.Decode(opts.pin[:], []byte(value)); err != nil || opts.pin == [32]byte{} || hex.EncodeToString(opts.pin[:]) != value {
				return zero, errPreviewOperator
			}
		case "--minimum-invalid-through":
			n, err := strconv.ParseUint(value, 10, 53)
			if floorSet || err != nil || strconv.FormatUint(n, 10) != value {
				return zero, errPreviewOperator
			}
			opts.floor, floorSet = int64(n), true
		default:
			return zero, errPreviewOperator
		}
	}
	return opts, nil
}
