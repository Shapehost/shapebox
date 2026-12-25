package main

import (
	"io"
	"regexp"
	"strconv"
	"strings"
)

// These are systemctl show properties. They can include manager defaults.
type unitSummary struct {
	Section    string         `json:"section"`
	Properties map[string]any `json:"reported_properties"`
}

var (
	namespace = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,62}$`)
	subsecond = regexp.MustCompile(`^(0|[1-9][0-9]{0,14})(ms|us|µs)$`)
)

func unitProperty(key, value string) (any, error) {
	switch key {
	case "Id":
		switch value {
		case "shapebox-control-plane.service", "shapebox-control-plane-backup.service",
			"shapebox-helper.service", "shapebox-network.service", "shapebox-node.service":
			return value, nil
		}
	case "LoadState":
		if value == "loaded" {
			return value, nil
		}
	case "StandardOutput", "StandardError":
		// Keep inherit as reported. The effective descriptor depends on
		// the service's other streams. Never accept a path or FD name.
		switch value {
		case "inherit", "null", "tty", "journal", "journal+console", "kmsg", "kmsg+console", "socket", "named-fd", "file", "append", "truncate":
			return value, nil
		}
	case "LogNamespace":
		if value == "" {
			return "default", nil
		}
		if namespace.MatchString(value) {
			return "named", nil
		}
	case "LogRateLimitIntervalUSec":
		if value == "infinity" || period.MatchString(value) || subsecond.MatchString(value) {
			return value, nil
		}
	case "LogRateLimitBurst":
		if n, err := strconv.ParseUint(value, 10, 32); err == nil && strconv.FormatUint(n, 10) == value {
			return n, nil
		}
	}
	return nil, invalid
}

func inspectUnit(input io.Reader) (unitSummary, error) {
	lines, err := readExport(input)
	// Exactly one of each selected property, in manager-defined order.
	if err != nil || len(lines) != 7 {
		return unitSummary{}, invalid
	}
	properties := make(map[string]any)
	for _, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		if _, seen := properties[key]; seen || !ok {
			return unitSummary{}, invalid
		}
		v, err := unitProperty(key, value)
		if err != nil {
			return unitSummary{}, invalid
		}
		properties[key] = v
	}
	return unitSummary{Section: "Unit", Properties: properties}, nil
}
