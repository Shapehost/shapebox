package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPreviewOperatorFlags(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	const file = "/etc/shapebox/customer-review"
	for text, floor := range map[string]int64{"0": 0, "4": 4, "9007199254740991": 1<<53 - 1} {
		opts, err := parsePreviewOperator([]string{"answer", "--minimum-invalid-through", text, "--review-sha256", pin, "--review", file})
		if err != nil || opts.review != file || !bytes.Equal(opts.pin[:], bytes.Repeat([]byte{0xab}, 32)) || opts.floor != floor {
			t.Fatalf("valid inputs refused for floor %s: %v", text, err)
		}
	}
	base := []string{"answer", "--review", file, "--review-sha256", pin, "--minimum-invalid-through", "0"}
	refuse := func(args []string) {
		t.Helper()
		if opts, err := parsePreviewOperator(args); err != errPreviewOperator || opts != (previewOperatorOptions{}) {
			t.Fatal("invalid options accepted or exposed")
		}
		var out bytes.Buffer
		if err := run(append([]string{"preview-operator"}, args...), &out); err != errPreviewOperator || out.Len() != 0 {
			t.Fatal("invalid operator request was not refused silently")
		}
	}
	for i := 0; i < len(base); i++ {
		refuse(base[:i])
	}
	refuse(append(base, "extra"))
	for i, values := range map[int][]string{
		0: {"serve", ""},
		1: {"-review", "--config", "--review-sha256"},
		2: {"", "relative", "/", "/tmp/../review", "/a//b", "/a/", "/a\x00b"},
		3: {"--review", "--minimum-invalid-through"},
		4: {"", strings.ToUpper(pin), pin[:63], pin + "0", strings.Repeat("0", 64), strings.Repeat("g", 64)},
		5: {"--minimum-invalid-through=0", "--review", "--review-sha256"},
		6: {"", "00", "01", "-1", "+0", "1.0", " 1", "9007199254740992", "18446744073709551616"},
	} {
		for _, value := range values {
			args := append([]string(nil), base...)
			args[i] = value
			refuse(args)
		}
	}
	refuse([]string{"answer", "--minimum-invalid-through", "0", "--minimum-invalid-through", "0", "--review", file})
	refuse([]string{"answer", "--review-sha256", pin, "--review-sha256", pin, "--review", file})
}
