// Package androidtext implements the fixed, pinned managed IME transport.
package androidtext

import (
	"bytes"
	"encoding/binary"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

const Package = "com.agentscloud.textime"
const Component = Package + "/.TextIME"
const HostAPK = "/usr/local/share/agents-cloud/android-text-ime.apk"
const ContainerAPK = "/data/agents-cloud-managed/text-ime.apk"
const MaxTextBytes = 4096

// Exact reviewed offline artifact. No signing secret is stored in source.
const APKHash = "c2b9ade73ba122ad427d5f6d8daa78a1b0f71f3af9707590de651e9b2fd00cd1"

// ErrNoEditor requires the pinned helper's pre-commit reply for this operation.
var ErrNoEditor = errors.New("Android text requires a focused editor")
var ErrUnconfirmed = errors.New("Android text unconfirmed")
var identifier = regexp.MustCompile(`^[0-9a-f]{32}$`)
var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidText(text string) bool {
	return len(text) > 0 && len(text) <= MaxTextBytes && utf8.ValidString(text) && !strings.ContainsRune(text, 0)
}
func Frame(operation, text string) ([]byte, error) {
	if !identifier.MatchString(operation) || !ValidText(text) {
		return nil, ErrUnconfirmed
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(0x41435431))
	b.WriteString(operation)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(text)))
	b.WriteString(text)
	return b.Bytes(), nil
}
