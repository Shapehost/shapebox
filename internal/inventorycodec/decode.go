// Package inventorycodec decodes protected reboot inventory inputs. Callers
// check the original file bytes against their pins before decoding. Version
// and binding decisions belong to the inventory reader, including v3 refusals.
package inventorycodec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const MaxRequestBytes = 4 << 20

// DecodeRequest applies the teardown request size limit.
func DecodeRequest(raw []byte) (hostruntime.RecoveryInventoryRequest, error) {
	return decode[hostruntime.RecoveryInventoryRequest](raw, MaxRequestBytes)
}

// DecodeTeardownProfile checks the pinned smoke profile before the private
// comparison constructs a request. Apply the planner's configuration size
// limit and the same exact field names as the nested FleetProfile.
func DecodeTeardownProfile(raw []byte, limit int) (hostruntime.Profile, error) {
	return decode[hostruntime.Profile](raw, limit)
}

// DecodeDiagnosticRequest preserves the diagnostic's larger reboot contract limit.
func DecodeDiagnosticRequest(raw []byte) (hostruntime.RecoveryInventoryRequest, error) {
	return decode[hostruntime.RecoveryInventoryRequest](raw, hostruntime.MaxRebootContractBytes)
}

// DecodeObservation reads the diagnostic's separate current-generation input.
func DecodeObservation(raw []byte) (hostruntime.GenerationObservation, error) {
	return decode[hostruntime.GenerationObservation](raw, hostruntime.MaxRebootContractBytes)
}

var errInvalid = errors.New("invalid inventory input")

func decode[T any](raw []byte, limit int) (T, error) {
	var zero, out T
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return zero, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !value(d, reflect.TypeFor[T](), 0) {
		return zero, errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return zero, errInvalid
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil {
		return zero, errInvalid
	}
	return out, nil
}

// encoding/json accepts case aliases (including Unicode simple folds) and
// merges repeated fields. Match decoded names exactly against the wire tags
// before decoding. Both contracts use named fields, pointers and slices.
func value(d *json.Decoder, typ reflect.Type, depth int) bool {
	if depth > 64 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch tok {
	case json.Delim('{'):
		if typ.Kind() != reflect.Struct {
			return false
		}
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			field := fieldType(typ, name)
			if field == nil || !value(d, field, depth+1) {
				return false
			}
		}
	case json.Delim('['):
		if typ.Kind() != reflect.Slice {
			return false
		}
		for d.More() {
			if !value(d, typ.Elem(), depth+1) {
				return false
			}
		}
	default:
		return depth != 0 // require a top-level object, including for null
	}
	_, err = d.Token()
	return err == nil
}

func fieldType(typ reflect.Type, name string) reflect.Type {
	for field := range typ.Fields() {
		if !field.IsExported() {
			continue
		}
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if tag == "" {
			tag = field.Name
		}
		if tag != "-" && tag == name {
			return field.Type
		}
	}
	return nil
}
