package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/resiliencedrill"
)

func TestCatalogTemplateAndValidate(t *testing.T) {
	var out bytes.Buffer
	if e := run([]string{"catalog"}, nil, &out); e != nil {
		t.Fatal(e)
	}
	var drills []resiliencedrill.Drill
	if json.Unmarshal(out.Bytes(), &drills) != nil || len(drills) != len(resiliencedrill.Catalog()) {
		t.Fatal("catalog output")
	}
	out.Reset()
	if e := run([]string{"template", "m7-node-drain"}, nil, &out); e != nil {
		t.Fatal(e)
	}
	template := out.String()
	if e := run([]string{"validate", "-"}, strings.NewReader(template), &bytes.Buffer{}); e == nil {
		t.Fatal("unfilled template validated")
	}
	for _, args := range [][]string{{}, {"template", "nope"}, {"validate"}, {"inject"}} {
		if run(args, strings.NewReader(""), &bytes.Buffer{}) == nil {
			t.Fatal("accepted", args)
		}
	}
}
