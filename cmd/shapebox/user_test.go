package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestUserCLIRejectsPasswordArgumentsWithoutEcho(t *testing.T) {
	var out bytes.Buffer
	e := userCommandInput([]string{"login", "--password", "super-secret"}, strings.NewReader(""), &out)
	if e == nil || strings.Contains(e.Error(), "super-secret") || strings.Contains(out.String(), "super-secret") {
		t.Fatal("password argument accepted or exposed")
	}
}
func TestUserCLIRequiresRedirectedPasswordFlag(t *testing.T) {
	var out bytes.Buffer
	if e := userCommandInput([]string{"login", "--email", "a@example.test"}, strings.NewReader("secret"), &out); e == nil {
		t.Fatal("password input not explicit")
	}
}
func TestUserCLIRejectsUnboundedWatch(t *testing.T) {
	var out bytes.Buffer
	if e := userCommandInput([]string{"watch", "--timeout", "0"}, strings.NewReader(""), &out); e == nil {
		t.Fatal("unbounded watch accepted")
	}
}

func TestPasswordPipeReadRespectsDeadline(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := readPassword(ctx, reader); e == nil {
		t.Fatal("blocked password input ignored deadline")
	}
}
