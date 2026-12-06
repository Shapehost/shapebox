package nodeclient

import "errors"

// Refusals of the node agent's private journal readers (SEC-65). Each is a
// package sentinel with the message the reader always returned, so a caller
// or test can tell a refused record from an I/O failure.
var (
	errUnsafeStateDirectory         = errors.New("state directory must be private and owned")
	errUnsafeCommandInbox           = errors.New("unsafe command inbox")
	errUnsafeCommandRecord          = errors.New("unsafe command record")
	errCommandRecordBound           = errors.New("command record exceeds bound")
	errUnsafeFileRecord             = errors.New("unsafe file inbox record")
	errFileRecordSize               = errors.New("invalid file inbox size")
	errUnsafeExecRecord             = errors.New("unsafe exec inbox record")
	errExecRecordSize               = errors.New("invalid exec inbox size")
	errUnsafeQualificationRecord    = errors.New("unsafe qualification history record")
	errUnsafeQualificationDirectory = errors.New("unsafe qualification history directory")
)
