//go:build !linux || !integration || !ins01vm || !ins01cycle || !ins01eligible || !ins01launch || !ins01interrupt || !ins01crash || ins01rollback || ins01fleet

package machines

import "testing"

func TestRollbackRejectsCrashTarget(t *testing.T) {
	if ins01CrashTarget("edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092",
		"1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9") {
		t.Fatal("enabled swapped rollback outside the crash rehearsal")
	}
}
