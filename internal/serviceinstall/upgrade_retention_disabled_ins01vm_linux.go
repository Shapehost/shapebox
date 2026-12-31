//go:build linux && integration && ins01vm && (!ins01cycle || !ins01writer)

package serviceinstall

// INS01WriterEnabled reports whether the disposable VM test was built
// with the separate retained-intent rehearsal.
const INS01WriterEnabled = false

func newINS01Retention() ins01Retention { return nil }
