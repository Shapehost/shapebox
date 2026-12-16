package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/androidacceptance"
)

func reviewClock(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("review-clock", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	digest := flags.String("report-sha256", "", "")
	run := flags.String("run", "", "")
	machine := flags.String("machine", "", "")
	owner := flags.String("owner", "", "")
	count := flags.String("cycles", "", "")
	seconds := flags.String("dwell-seconds", "", "")
	millis := flags.String("tolerance-ms", "", "")
	invalid := errors.New("review-clock requires report-sha256, run, machine, owner, cycles, dwell-seconds and tolerance-ms")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !hex64.MatchString(*digest) {
		return invalid
	}
	decimal := regexp.MustCompile(`^(0|[1-9][0-9]{0,12})$`)
	if !decimal.MatchString(*count) || !decimal.MatchString(*seconds) || !decimal.MatchString(*millis) {
		return invalid
	}
	cycles, _ := strconv.ParseInt(*count, 10, 64)
	dwell, _ := strconv.ParseInt(*seconds, 10, 64)
	tolerance, _ := strconv.ParseInt(*millis, 10, 64)
	if cycles < 1 || cycles > maxCycles || dwell > math.MaxInt64/int64(time.Second) || tolerance > math.MaxInt64/int64(time.Millisecond) {
		return invalid
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(stdin, limit+1))
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) > limit || hex.EncodeToString(sum[:]) != *digest ||
		!androidacceptance.ReviewClock(raw, *run, *machine, *owner, int(cycles), time.Duration(dwell)*time.Second, time.Duration(tolerance)*time.Millisecond) {
		return errors.New("clock review refused: check original report bytes, pins and cycle evidence")
	}
	_, err = fmt.Fprintf(stdout, "clock and dwell consistent: cycles=%d m0_10_count_met=%t installed_acceptance=false\n", cycles, cycles >= 100)
	return err
}
