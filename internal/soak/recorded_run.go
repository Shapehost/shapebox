package soak

// CheckRecordedRun applies the report's recorded_run check to decoded
// samples and events. Callers verify the recording manifest separately.
// Other report checks, including load tolerances, do not affect this result.
func (info RunInfo) CheckRecordedRun(samples []Sample, events []Event) Check {
	var rep Report
	return rep.recordedRunCheck(info, samples, events)
}
