package core

// Timings describe one attempt, in seconds. Tool and slot wait durations are
// sums across concurrent children, not additive components of wall-clock time.
type Timings struct {
	DependencyWaitSeconds float64 `json:"dependency_wait_seconds"`
	QueueWaitSeconds      float64 `json:"queue_wait_seconds"`
	ScanSeconds           float64 `json:"scan_seconds"`
	ToolSeconds           float64 `json:"tool_seconds"`
	SlotWaitSeconds       float64 `json:"slot_wait_seconds"`
	IngestPrepareSeconds  float64 `json:"ingest_prepare_seconds"`
	IngestLockWaitSeconds float64 `json:"ingest_lock_wait_seconds"`
	IngestSeconds         float64 `json:"ingest_seconds"`
}
