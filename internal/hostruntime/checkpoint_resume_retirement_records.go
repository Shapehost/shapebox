package hostruntime

type resumeRetirementObject struct {
	NodeDevice uint64 `json:"node_device,omitempty"`
	Name       string `json:"name"`
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	Mode       uint32 `json:"mode"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	Bytes      int64  `json:"bytes"`
	MtimeNS    int64  `json:"mtime_ns"`
	CtimeNS    int64  `json:"ctime_ns"`
	SHA256     string `json:"sha256,omitempty"`
}
type resumeRetirementPlan struct {
	Version         int                               `json:"version"`
	Command         CheckpointResumeRetirementCommand `json:"command"`
	Objects         []resumeRetirementObject          `json:"objects"`
	RetainedDiskMiB int64                             `json:"retained_disk_mib"`
}
