package m5purge

// Identity is the host the purge runs on.
type Identity struct {
	Hostname    string `json:"hostname"`
	ProductUUID string `json:"product_uuid"`
	BootID      string `json:"boot_id"`
}

// Env binds the purge to one teardown, a filesystem root and host adapters.
// Production is Root "/" with root ownership; tests use a temporary root.
type Env struct {
	// Teardown is the bound r4 teardown (Lookup).
	Teardown *Teardown
	Root     string
	RootUID  uint32
	RootGID  uint32
	// Identity reads the host name, SMBIOS product UUID and boot ID.
	Identity func() (Identity, error)
	// FSType returns statfs f_type for a path.
	FSType func(path string) (int64, error)
	// Mounts lists every mount point (real paths).
	Mounts func() ([]string, error)
	// Holders lists processes holding the inode open (fd or mapping).
	Holders func(dev, ino uint64) ([]int, error)
	// Fault simulates interruption at named points in tests; nil in production.
	Fault func(point string) error
}

func (e *Env) fault(point string) error {
	if e.Fault != nil {
		return e.Fault(point)
	}
	return nil
}
