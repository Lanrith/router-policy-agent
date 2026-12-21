package wan

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/lanrith/router-policy-agent/internal/hostfs"
	"golang.org/x/sys/unix"
)

// Read pins the root-owned monitor directory and checks a single publication.
// The clock sample precedes CLOCK_BOOTTIME so the derived deadline can only
// shorten the lease. /run is rebuilt on boot.
func Read(ctx context.Context) (*State, error) {
	root, err := hostfs.OpenDirectory(ctx, hostfs.DirectoryOptions{Path: "/run/lanrith-wan", OwnerUID: 0})
	if err != nil {
		return nil, err
	}
	file, err := hostfs.OpenReadOnlyRegular(ctx, root, hostfs.FileOptions{Name: "state.json", OwnerUID: 0, MaximumSize: limit})
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	if err := errors.Join(readErr, file.Close(), root.Close(), ctx.Err()); err != nil {
		return nil, err
	}
	var ts unix.Timespec
	sampled := time.Now()
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return nil, err
	}
	return Decode(data, ts.Nano()/1000, sampled)
}
