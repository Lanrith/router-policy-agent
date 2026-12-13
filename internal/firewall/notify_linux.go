package firewall

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Renew the unit's 200 second startup budget only while the sealed helper
// is polling for time. Leave room for the bounded binding check on recovery.
func notifyWaitingForClock(ctx context.Context) error {
	return notifySupervisor(ctx, "STATUS=Waiting for synchronized kernel time. Policy grants are disabled.\nEXTEND_TIMEOUT_USEC=200000000\n")
}

func notifyCheckingBindings(ctx context.Context) error {
	return notifySupervisor(ctx, "STATUS=Checking fresh policy bindings.\n")
}

func notifyReady(ctx context.Context) error {
	return notifySupervisor(ctx, "READY=1\nSTATUS=Policy helper ready.\n")
}

// systemd authenticates the sender PID. Only fixed status messages are sent.
func notifySupervisor(ctx context.Context, message string) (result error) {
	if ctx == nil {
		return errors.New("firewall: missing readiness context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	filesystem := filepath.IsAbs(path) && filepath.Clean(path) == path
	abstract := strings.HasPrefix(path, "@") && len(path) > 1
	if (!filesystem && !abstract) || len(path) > 107 || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("firewall: invalid supervisor notification address")
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(bounded, "unixgram", path)
	if err != nil {
		return errors.New("firewall: supervisor notification unavailable")
	}
	defer func() { result = errors.Join(result, connection.Close()) }()
	deadline, _ := bounded.Deadline() // WithTimeout above always supplies a deadline.
	if err := connection.SetWriteDeadline(deadline); err != nil {
		return err
	}
	written, err := connection.Write([]byte(message))
	if err != nil || written != len(message) {
		return errors.New("firewall: supervisor notification failed")
	}
	return nil
}
