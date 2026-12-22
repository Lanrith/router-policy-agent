package tunpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lanrith/router-policy-agent/internal/hostfs"
	"github.com/lanrith/router-policy-agent/internal/wan"
)

// Executor owns checked executable descriptors for fixed nft and conntrack
// operations. The service must join publishers before closing these resources.
type Executor struct {
	nft, conntrack *os.File
	live           map[string]string
}

// OpenExecutor pins root-owned ELF binaries without executing or changing state.
func OpenExecutor(ctx context.Context, nft, conntrack string) (*Executor, error) {
	return OpenWANExecutor(ctx, nft, conntrack, nil)
}

// OpenWANExecutor takes the mutable object names from the pinned model only.
func OpenWANExecutor(ctx context.Context, nft, conntrack string, contract *wan.Contract) (*Executor, error) {
	n, err := openExecutable(ctx, nft)
	if err != nil {
		return nil, err
	}
	c, err := openExecutable(ctx, conntrack)
	if err != nil {
		return nil, errors.Join(err, n.Close())
	}
	return &Executor{nft: n, conntrack: c, live: contract.Objects()}, nil
}

func openExecutable(ctx context.Context, path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("tunpolicy: invalid executable path")
	}
	root, err := hostfs.OpenDirectory(ctx, hostfs.DirectoryOptions{Path: filepath.Dir(path), OwnerUID: 0})
	if err != nil {
		return nil, err
	}
	file, openErr := hostfs.OpenExecutable(ctx, root, filepath.Base(path), 0)
	if err := errors.Join(openErr, root.Close()); err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return nil, err
	}
	return file, nil
}

// Close releases descriptors after the serial publisher has stopped.
func (e *Executor) Close() error { return errors.Join(e.nft.Close(), e.conntrack.Close()) }

// Commit writes one atomically applied set-data batch, never an access program.
func (e *Executor) Commit(ctx context.Context, batch Batch) error {
	if batch.program == "" || len(batch.program) > 16<<20 {
		return errors.New("tunpolicy: missing or oversized data batch")
	}
	_, _, err := run(ctx, e.nft, batch.program, "-f", "-")
	return err
}

var emptyDelete = regexp.MustCompile(`^conntrack v[0-9]+(?:\.[0-9]+)* \(conntrack-tools\): 0 flow entries have been deleted\.\n$`)

// Invalidate withdraws identity-labelled connections and, on policy shutdown,
// directory grants. Owner and transit marks describe forwarding paths shared
// with independent applications. Neither mark proves ownership by the agent.
func (e *Executor) Invalidate(ctx context.Context, scope CleanupScope) error {
	if ctx == nil || (scope != IdentityConnections && scope != PolicyConnections) {
		return errors.New("tunpolicy: invalid cleanup request")
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, family := range []string{"ipv4", "ipv6"} {
		if err := e.deleteOwned(ctx, family, scope, netip.Addr{}); err != nil {
			return err
		}
	}
	return nil
}

// deleteOwned is the only conntrack deletion path. Every operation requires
// an explicit ownership selector in the default zone. Endpoint filters can
// only narrow that scope. conntrack-tools 1.4.8 crashes on batched labels.
func (e *Executor) deleteOwned(ctx context.Context, family string, scope CleanupScope, endpoint netip.Addr) error {
	selectors := [][2]string{{"--label", "lanrith-identity"}}
	if scope == PolicyConnections {
		selectors = append(selectors, [2]string{"--mark", "0x4c520002"})
	}
	fields := []string{""}
	if endpoint.IsValid() {
		fields = []string{"--orig-src", "--orig-dst", "--reply-src", "--reply-dst"}
	}
	for _, selector := range selectors {
		for _, field := range fields {
			args := []string{"-D", "-f", family, "--zone", "0", selector[0], selector[1]}
			if field != "" {
				args = append(args, field, endpoint.String())
			}
			output, diagnostic, err := run(ctx, e.conntrack, "", args...)
			if err == nil {
				continue
			}

			// Empty deletes exit 1. Only the exact zero-result diagnostic is safe.
			var failure *exec.ExitError
			if !errors.As(err, &failure) || failure.ExitCode() != 1 || output != "" ||
				!emptyDelete.MatchString(diagnostic) || ctx.Err() != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if b.Len()+len(data) > 16<<20 {
		return 0, errors.New("tunpolicy: command output exceeds bound")
	}
	return b.Buffer.Write(data)
}

func run(ctx context.Context, executable *os.File, input string, args ...string) (string, string, error) {
	if ctx == nil || executable == nil {
		return "", "", errors.New("tunpolicy: missing command owner")
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, "/proc/self/fd/3", args...) //nolint:gosec // Pinned root-owned ELF; arguments come only from fixed operations and validated addresses.
	command.ExtraFiles = []*os.File{executable}
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	command.Stdin = strings.NewReader(input)
	command.WaitDelay = 250 * time.Millisecond
	var output, diagnostic limitedBuffer
	command.Stdout, command.Stderr = &output, &diagnostic
	err := command.Run()
	if err != nil {
		err = fmt.Errorf("tunpolicy: fixed command failed: %w", err)
	}
	return output.String(), diagnostic.String(), errors.Join(err, bounded.Err())
}

var _ io.Writer = (*limitedBuffer)(nil)

// Inspect compares the current program with the independently built digest.
func (e *Executor) Inspect(ctx context.Context, expected string) error {
	_, err := e.listing(ctx, expected)
	return err
}

func (e *Executor) listing(ctx context.Context, expected string) ([]byte, error) {
	output, _, err := run(ctx, e.nft, "", "-j", "-n", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	actual, err := programDigest([]byte(output), e.live, false)
	if err != nil {
		return nil, err
	}
	if actual != expected {
		return nil, errors.New("tunpolicy: installed program differs from image")
	}
	return []byte(output), ctx.Err()
}

// Observe verifies the pinned program and counts its current delegated tuples
// from the same kernel listing. This read-only count cannot renew permission.
func (e *Executor) Observe(ctx context.Context, expected string) (int, error) {
	output, err := e.listing(ctx, expected)
	if err != nil {
		return 0, err
	}
	var listing struct {
		Objects []struct {
			Set *struct {
				Family, Table, Name string
				Elements            json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(output, &listing); err != nil {
		return 0, err
	}
	count := 0
	for _, object := range listing.Objects {
		set := object.Set
		if set == nil || set.Family != "inet" || set.Table != "lanrith" {
			continue
		}
		switch set.Name {
		case "tp_grants4", "tp_grants6", "tp_echo4", "tp_echo6":
			var elements []json.RawMessage
			if len(set.Elements) != 0 {
				if err := json.Unmarshal(set.Elements, &elements); err != nil {
					return 0, err
				}
			}
			if len(elements) > maximumElements {
				return 0, errors.New("tunpolicy: kernel tuple count exceeds capacity")
			}
			count += len(elements)
		}
	}
	return count, ctx.Err()
}

// Retire narrows cleanup to managed flows involving the changed endpoints.
func (e *Executor) Retire(ctx context.Context, addresses []netip.Addr) error {
	if ctx == nil || len(addresses) == 0 || len(addresses) > 4*maximumElements {
		return errors.New("tunpolicy: invalid retirement scope")
	}
	for _, ip := range addresses {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			return errors.New("tunpolicy: invalid retirement address")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for _, ip := range addresses {
		family := "ipv6"
		if ip.Is4() {
			family = "ipv4"
		}
		if err := e.deleteOwned(ctx, family, PolicyConnections, ip); err != nil {
			return err
		}
	}
	return nil
}
