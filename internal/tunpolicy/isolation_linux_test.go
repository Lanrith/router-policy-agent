//go:build integration && linux

package tunpolicy

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/lanrith/router-policy-agent/internal/state"
)

// Use a disposable network namespace with the production connlabel mapping.
// Exercise the real binary: a successful exit cannot prove which flows survived.
func TestConntrackOwnershipIsolation(t *testing.T) {
	if os.Getenv("LANRITH_TUN_ISOLATION_TEST") != "isolated" {
		t.Skip("requires an isolated offline root namespace")
	}
	interfaces, err := net.Interfaces()
	if os.Geteuid() != 0 || err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("requires an empty isolated namespace")
	}
	e, err := OpenExecutor(t.Context(), "/usr/sbin/nft", "/usr/sbin/conntrack")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, diagnostic, err := run(t.Context(), e.nft, "table inet isolation { chain label { type filter hook forward priority -1; ct label set ct label | 127; }; }\n", "-f", "-"); err != nil {
		t.Fatal(err, diagnostic)
	}
	for _, family := range []struct{ name, prefix string }{{"ipv4", "198.18.0."}, {"ipv6", "fd42::"}} {
		t.Run(family.name, func(t *testing.T) {
			ct := func(args ...string) string {
				t.Helper()
				out, diagnostic, err := run(t.Context(), e.conntrack, "", args...)
				if err != nil {
					t.Fatal(err, diagnostic)
				}
				return out
			}

			peer := family.prefix + "10"
			seed := func(id, mark, dest, zone string, labelled bool) {
				t.Helper()
				source := family.prefix + id
				ct("-I", "-p", "tcp", "--state", "ESTABLISHED", "--orig-src", source, "--orig-dst", dest,
					"--sport", "23456", "--dport", "6638", "-t", "120", "--mark", mark, "--zone", zone)
				if labelled {
					ct("-U", "-f", family.name, "--orig-src", source, "--label-add", "lanrith-identity")
				}
			}
			assertFlows := func(want string) {
				t.Helper()
				out := ct("-L", "-f", family.name)
				for _, id := range strings.Split("12345678", "") {
					if strings.Contains(out, "src="+family.prefix+id+" ") != strings.Contains(want, id) {
						t.Fatalf("expected surviving sources %s, got %s", want, out)
					}
				}
			}
			seed("1", "0x4c520001", peer, "0", false)
			seed("2", "0x4c520003", peer, "0", false)
			seed("3", "0", peer, "0", false)
			seed("4", "0x4c520003", peer, "0", true)
			seed("5", "0x4c520001", family.prefix+"11", "0", true)
			seed("6", "0x4c520002", family.prefix+"11", "0", false)
			seed("7", "0x4c520002", peer, "5", false)
			seed("8", "0x4c520002", peer, "0", false)
			assertFlows("12345678")

			if err := e.Retire(t.Context(), []netip.Addr{netip.MustParseAddr(peer)}); err != nil {
				t.Fatal(err)
			}
			assertFlows("123567")
			if err := e.Invalidate(t.Context(), IdentityConnections); err != nil {
				t.Fatal(err)
			}
			assertFlows("12367")
			backend, _, _, _, _ := setup(t)
			backend.options.Invalidate = e.Invalidate
			for range 2 {
				seed("5", "0x4c520001", family.prefix+"11", "0", true)
				if err := backend.Close(t.Context(), state.EmptyClassification()); err != nil {
					t.Fatal(err)
				}
				assertFlows("1237")

				seed("6", "0x4c520002", family.prefix+"11", "0", false)
				seed("5", "0x4c520001", family.prefix+"11", "0", true)
				if err := backend.ClearConfiguration(t.Context()); err != nil {
					t.Fatal(err)
				}
				assertFlows("1237")
			}
		})
	}
}
