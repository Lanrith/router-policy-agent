package tunpolicy

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/lanrith/router-policy-agent/internal/policy"
	"github.com/lanrith/router-policy-agent/internal/state"
	"github.com/lanrith/router-policy-agent/internal/wan"
)

func TestEndpointRetirementPreservesUnchangedLeases(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"withdraw IPv6", "changed IPv6 owner", "withdraw IPv4", "stable", "cleanup fails"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			backend, input, compiler, events, _ := setup(t)
			history := state.EmptyClassification()
			if err := backend.Apply(t.Context(), authorize(t, input, compiler), history); err != nil {
				t.Fatal(err)
			}
			before := len(*events)
			oldCount := len(backend.grantPairs)
			if oldCount < 2 {
				t.Fatal("fixture lacks independent permits")
			}
			record := &input.Bindings.Records[0]
			old6, old4 := record.Addresses[1].IP, record.Addresses[0].IP
			switch scenario {
			case "withdraw IPv6", "cleanup fails":
				record.Addresses = record.Addresses[:1]
			case "withdraw IPv4":
				record.Addresses = record.Addresses[1:]
			case "changed IPv6 owner":
				record.Addresses[1].OwnershipID = "new-owner"
			}
			var retired []netip.Addr
			backend.options.Retire = func(_ context.Context, ips []netip.Addr) error {
				*events = append(*events, "RETIRE")
				retired = slices.Clone(ips)
				if scenario == "cleanup fails" {
					return errors.New("synthetic failure")
				}
				return nil
			}
			owned, err := compiler.CompileOwnership(t.Context(), input.Bindings, input.Now, policy.CaptureAge())
			if err != nil {
				t.Fatal(err)
			}
			err = backend.reconcileOwnership(t.Context(), owned, history)
			trace := (*events)[before:]
			if scenario == "cleanup fails" {
				if err == nil || len(trace) != 2 || trace[1] != "RETIRE" {
					t.Fatal("republished after cleanup failed", trace, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "stable" {
				if len(trace) != 1 || len(retired) != 0 || len(backend.grantPairs) != oldCount {
					t.Fatal("unchanged episode revoked")
				}
				return
			}
			if len(trace) != 3 || !strings.Contains(trace[0], "destroy element inet lanrith tp_bound") ||
				strings.Contains(trace[0], "flush set") || trace[1] != "RETIRE" || !strings.Contains(trace[2], "add element inet lanrith tp_bound") {
				t.Fatal("replacement must follow targeted withdrawal and cleanup", trace)
			}
			if len(backend.grantPairs) == 0 || len(backend.grantPairs) >= oldCount || !strings.Contains(trace[0], "destroy element inet lanrith tp_grants") {
				t.Fatal("unrelated grants lost or changed grant retained", trace[0])
			}
			if scenario == "withdraw IPv4" {
				if !slices.Contains(retired, old4) || slices.Contains(retired, old6) || !slices.Contains(retired, netip.MustParseAddr("fd42:1234:5678:fd46::af0:302")) {
					t.Fatal("wrong translation scope", retired)
				}
			} else if !slices.Contains(retired, old6) || slices.Contains(retired, old4) {
				t.Fatal("wrong retirement scope", retired)
			}
		})
	}
}

func TestProgramDigestPinsAllButDeclaredWANElements(t *testing.T) {
	t.Parallel()
	c := &wan.Contract{Delegation: true, Subnets: map[string]uint64{"devices": 0x1022}, Services: map[netip.Addr]uint16{netip.MustParseAddr("fd42:1234:5678:fe02::10"): 16}}
	rows := []string{}
	for _, name := range []string{"wan_nat4", "wan_nat6", "wan_pd_owned", "wan_pd_1022", "wan_pd_in", "wan_pd_out", "wan_pd_extra"} {
		kind := c.Objects()[name]
		if kind == "" {
			kind = "set"
		}
		rows = append(rows, `{"`+kind+`":{"family":"inet","table":"lanrith","flags":["timeout"],"timeout":10,"name":"`+name+`"}}`)
	}
	listing := `{"nftables":[` + strings.Join(rows, ",") + `]}`
	initial, err := ImageProgramDigest([]byte(listing), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wan_pd_1022", "wan_pd_out", "wan_nat4", "wan_pd_extra"} {
		changed := strings.Replace(listing, `"name":"`+name+`"`, `"name":"`+name+`","elem":["2001:db8::1"]`, 1)
		digest, err := programDigest([]byte(changed), c.Objects(), false)
		if err != nil || (initial == digest) != (name != "wan_pd_extra") {
			t.Fatalf("incorrect trust boundary for %s: %v", name, err)
		}
		if _, err := ImageProgramDigest([]byte(changed), c); name != "wan_pd_extra" && err == nil {
			t.Error("prepopulated object admitted")
		}
	}
	for _, invalid := range []string{
		strings.Replace(listing, "wan_pd_1022", "wan_pd_1023", 1),
		strings.Replace(listing, `"timeout":10`, `"timeout":60`, 1),
		strings.Replace(listing, `"table":"lanrith"`, `"table":"other"`, 1),
		strings.Replace(listing, `"map"`, `"set"`, 1),
	} {
		if _, err := programDigest([]byte(invalid), c.Objects(), false); err == nil {
			t.Fatal("unqualified schema")
		}
	}
}
