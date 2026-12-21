package radius

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lanrith/router-policy-agent/internal/kea"
)

func TestQualifiedIPv6RequiresReportedReachableAddressOnAuthenticatedVLAN(t *testing.T) {
	t.Parallel()
	const ip = "2001:db8:200:1022::80"
	const row = `{"dst":"2001:db8:200:1022::80","dev":"synthetic22","lladdr":"02:aa:bb:cc:dd:ee","state":["REACHABLE"],"confirmed":21}`
	for _, scenario := range []string{"dual stack", "IPv6 only", "unreported", "prefix only", "withdrawn", "stop", "stale", "wrong MAC", "wrong VLAN", "no VLAN", "other link", "proxy", "ambiguous", "second read missing", "before association", "missing age", "changed link"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			now := fixtureTime().Add(75 * time.Second)
			publisher, _ := bindingPublisherFixture(t, now)
			options := publisher.Collector
			options.managedMACs = publisher.ManagedMACs
			start, interim := fixtureEvent("Start", 0), fixtureEvent("Alive", 60)
			interim.IPv6Addresses = "fe80::5, " + ip + ",2001:db8:200:1022::99"
			candidate := row
			switch scenario {
			case "IPv6 only":
				interim.IPv4 = ""
			case "unreported":
				interim.IPv6Addresses = "2001:db8:200:1022::81"
			case "prefix only":
				interim.IPv6Addresses = ""
				interim.IPv6Prefixes = "2001:db8:200:1022::/64"
				interim.InterfaceID = "::80"
			case "stale":
				candidate = strings.Replace(row, "REACHABLE", "STALE", 1)
			case "wrong MAC":
				candidate = strings.Replace(row, "dd:ee", "dd:ff", 1)
			case "wrong VLAN":
				start.VLANReportedHex, interim.VLANReportedHex = "3233", "3233"
			case "no VLAN":
				start.VLANReportedHex, interim.VLANReportedHex = "", ""
			case "other link":
				candidate = strings.Replace(row, "synthetic22", "synthetic23", 1)
			case "proxy":
				candidate = strings.Replace(row, "{", `{"proxy":true,`, 1)
			case "ambiguous":
				candidate = row + "," + strings.Replace(row, "synthetic22", "synthetic23", 1)
			case "before association":
				candidate = strings.Replace(row, ":21}", ":75}", 1)
			case "missing age":
				candidate = strings.Replace(row, "confirmed", "used", 1)
			}
			reads, events := 0, 0
			result, err := collectIPv4(t.Context(), options, collectionSources{
				history: func(context.Context) (history, error) {
					events++
					trace := []accountingEvent{start, interim}
					if events == 3 && scenario == "stop" {
						trace = append(trace, fixtureEvent("Stop", 74))
					}
					if events == 3 && scenario == "withdrawn" {
						trace = append(trace, fixtureEvent("Alive", 74))
					}
					return history{data: fixtureHistory(t, trace...), scope: fixtureScope(), observedAt: now}, nil
				},
				lease: func(context.Context, string) (kea.Observation, error) {
					if scenario == "IPv6 only" {
						return kea.Observation{ObservedAt: now}, nil
					}
					return fixtureLeaseObservation(), nil
				},
				placement: func(context.Context) (placementObservation, error) {
					reads++
					sample := fixturePlacement()
					if reads == 2 {
						if scenario == "second read missing" {
							candidate = ""
						}
						if scenario == "changed link" {
							sample.identity = strings.Repeat("b", 64)
						}
						candidate = strings.Replace(candidate, ":21}", ":1}", 1)
					}
					var err error
					sample.neighbors6, err = decodeIPv6Neighbors([]byte("["+candidate+"]"), options.Placement.Interface, sample.observedAt)
					return sample, err
				},
				now: func() time.Time { return now },
			})
			if scenario == "changed link" {
				if err == nil {
					t.Fatal("changed VLAN identity accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := collectedBindings(result, publisher, now)
			if err != nil {
				t.Fatal(err)
			}
			v4, v6 := 0, 0
			for _, record := range snapshot.Records {
				for _, address := range record.Addresses {
					if address.IP.Is4() {
						v4++
						continue
					}
					v6++
					original := fixtureTime().Add(52 * time.Second)
					if address.IP.String() != ip || address.Source != "qualified_ipv6" || address.ObservedAt != original || address.ValidUntil != original.Add(Freshness) {
						t.Fatal("unreported or refreshed address")
					}
				}
			}
			if (v6 == 1) != (scenario == "dual stack" || scenario == "IPv6 only") || v6 > 1 {
				t.Errorf("got %d qualified IPv6 addresses", v6)
			}
			wantIPv4 := scenario != "IPv6 only" && scenario != "wrong VLAN" && scenario != "withdrawn" && scenario != "stop"
			if (v4 == 1) != wantIPv4 {
				t.Errorf("got %d IPv4 addresses", v4)
			}
		})
	}
}

func TestConflictingIPv6ClaimsWithholdOnlyTheAddress(t *testing.T) {
	t.Parallel()
	first, second := fixtureEvent("Start", 0), fixtureEvent("Start", 0)
	first.IPv6Addresses = "2001:db8::80,2001:db8::81"
	second.MAC, second.IPv4, second.SessionIDHex = "02aabbccddef", "192.0.2.81", "3344"
	second.IPv6Addresses = "2001:db8::81"
	result, err := Replay(fixtureHistory(t, first, second), fixtureScope(), fixtureTime().Add(10*time.Second))
	if err != nil || !result.DuplicateClaim || len(result.Sessions) != 2 {
		t.Fatalf("conflict unavailable: %v", err)
	}
	if result.Sessions[0].reported6 != (reportedAddresses{netip.MustParseAddr("2001:db8::80")}) ||
		result.Sessions[1].reported6 != (reportedAddresses{}) {
		t.Fatal("ambiguous address escaped conflict check")
	}
	data, err := json.Marshal(result)
	if err != nil || strings.Contains(string(data), "2001:db8") {
		t.Fatal("raw accounting claims escaped the collector")
	}
	for _, value := range []string{"::ffff:192.0.2.1", "2001:db8::/48", "2001:db8::1%foreign", "192.0.2.1", "2001:db8::80,"} {
		if _, err := parseReportedAddresses(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}
