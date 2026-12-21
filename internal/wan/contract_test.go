package wan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fixture() (*Contract, *State) {
	address := netip.MustParseAddr
	prefix := netip.MustParsePrefix
	local, service := address("fd42:1234:5678:fe02::10"), address("2001:db8:200:fe02::10")
	contract := &Contract{PPPoE: true, IPv4: "ipcp", IPv6: "ra", Delegation: true,
		ServiceID: 0xfe02, Services: map[netip.Addr]uint16{local: 0x10},
		Subnets: map[string]uint64{"lan-vlan1": 0x1001, "lan-vlan22": 0x1022}}
	state := &State{SchemaVersion: 1, Interface: "ppp-wan", IfIndex: 13, IPv4: []netip.Addr{address("192.0.2.10")},
		IPv6: []netip.Addr{address("2001:db8:100:1::2")}, Defaults: []int{4, 6},
		Pools:     []netip.Prefix{prefix("2001:db8:200::/48")},
		Delegated: map[string][]netip.Prefix{"lan-vlan22": {prefix("2001:db8:200:1022::/64")}},
		Sources:   map[netip.Addr]netip.Addr{local: service}, Targets: map[netip.Addr]netip.Addr{service: local},
		ExpiresUS: 11_000_000, deadline: time.Now().Add(Lifetime)}
	return contract, state
}

func encode(t *testing.T, s *State) []byte {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "generation")
	delete(fields, "expires_boottime_us")
	canonical, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	s.Generation = hex.EncodeToString(sum[:])
	raw, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLiveContract(t *testing.T) {
	t.Parallel()
	contract, state := fixture()
	services := []netip.Prefix{netip.MustParsePrefix("fd42:1234:5678:fe02::/64")}
	interfaces := map[string]bool{"lan-vlan1": true, "lan-vlan22": true}
	if err := contract.Validate("ppp-wan", interfaces, services); err != nil {
		t.Fatal(err)
	}
	raw := encode(t, state)
	observed, err := Decode(raw, 1_000_000, time.Now())
	if err != nil || observed.Validate(contract, "ppp-wan", services) != nil {
		t.Fatal("valid independent ND/PD rejected", err)
	}
	for _, sample := range []int64{0, 11_000_000, 21_000_000} {
		if _, err := Decode(raw, sample, time.Now()); err == nil {
			t.Errorf("unbounded observation at %d", sample)
		}
	}
	for _, corrupt := range []string{
		strings.Replace(string(raw), "ppp-wan", "other", 1),
		strings.Replace(string(raw), "{", `{"interface":"ppp-wan",`, 1),
		strings.Replace(string(raw), "{", `{"extra":false,`, 1),
	} {
		if _, err := Decode([]byte(corrupt), 1_000_000, time.Now()); err == nil {
			t.Fatal("corrupted observation accepted")
		}
	}
	for _, scenario := range []string{"duplicate", "service collision", "unknown LAN", "unregistered service", "wrong PPP mode", "disabled v6", "service offset"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			c, _ := fixture()
			switch scenario {
			case "duplicate":
				c.Subnets["lan-vlan22"] = 0x1001
			case "service collision":
				c.Subnets["lan-vlan22"] = 0xfe02
			case "unknown LAN":
				c.Subnets["unknown"] = 1
			case "unregistered service":
				c.Services[netip.MustParseAddr("fd00:1::11")] = 17
			case "wrong PPP mode":
				c.IPv4 = "dhcp"
			case "disabled v6":
				c.IPv6 = "disabled"
			case "service offset":
				c.Services[netip.MustParseAddr("fd42:1234:5678:fe02::10")] = 0x11
			}
			if c.Validate("ppp-wan", interfaces, services) == nil {
				t.Fatal("unsafe contract accepted")
			}
		})
	}
}

func TestContradictoryLinkEvidence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"stale", "wrong link", "link absent", "wrong interface", "wrong prefix", "wrong family", "duplicate address", "ND overlap", "static overlap", "pool overlap", "ULA delegation", "oversized ID", "missing mirror", "wrong mirror", "spoofed service source", "unexpected default", "missing PD contract"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			c, s := fixture()
			var reserved []netip.Prefix
			switch scenario {
			case "stale":
				s.deadline = time.Now()
			case "wrong link":
				s.Interface = "eth0"
			case "link absent":
				s.IfIndex = 0
			case "wrong interface":
				s.Delegated["lan-vlan1"] = s.Delegated["lan-vlan22"]
			case "wrong prefix":
				s.Delegated["lan-vlan22"][0] = netip.MustParsePrefix("2001:db8:200:22::/64")
			case "wrong family":
				s.IPv4 = s.IPv6
			case "duplicate address":
				s.IPv6 = append(s.IPv6, s.IPv6[0])
			case "ND overlap":
				s.IPv6[0] = netip.MustParseAddr("2001:db8:200:1::2")
			case "static overlap":
				reserved = []netip.Prefix{netip.MustParsePrefix("2001:db8:200:5::/64")}
			case "pool overlap":
				s.Pools = append(s.Pools, netip.MustParsePrefix("2001:db8:200:3::/64"))
			case "ULA delegation":
				s.Pools[0] = netip.MustParsePrefix("fd42:1234:5678::/48")
			case "oversized ID":
				s.Pools[0] = netip.MustParsePrefix("2001:db8:200:1000::/56")
			case "missing mirror":
				clear(s.Targets)
			case "wrong mirror":
				s.Targets[netip.MustParseAddr("2001:db8:200:fe02::11")] = netip.MustParseAddr("fd42:1234:5678:fe02::10")
			case "spoofed service source":
				s.Sources[netip.MustParseAddr("fd42:1234:5678:fe02::10")] = s.IPv6[0]
			case "unexpected default":
				s.Defaults = []int{4, 4}
			case "missing PD contract":
				c.Delegation = false
			}
			if err := s.Validate(c, "ppp-wan", reserved); err == nil {
				t.Fatal("contradiction accepted")
			}
		})
	}
}

func TestNarrowerLeaseUsesOnlyFittingIDsAndServiceSNAT(t *testing.T) {
	t.Parallel()
	c, s := fixture()
	s.Pools = []netip.Prefix{netip.MustParsePrefix("2001:db8:200:1000::/60")}
	c.Subnets["lan-vlan22"] = 2
	s.Delegated["lan-vlan22"] = []netip.Prefix{netip.MustParsePrefix("2001:db8:200:1002::/64")}
	clear(s.Targets)
	local := netip.MustParseAddr("fd42:1234:5678:fe02::10")
	s.Sources[local] = s.IPv6[0]
	if err := s.Validate(c, "ppp-wan", nil); err != nil {
		t.Fatal(err)
	}
	s.IPv6 = nil
	s.Sources[local] = netip.MustParseAddr("2001:db8:200:1002::1")
	if err := s.Validate(c, "ppp-wan", nil); err != nil {
		t.Fatal(err)
	}
	c.Subnets["lan-vlan22"] = 0x1002
	if err := s.Validate(c, "ppp-wan", nil); err == nil {
		t.Fatal("truncated ID")
	}
}
