package policy

import (
	"net/netip"
	"strings"
	"testing"
)

const printingPolicy = `{"schema_version":2,"kind":"access","vlan_role":"untrusted","temporary":false,"rules":[{"id":"trusted-printing-to-device","direction":"to_device","peer":{"zones":["trusted"]},"protocol":"tcp","destination_ports":[631,9100],"reason":"Allow trusted clients to print using IPP, IPPS or raw TCP."}]}`

func printingFixture(t *testing.T) (Baseline, Input) {
	t.Helper()
	b := testBaseline()
	b.NetworkModel = &NetworkModel{SchemaVersion: 1, ManagedNetworks: []Role{Untrusted}, UplinkInterface: "wan",
		Rules: []NetworkRule{
			{Action: "deny", Authorization: "inherit", Protocol: "tcp", From: []NetworkSelector{{Interface: "lan10", Addresses: prefixes("10.240.0.8/32")}}, To: []NetworkSelector{{Interface: "lan13"}}},
			{Action: "allow", Authorization: "directory", Protocol: "tcp", From: []NetworkSelector{{Interface: "lan10"}}, To: []NetworkSelector{{Interface: "lan13"}}},
		}}
	b.ProtectedNetworks[0].Networks = prefixes("10.240.0.1/32")
	i := testInput(t)
	raw := printingPolicy
	i.Directory.Groups[1].Policy = &raw
	address := &i.Bindings.Records[0].Addresses[0]
	address.IP, address.Source = netip.MustParseAddr("10.240.3.201"), "kea_dhcp4"
	return b, i
}

func TestZoneGrantsAndWithdrawal(t *testing.T) {
	t.Parallel()
	b, i := printingFixture(t)
	c := testCompiler(t, b)
	result, err := c.Compile(i)
	if err != nil || len(result.Grants) != 252*2 || len(result.Denials) != 0 {
		t.Fatalf("printing grants=%d denials=%v error=%v", len(result.Grants), result.Denials, err)
	}
	if err := c.CheckCandidate(t.Context(), result); err != nil {
		t.Fatal(err)
	}
	for _, g := range result.Grants {
		source := g.Peer.Real
		if !b.Zones[0].Networks[0].Contains(source) || source.As4()[3] < 2 || source.As4()[3] == 8 || source.As4()[3] == 255 ||
			g.Device.Real != i.Bindings.Records[0].Addresses[0].IP || g.Direction != ToDevice || g.Protocol != "tcp" || (g.Port != 631 && g.Port != 9100) {
			t.Fatalf("unexpected grant %+v", g)
		}
	}
	i.Ledger = result.Ledger
	i.Directory.Devices[0].GroupIDs = []string{"placement"}
	withdrawn, err := c.Compile(i)
	if err != nil || len(withdrawn.Grants) != 0 {
		t.Fatalf("withdrawal grants=%d error=%v", len(withdrawn.Grants), err)
	}
}

func TestZoneSelectorRestrictions(t *testing.T) {
	t.Parallel()
	if _, err := ParseGroup(printingPolicy); err == nil {
		t.Fatal("legacy model accepted zones")
	}
	for _, pair := range [][2]string{
		{`"schema_version":2`, `"schema_version":1`},
		{`"trusted"`, `"trusted","guest"`},
		{`"trusted"`, `"untrusted"`},
		{`"trusted"`, `"missing"`},
		{`"trusted"`, `"any"`},
		{`"zones"`, `"addresses":["10.240.0.2/32"],"zones"`},
		{"to_device", "from_device"},
	} {
		b, i := printingFixture(t)
		raw := strings.Replace(printingPolicy, pair[0], pair[1], 1)
		i.Directory.Groups[1].Policy = &raw
		result, err := testCompiler(t, b).Compile(i)
		if err != nil || len(result.Grants) != 0 || len(result.Denials) != 1 {
			t.Fatalf("accepted %s: %v", raw, err)
		}
	}
}

func TestZoneRequiresBoundedDelegation(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Baseline, *Input){
		"owner":           func(b *Baseline, _ *Input) { b.NetworkModel.Rules[1].Authorization = "owner" },
		"no rule":         func(b *Baseline, _ *Input) { b.NetworkModel.Rules = b.NetworkModel.Rules[:1] },
		"oversized":       func(b *Baseline, _ *Input) { b.Zones[0].Networks = prefixes("10.242.0.0/16") },
		"ipv6 only":       func(b *Baseline, _ *Input) { b.Zones[0].Networks = b.Zones[0].Networks[1:] },
		"missing binding": func(_ *Baseline, i *Input) { i.Bindings.Records = nil },
		"quota":           func(b *Baseline, _ *Input) { b.MaximumTuples = 100 },
	} {
		t.Run(name, func(t *testing.T) {
			b, i := printingFixture(t)
			change(&b, &i)
			result, err := testCompiler(t, b).Compile(i)
			if (err != nil) != (name == "quota") || len(result.Grants) != 0 {
				t.Fatalf("grants=%d err=%v", len(result.Grants), err)
			}
		})
	}
}
