package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lanrith/router-policy-agent/internal/wan"
)

func liveFixture(t *testing.T) (Baseline, Input) {
	t.Helper()
	b, input := namedFixture(t)
	model := b.NetworkModel
	model.SchemaVersion = 2
	model.LiveWAN = &wan.Contract{IPv4: "dhcp", IPv6: "ra", Delegation: true, ServiceID: 0xfe02,
		Services: map[netip.Addr]uint16{}, Subnets: map[string]uint64{"lan13": 0x1022, "lan12": 0x1001}}
	model.Rules[0].To[0].Addresses = nil
	address := &input.Bindings.Records[0].Addresses[0]
	address.IP = netip.MustParseAddr("2001:1234:100:1022::10")
	address.Source = "qualified_ipv6"
	event := map[string]any{"schema_version": 1, "interface": "wan", "ifindex": 12, "defaults": []int{4, 6},
		"ipv4": []string{"10.244.3.2"}, "ipv6": []string{"2001:1234:200:1::2"}, "pools": []string{"2001:1234:100::/48"},
		"delegated": map[string][]string{"lan13": {"2001:1234:100:1022::/64"}}, "service_sources": map[string]string{}, "service_targets": map[string]string{}}
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	event["generation"] = hex.EncodeToString(sum[:])
	event["expires_boottime_us"] = 11_000_000
	data, err = json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	input.Bindings.LiveWAN, err = wan.Decode(data, 1_000_000, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return b, input
}

func TestLiveWANProjectionIsLocalToTheObservation(t *testing.T) {
	t.Parallel()
	b, input := liveFixture(t)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := DecodeBaseline(raw)
	if err != nil {
		t.Fatal(err)
	}
	compiler := testCompiler(t, baseline)
	hash := compiler.BaselineHash()
	candidate, err := compiler.Compile(input)
	if err != nil || len(candidate.Grants) != 1 || candidate.BaselineHash != hash {
		t.Fatalf("delegated client rejected: %v %v", err, candidate.Denials)
	}
	ownership, err := compiler.CompileOwnership(t.Context(), input.Bindings, input.Now, CaptureAge())
	if err != nil {
		t.Fatal(err)
	}
	remaining, err := ownership.AttachmentRemaining(0, input.Now)
	if err != nil || remaining <= 0 || remaining > wan.Lifetime {
		t.Fatal("unbounded ownership", remaining, err)
	}
	addresses, err := compiler.ClassifyBindings(t.Context(), input.Bindings, []string{input.Directory.Devices[0].MAC}, input.Now)
	if err != nil || len(addresses) != 1 || addresses[0] != input.Bindings.Records[0].Addresses[0].IP {
		t.Fatal("wrong history", addresses, err)
	}

	clear(input.Bindings.LiveWAN.Delegated)
	stale, err := compiler.Compile(input)
	if err != nil || len(stale.Grants) != 0 || compiler.BaselineHash() != hash {
		t.Fatal("lease withdrawal retained authority", err)
	}
	input.Bindings.LiveWAN = nil
	if _, err := compiler.Compile(input); err == nil {
		t.Fatal("missing lease state admitted")
	}
	if _, err := compiler.CompileOwnership(t.Context(), input.Bindings, input.Now, CaptureAge()); err == nil {
		t.Fatal("missing lease state retained ownership")
	}
	if _, err := compiler.ClassifyBindings(t.Context(), input.Bindings, []string{}, input.Now); err == nil {
		t.Fatal("missing lease state admitted classification")
	}
	for _, malformed := range []string{
		strings.Replace(string(raw), `"schema_version":2`, `"schema_version":1`, 1),
		strings.Replace(string(raw), `"live_wan":{`, `"live_wan":{"extra":true,`, 1),
		strings.Replace(string(raw), `"lan13":4130`, `"lan99":4130`, 1),
	} {
		if _, err := DecodeBaseline([]byte(malformed)); err == nil {
			t.Fatal("unqualified network contract accepted")
		}
	}
}

func TestLiveWANRejectsUnknownAndRouterAddressesWithoutDiscardingLocalIPv6(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{"2001:1234:100:1022::", "2001:1234:100:1022::1", "2001:1234:100:1001::10", "2001:1234:200:1::2", "2001:1234:100:fe02::10"} {
		t.Run(ip, func(t *testing.T) {
			t.Parallel()
			b, input := liveFixture(t)
			record := &input.Bindings.Records[0]
			local := record.Addresses[0]
			local.IP = netip.MustParseAddr("fdca:1a2b:3::10")
			local.OwnershipID = "local"
			record.Addresses[0].IP = netip.MustParseAddr(ip)
			record.Addresses = append(record.Addresses, local)
			compiler := testCompiler(t, b)
			candidate, err := compiler.Compile(input)
			if err != nil || len(candidate.Grants) != 1 || candidate.Grants[0].Device.Real != local.IP {
				t.Fatal("wrong address qualified", err, candidate.Denials)
			}
			if len(record.Addresses) != 2 {
				t.Fatal("source modified")
			}
		})
	}
}
