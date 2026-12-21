// Package wan checks root-published link evidence against the immutable network
// model. Neither a directory request nor a binding file can supply this state.
package wan

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/lanrith/router-policy-agent/internal/strictjson"
)

const limit = 64 << 10

// Lifetime is the maximum fresh observation and kernel element lifetime.
const Lifetime = 10 * time.Second

// Contract is embedded only in a version 2 network model. IDs are explicit
// and never masked to make a smaller-than-requested delegation fit.
type Contract struct {
	PPPoE      bool                  `json:"pppoe"`
	IPv4       string                `json:"ipv4"`
	IPv6       string                `json:"ipv6"`
	Delegation bool                  `json:"delegation"`
	Subnets    map[string]uint64     `json:"subnets"`
	ServiceID  uint16                `json:"service_id"`
	Services   map[netip.Addr]uint16 `json:"services"`
}

// CheckSchema rejects ambiguous, missing or additional contract fields.
func CheckSchema(raw []byte) error {
	return strictjson.Object(raw, []string{"pppoe", "ipv4", "ipv6", "delegation", "subnets", "service_id", "services"}, nil, limit)
}

// Validate verifies the complete signed attachment and service scope.
func (c *Contract) Validate(uplink string, interfaces map[string]bool, servicePrefixes []netip.Prefix) error {
	if c == nil || !slices.Contains([]string{"dhcp", "ipcp", "static", "disabled"}, c.IPv4) ||
		!slices.Contains([]string{"dhcp", "ra", "static", "disabled"}, c.IPv6) ||
		c.PPPoE && (uplink != "ppp-wan" || c.IPv4 == "dhcp") || !c.PPPoE && c.IPv4 == "ipcp" ||
		c.IPv6 == "disabled" && (c.Delegation || c.IPv4 == "disabled") ||
		c.Subnets == nil || c.Services == nil || len(c.Subnets) > 64 || len(c.Services) > 32 ||
		!c.Delegation && (len(c.Subnets) != 0 || len(c.Services) != 0) {
		return errors.New("wan: invalid connection contract")
	}
	ids := map[uint64]bool{uint64(c.ServiceID): true}
	for name, id := range c.Subnets {
		if !interfaces[name] || name == uplink || ids[id] || id >= 1<<61 {
			return errors.New("wan: undeclared attachment or conflicting subnet ID")
		}
		ids[id] = true
	}
	offsets := map[uint16]bool{}
	for address, offset := range c.Services {
		if !native6(address) || offset <= 1 || offsets[offset] ||
			!slices.ContainsFunc(servicePrefixes, func(prefix netip.Prefix) bool {
				return prefix.Bits() == 64 && prefix.Contains(address) && host(prefix, offset) == address
			}) {
			return errors.New("wan: invalid service mirror")
		}
		offsets[offset] = true
	}
	return nil
}

// Objects returns the exact inet lanrith containers owned by the monitor.
// Element values are mutable. The set kind, type, flags and timeout stay pinned.
func (c *Contract) Objects() map[string]string {
	objects := map[string]string{}
	if c == nil {
		return objects
	}
	objects["wan_nat4"], objects["wan_nat6"] = "set", "set"
	if c.Delegation {
		objects["wan_pd_owned"] = "set"
		for _, id := range c.Subnets {
			objects[fmt.Sprintf("wan_pd_%x", id)] = "set"
		}
		if len(c.Services) > 0 {
			objects["wan_pd_in"], objects["wan_pd_out"] = "map", "map"
		}
	}
	return objects
}

// State is a single consistent networkd and kernel observation. The deadline
// is retained in monotonic time, independent of realtime clock corrections.
type State struct {
	SchemaVersion int                       `json:"schema_version"`
	Interface     string                    `json:"interface"`
	IfIndex       int                       `json:"ifindex"`
	IPv4          []netip.Addr              `json:"ipv4"`
	IPv6          []netip.Addr              `json:"ipv6"`
	Defaults      []int                     `json:"defaults"`
	Pools         []netip.Prefix            `json:"pools"`
	Delegated     map[string][]netip.Prefix `json:"delegated"`
	Sources       map[netip.Addr]netip.Addr `json:"service_sources"`
	Targets       map[netip.Addr]netip.Addr `json:"service_targets"`
	Generation    string                    `json:"generation"`
	ExpiresUS     int64                     `json:"expires_boottime_us"`
	deadline      time.Time
}

// Decode accepts a bounded atomic publication, never an IPC field. Include the
// interface index and all observed data, but not a renewed expiry, in the hash.
func Decode(data []byte, bootUS int64, sampled time.Time) (*State, error) {
	fields := []string{"schema_version", "interface", "ifindex", "ipv4", "ipv6", "defaults", "pools", "delegated", "service_sources", "service_targets", "generation", "expires_boottime_us"}
	if err := strictjson.Object(data, fields, nil, limit); err != nil {
		return nil, err
	}
	var state State
	if err := strictjson.Decode(data, &state, limit); err != nil {
		return nil, err
	}
	if state.SchemaVersion != 1 || bootUS < 0 || state.ExpiresUS <= bootUS ||
		state.ExpiresUS-bootUS > Lifetime.Microseconds() || sampled.IsZero() {
		return nil, errors.New("wan: stale or unsupported state")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	delete(object, "generation")
	delete(object, "expires_boottime_us")
	canonical, err := json.Marshal(object)
	sum := sha256.Sum256(canonical)
	if err != nil || hex.EncodeToString(sum[:]) != state.Generation {
		return nil, errors.New("wan: inconsistent generation")
	}
	state.deadline = sampled.Add(time.Duration(state.ExpiresUS-bootUS) * time.Microsecond)
	return &state, nil
}

// Remaining reports only time left from the original kernel-clock observation.
func (s *State) Remaining() time.Duration {
	if s == nil {
		return 0
	}
	return time.Until(s.deadline)
}

var global = netip.MustParsePrefix("2000::/3")

func native6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && ip.IsGlobalUnicast()
}

func subnet(pool netip.Prefix, id uint64) netip.Prefix {
	if pool.Bits() > 64 || id >= uint64(1)<<(64-pool.Bits()) {
		return netip.Prefix{}
	}
	bytes := pool.Addr().As16()
	binary.BigEndian.PutUint64(bytes[:8], binary.BigEndian.Uint64(bytes[:8])|id)
	return netip.PrefixFrom(netip.AddrFrom16(bytes), 64)
}

func host(network netip.Prefix, offset uint16) netip.Addr {
	bytes := network.Addr().As16()
	binary.BigEndian.PutUint16(bytes[14:], offset)
	return netip.AddrFrom16(bytes)
}

// Validate rejects the entire publication on contradictions. A missing LAN
// allocation is a withdrawal even if the upstream pool still exists.
func (s *State) Validate(c *Contract, iface string, reserved []netip.Prefix) error {
	invalid := errors.New("wan: unqualified link evidence")
	if c == nil || s.Remaining() <= 0 || s.Interface != iface || s.IfIndex < 0 || s.IfIndex > 1<<31-1 ||
		len(s.Pools) > 8 || len(s.IPv4) > 8 || len(s.IPv6) > 32 || len(s.Delegated) > len(c.Subnets) ||
		s.IfIndex == 0 && (len(s.IPv4)+len(s.IPv6)+len(s.Defaults)+len(s.Pools) > 0) ||
		!c.Delegation && len(s.Pools) != 0 || c.IPv4 == "disabled" && len(s.IPv4) > 0 ||
		c.IPv6 == "disabled" && len(s.IPv6) > 0 {
		return invalid
	}
	for index, family := range s.Defaults {
		if (family != 4 || c.IPv4 == "disabled") && (family != 6 || c.IPv6 == "disabled") ||
			index > 0 && family <= s.Defaults[index-1] {
			return invalid
		}
	}
	seen := map[netip.Addr]bool{}
	for family, addresses := range map[int][]netip.Addr{4: s.IPv4, 6: s.IPv6} {
		for _, ip := range addresses {
			if (family == 4 && (!ip.Is4() || !ip.IsGlobalUnicast())) ||
				(family == 6 && !native6(ip)) || seen[ip] || slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				return invalid
			}
			seen[ip] = true
		}
	}
	for i, pool := range s.Pools {
		if pool.Bits() < global.Bits() || !global.Contains(pool.Addr()) || pool.Masked() != pool ||
			slices.ContainsFunc(reserved, pool.Overlaps) || slices.ContainsFunc(s.IPv6, pool.Contains) ||
			i > 0 && (s.Pools[i-1].Addr().Compare(pool.Addr()) >= 0 || s.Pools[i-1].Overlaps(pool)) {
			return invalid
		}
	}
	for name, prefixes := range s.Delegated {
		id, allowed := c.Subnets[name]
		if !allowed || len(prefixes) == 0 || len(prefixes) > len(s.Pools) {
			return invalid
		}
		for i, prefix := range prefixes {
			if prefix.Bits() != 64 || i > 0 && prefixes[i-1].Addr().Compare(prefix.Addr()) >= 0 ||
				!slices.ContainsFunc(s.Pools, func(pool netip.Prefix) bool { return subnet(pool, id) == prefix }) {
				return invalid
			}
		}
	}
	sources, targets := s.mirrors(c)
	if !maps.Equal(s.Sources, sources) || !maps.Equal(s.Targets, targets) {
		return invalid
	}
	return nil
}

func (s *State) mirrors(c *Contract) (map[netip.Addr]netip.Addr, map[netip.Addr]netip.Addr) {
	sources, targets := map[netip.Addr]netip.Addr{}, map[netip.Addr]netip.Addr{}
	for _, pool := range s.Pools {
		service := subnet(pool, uint64(c.ServiceID))
		if !service.IsValid() {
			continue
		}
		for local, offset := range c.Services {
			address := host(service, offset)
			sources[local], targets[address] = address, local
		}
		return sources, targets
	}
	var fallback netip.Addr
	for _, ip := range s.IPv6 {
		if global.Contains(ip) && (!fallback.IsValid() || ip.String() < fallback.String()) {
			fallback = ip
		}
	}
	if !fallback.IsValid() {
		for _, prefixes := range s.Delegated {
			for _, prefix := range prefixes {
				ip := prefix.Addr().Next()
				if !fallback.IsValid() || ip.String() < fallback.String() {
					fallback = ip
				}
			}
		}
	}
	if fallback.IsValid() {
		for local := range c.Services {
			sources[local] = fallback
		}
	}
	return sources, targets
}
