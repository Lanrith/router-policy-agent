package policy

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/lanrith/router-policy-agent/internal/binding"
	"github.com/lanrith/router-policy-agent/internal/wan"
)

// projectBindings builds a request-local view. The immutable hash, selectors,
// retained blocks, and every caller-owned slice remain unchanged. A withdrawn
// privacy address must not discard an independent, still-qualified DHCP lease.
func (compiler *Compiler) projectBindings(input binding.Snapshot) (*Compiler, binding.Snapshot, error) {
	if m := compiler.baseline.NetworkModel; m != nil && m.LiveWAN != nil {
		projected, err := compiler.withWAN(input.LiveWAN)
		if err != nil {
			return nil, binding.Snapshot{}, err
		}
		compiler = projected
	} else if input.LiveWAN != nil {
		return nil, binding.Snapshot{}, errors.New("policy: unexpected live WAN evidence")
	}
	input.Records = slices.Clone(input.Records)
	for i := range input.Records {
		record := &input.Records[i]
		var networks []netip.Prefix
		for _, zone := range compiler.baseline.Zones {
			if record.VLAN == zone.VLAN && slices.Contains(zone.Interfaces, record.Interface) {
				networks = zone.Networks
				break
			}
		}
		record.Addresses = slices.DeleteFunc(slices.Clone(record.Addresses), func(address binding.Address) bool {
			if address.Source != "qualified_ipv6" {
				return false
			}
			if !validAddress(address.IP) || !inPrefixes(address.IP, networks) {
				return true
			}
			for _, prefix := range networks {
				if prefix.Bits() == 64 && prefix.Addr() == address.IP {
					return true
				}
			}
			for _, block := range compiler.baseline.ProtectedNetworks {
				if block.ProtectionID == "P01" && inPrefixes(address.IP, block.Networks) {
					return true
				}
			}
			return false
		})
	}
	return compiler, input, nil
}

func (compiler *Compiler) withWAN(live *wan.State) (*Compiler, error) {
	b := compiler.baseline
	model := *b.NetworkModel
	reserved := slices.Clone(model.ServicePrefixes)
	for _, zone := range b.Zones {
		reserved = append(reserved, zone.Networks...)
	}
	for _, component := range b.NAT64 {
		reserved = append(reserved, component.Prefix)
	}
	if model.NAT46Prefix != nil {
		reserved = append(reserved, *model.NAT46Prefix)
	}
	if err := live.Validate(model.LiveWAN, model.UplinkInterface, reserved); err != nil {
		return nil, err
	}
	protected := []netip.Prefix{}
	for _, address := range append(slices.Clone(live.IPv4), live.IPv6...) {
		protected = append(protected, netip.PrefixFrom(address, address.BitLen()))
	}
	for address := range live.Targets {
		protected = append(protected, netip.PrefixFrom(address, 128))
	}
	b.Zones = slices.Clone(b.Zones)
	for i, zone := range b.Zones {
		if len(zone.Interfaces) != 1 {
			continue
		}
		additions := live.Delegated[zone.Interfaces[0]]
		if len(additions) == 0 {
			continue
		}
		b.Zones[i].Networks = append(slices.Clone(zone.Networks), additions...)
		for _, prefix := range additions {
			protected = append(protected, netip.PrefixFrom(prefix.Addr(), 128), netip.PrefixFrom(prefix.Addr().Next(), 128))
		}
	}
	b.ProtectedNetworks = append(slices.Clone(b.ProtectedNetworks), NetworkBlock{ProtectionID: "P01", Networks: protected})

	model.UplinkNAT = slices.Clone(model.UplinkNAT)
	if slices.Contains(live.Defaults, 4) {
		for i, path := range model.UplinkNAT {
			if len(path.Addresses) == 0 {
				model.UplinkNAT[i].Addresses = slices.Clone(live.IPv4)
			}
		}
	}
	model.CoreEgress = slices.Clone(model.CoreEgress)
	for i, path := range model.CoreEgress {
		if !path.Masquerade {
			continue
		}
		if path.Address.Is4() && slices.Contains(live.Defaults, 4) {
			model.CoreEgress[i].TranslatedAddresses = slices.Clone(live.IPv4)
		}
		if path.Address.Is6() && slices.Contains(live.Defaults, 6) {
			if mirror, ok := live.Sources[path.Address]; ok {
				model.CoreEgress[i].TranslatedAddresses = []netip.Addr{mirror}
			} else {
				model.CoreEgress[i].TranslatedAddresses = slices.Clone(live.IPv6)
			}
		}
	}
	b.NetworkModel = &model
	return &Compiler{baseline: b, hash: compiler.hash}, nil
}
