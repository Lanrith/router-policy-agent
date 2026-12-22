package policy

import "net/netip"

// Expand only bounded, router-owned IPv4 networks. Keep the existing exact
// tuple checks, quotas, expiry and revocation semantics for every host.
func (compiler *Compiler) zoneHosts(source, placement Role) []string {
	const maxAddresses = 256
	if source == placement || compiler.baseline.NetworkModel == nil {
		return nil
	}
	var hosts []string
	remaining := maxAddresses
	for _, zone := range compiler.baseline.Zones {
		if zone.Role != source {
			continue
		}
		for _, prefix := range zone.Networks {
			if !prefix.Addr().Is4() {
				continue
			}
			if prefix.Bits() < 24 {
				return nil
			}
			size := 1 << (32 - prefix.Bits())
			if size > remaining {
				return nil
			}
			remaining -= size
			for ip := prefix.Addr(); prefix.Contains(ip); ip = ip.Next() {
				if validAddress(ip) && !reservedZoneHost(compiler.baseline, ip) {
					hosts = append(hosts, netip.PrefixFrom(ip, 32).String())
				}
			}
		}
	}
	return hosts
}
