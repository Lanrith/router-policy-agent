package radius

import (
	"errors"
	"net/netip"
	"time"

	"github.com/lanrith/router-policy-agent/internal/binding"
)

// A second observation of the same unicast address, including one on
// another interface, contradicts unique ownership. Link-local addresses
// routinely repeat between links and are never eligible.
func decodeIPv6Neighbors(data []byte, iface string, sampled time.Time) (map[netip.Addr]linkNeighbor, error) {
	rows, err := placementRows(data, 4096)
	if err != nil {
		return nil, err
	}
	neighbors := make(map[netip.Addr]linkNeighbor)
	for _, row := range rows {
		var dst, dev string
		if !placementField(row, "dst", &dst) || !placementField(row, "dev", &dev) || dev == "" {
			return nil, errors.New("radius: missing IPv6 neighbor identity")
		}
		ip, err := netip.ParseAddr(dst)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return nil, errors.New("radius: invalid IPv6 neighbor identity")
		}
		if !ip.IsGlobalUnicast() || ip.Is4In6() {
			continue
		}
		if _, seen := neighbors[ip]; seen || dev != iface {
			neighbors[ip] = linkNeighbor{ip: ip, conflict: true}
			continue
		}
		neighbors[ip] = confirmedNeighbor(row, ip, sampled)
	}
	return neighbors, nil
}

func addQualifiedIPv6(result *Collection, sessions []Session, first, last placementObservation, options PlacementOptions) []string {
	now := result.ObservedAt
	if !validPlacementOptions(options) || options.BindingMode != placementGuarded ||
		!binding.Fresh(first.observedAt, now, Freshness) || !binding.Fresh(last.observedAt, now, Freshness) ||
		last.observedAt.Before(first.observedAt) || len(first.identity) != 64 || first.identity != last.identity {
		return nil
	}
	indices := make(map[string]int, len(result.ProposedBindings))
	for i, record := range result.ProposedBindings {
		indices[record.MAC] = i
	}
	var identities []string
	for _, session := range sessions {
		if session.ReportedVLAN != options.VLAN || !binding.Fresh(session.ObservedAt, now, Freshness) ||
			!now.Before(session.ValidUntil) || session.StartedAt.IsZero() || session.StartedAt.After(session.ObservedAt) {
			continue
		}
		for _, ip := range session.reported6 {
			if !ip.IsValid() {
				continue
			}
			observedAt := now
			valid := true
			for _, row := range []linkNeighbor{first.neighbors6[ip], last.neighbors6[ip]} {
				if row.ip != ip || row.conflict || row.mac != session.MAC || row.confirmedAt.Before(session.StartedAt) ||
					!binding.Fresh(row.confirmedAt, now, Freshness) {
					valid = false
					break
				}
				if row.confirmedAt.Before(observedAt) {
					observedAt = row.confirmedAt
				}
			}
			if !valid {
				result.PlacementWithheld++
				continue
			}
			until := observedAt.Add(Freshness)
			if session.ValidUntil.Before(until) {
				until = session.ValidUntil
			}
			index, found := indices[session.MAC]
			if !found {
				index = len(result.ProposedBindings)
				indices[session.MAC] = index
				result.ProposedBindings = append(result.ProposedBindings, binding.Record{
					MAC: session.MAC, NAS: session.NAS.String(), Interface: options.Interface, VLAN: options.VLAN,
					AssociatedAt: session.ObservedAt, AssociationID: session.AssociationID,
				})
			}
			record := &result.ProposedBindings[index]
			if len(record.Addresses) >= 16 {
				break
			}
			ownership := digest(session.AssociationID, session.MAC, ip.String(), first.identity, "qualified_ipv6")
			record.Addresses = append(record.Addresses, binding.Address{
				IP: ip, Source: "qualified_ipv6", ObservedAt: observedAt, ValidUntil: until, OwnershipID: ownership,
			})
			identities = append(identities, ownership, until.UTC().Format(time.RFC3339Nano))
		}
	}
	return identities
}
