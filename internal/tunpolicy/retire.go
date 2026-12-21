package tunpolicy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/lanrith/router-policy-agent/internal/policy"
	"github.com/lanrith/router-policy-agent/internal/state"
)

func (b *Backend) cleanupSelectors(ip netip.Addr, addresses map[netip.Addr]bool) error {
	endpoint, err := policy.Resolve(b.baseline, ip)
	if err != nil {
		return err
	}
	for _, variant := range endpoint.Variants {
		addresses[variant] = true
	}
	// Include the peer-side algorithmic NAT46 source as well as the client's
	// native IPv4 address. These selectors can only withdraw existing state.
	if prefix := b.baseline.NetworkModel.NAT46Prefix; ip.Is4() && prefix != nil {
		translated, original := prefix.Addr().As16(), ip.As4()
		copy(translated[12:], original[:])
		addresses[netip.AddrFrom16(translated)] = true
	}
	return nil
}

func withdrawAddress(text *strings.Builder, address policy.OwnedAddress) {
	family := 6
	if address.Address.Is4() {
		family = 4
	}
	iface := strconv.Quote(address.Interface)
	for _, table := range []string{"inet lanrith", "netdev lanrith_identity"} {
		fmt.Fprintf(text, "destroy element %s tp_bound%d { %s . %s . %s }\n", table, family, iface, address.MAC, address.Address)
	}
	fmt.Fprintf(text, "destroy element inet lanrith tp_dest%d { %s . %s }\n", family, iface, address.Address)
}

// reconcileOwnership is used only after the engine has verified continuity
// of the MAC cohort. Delete affected keys before retiring either direction of
// their connection state. Unrelated permits keep their original kernel timers.
func (b *Backend) reconcileOwnership(ctx context.Context, evidence policy.Ownership, history state.Classification) error {
	if err := b.acquire(ctx); err != nil {
		return err
	}
	defer b.release()
	previous, err := b.ownership.Snapshot(ctx)
	if err != nil {
		return err
	}
	current, err := evidence.Snapshot(ctx)
	if err != nil || current.BaselineHash != b.hash || !b.configured || b.options.Retire == nil ||
		!slices.Equal(history.MACs, b.history.MACs) {
		return errors.New("tunpolicy: discontinuous ownership handoff")
	}
	added := len(history.IPv4) != len(b.history.IPv4) || len(history.IPv6) != len(b.history.IPv6)
	if err := b.remember(history); err != nil {
		return err
	}
	next := map[string]bool{}
	for _, address := range current.Addresses {
		next[address.BindingRef] = true
	}
	changed := map[netip.Addr]bool{}
	var negative strings.Builder
	if added {
		negative.WriteString(b.historyProgram())
	}
	for i, address := range previous.Addresses {
		remaining, err := b.ownership.AttachmentRemaining(i, b.options.Clock())
		if next[address.BindingRef] && err == nil && remaining > CommitBudget {
			continue
		}
		withdrawAddress(&negative, address)
		if err := b.cleanupSelectors(address.Address, changed); err != nil {
			return err
		}
	}
	for _, address := range current.Addresses {
		if _, old := b.bindings[address.BindingRef]; old {
			continue
		}
		if err := b.cleanupSelectors(address.Address, changed); err != nil {
			return err
		}
	}
	for _, key := range slices.Sorted(maps.Keys(b.grantPairs)) {
		pair := b.grantPairs[key]
		if changed[pair[0]] || changed[pair[1]] {
			fmt.Fprintf(&negative, "destroy element inet lanrith %s }\n", key)
			delete(b.grantPairs, key)
		}
	}
	if negative.Len() != 0 {
		if err := b.commit(ctx, negative.String()); err != nil {
			return err
		}
	}
	if len(changed) != 0 {
		ips := slices.SortedFunc(maps.Keys(changed), netip.Addr.Compare)
		if err := b.options.Retire(ctx, ips); err != nil {
			return err
		}
	}
	return b.publishOwnership(ctx, evidence, current)
}
