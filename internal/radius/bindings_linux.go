package radius

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/lanrith/router-policy-agent/internal/binding"
	"github.com/lanrith/router-policy-agent/internal/policy"
)

// BindingPublisherOptions is root-owned enrollment and local collector scope.
// ManagedMACs selects the explicitly enrolled cohort, not directory membership.
// The helper must independently verify the installed DHCP/MAC packet guards,
// protected floor and generation before accepting any exported record.
type BindingPublisherOptions struct {
	Collector   CollectorOptions
	Directory   string
	ManagedMACs []string
}

// PublishBindingsIPv4 collects fresh native evidence and atomically publishes
// bindings.json. It never reads or promotes a shadow report. Only guarded DHCP
// placement is admitted. Original association, ownership and expiry times are
// retained. A failed scan replaces the last complete generation with a withdrawal.
// This function installs no firewall rules and confers no directory permission.
func PublishBindingsIPv4(ctx context.Context, options BindingPublisherOptions) (Collection, error) {
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || !validBindingPublisher(options) {
		return Collection{}, errors.New("radius: invalid binding publisher configuration")
	}
	options.ManagedMACs = slices.Clone(options.ManagedMACs)
	return withExportRoot(ctx, options.Directory, func(root *os.Root) (Collection, error) {
		return publishBindings(ctx, root, options, func(ctx context.Context) (Collection, error) {
			options.Collector.managedMACs = options.ManagedMACs
			return collectBindingSources(ctx, root, 0, options.Collector)
		})
	})
}

func validManagedMACs(macs []string, maximum int) bool {
	if len(macs) == 0 || len(macs) > maximum {
		return false
	}
	seen := make(map[string]bool, len(macs))
	for _, mac := range macs {
		canonical, err := policy.CanonicalMAC(mac)
		if err != nil || canonical != mac || seen[mac] {
			return false
		}
		seen[mac] = true
	}
	return true
}

func validBindingPublisher(options BindingPublisherOptions) bool {
	isCollector := validCollectorOptions(options.Collector)
	isGuarded := options.Collector.Placement != nil && options.Collector.Placement.BindingMode == placementGuarded
	isScope := validManagedMACs(options.ManagedMACs, options.Collector.MaximumDevices)
	return isCollector && isGuarded && isScope && runtimePath(options.Directory, 4096)
}

func publishBindings(
	ctx context.Context,
	root *os.Root,
	options BindingPublisherOptions,
	collect func(context.Context) (Collection, error),
) (Collection, error) {
	if ctx == nil || root == nil || collect == nil || !validBindingPublisher(options) {
		return Collection{}, errors.New("radius: incomplete binding publisher inputs")
	}
	collected, err := collect(ctx)
	var snapshot binding.Snapshot
	if err == nil {
		snapshot, err = collectedBindings(collected, options, time.Now().UTC())
	}
	if err == nil {
		err = writeBindings(ctx, root, snapshot)
	}
	if err != nil {
		now := time.Now().UTC()
		incomplete := binding.Snapshot{SchemaVersion: 1, Generation: digest("collector-incomplete", now.Format(time.RFC3339Nano)), ObservedAt: now, Records: []binding.Record{}}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		return Collection{}, errors.Join(err, writeBindings(cleanup, root, incomplete))
	}
	return collected, nil
}

func collectedBindings(collected Collection, options BindingPublisherOptions, now time.Time) (binding.Snapshot, error) {
	if !validBindingPublisher(options) || !collected.PlacementChecked || collected.PlacementMode != placementGuarded ||
		len(collected.ProposedBindings) > options.Collector.MaximumDevices {
		return binding.Snapshot{}, errors.New("radius: guarded native collection required")
	}
	snapshot := binding.Snapshot{
		SchemaVersion: 1, Generation: collected.Generation, ObservedAt: collected.ObservedAt,
		Complete: true, Records: []binding.Record{},
	}
	for _, record := range collected.ProposedBindings {
		if !slices.Contains(options.ManagedMACs, record.MAC) {
			continue
		}
		validScope := record.Interface == options.Collector.Placement.Interface && record.VLAN == options.Collector.VLAN
		validAddress := len(record.Addresses) > 0
		ipv4 := false
		for _, address := range record.Addresses {
			switch {
			case address.Source == "kea_dhcp4" && !ipv4 && options.Collector.Kea.Prefix.Contains(address.IP):
				ipv4 = true
			case address.Source == "qualified_ipv6" && address.IP.Is6() && !address.IP.Is4In6():
			default:
				validAddress = false
			}
		}
		if !validScope || !validAddress {
			return binding.Snapshot{}, errors.New("radius: binding escaped enrolled scope")
		}
		record.Addresses = slices.Clone(record.Addresses)
		snapshot.Records = append(snapshot.Records, record)
	}
	if err := binding.Validate(snapshot, now, Freshness, len(options.ManagedMACs)); err != nil {
		return binding.Snapshot{}, errors.Join(errors.New("radius: native binding evidence invalid"), err)
	}
	return snapshot, nil
}

func writeBindings(ctx context.Context, root *os.Root, snapshot binding.Snapshot) error {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return errors.New("radius: binding serialization failed")
	}
	return writeExport(ctx, root, "bindings.json", data)
}
