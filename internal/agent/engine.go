// Package agent coordinates helper-owned evidence, durable state and application.
// It neither collects directory credentials nor accepts privileged reader inputs.
package agent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/lanrith/router-policy-agent/internal/binding"
	"github.com/lanrith/router-policy-agent/internal/ipc"
	"github.com/lanrith/router-policy-agent/internal/policy"
	"github.com/lanrith/router-policy-agent/internal/state"
)

// Mode must be explicitly selected by trusted helper configuration.
type Mode string

const (
	// Shadow records validation anchors but never changes firewall objects.
	Shadow Mode = "shadow"
	// Enforce requires a separately qualified, restricted firewall backend.
	Enforce Mode = "enforce"
)

var errPreStartupBindings = errors.New("agent: binding evidence predates startup")

// Persistence exposes normal state operations only. Initialization and reset
// are deliberately absent. Both functions must honor context cancellation.
type Persistence struct {
	Load                  func(context.Context) (state.Document, error)
	Save                  func(context.Context, state.Document) error
	AdvanceOwnershipEpoch func(context.Context) (uint32, error)
}

// Enforcement is trusted helper wiring, never reader-supplied implementation.
// Seal removes owned application permits and retains closed classification of
// both existing and supplied MAC/address classifiers, without touching unrelated
// rules. An empty handoff must never flush existing classification. Before
// traffic is admitted at boot the backend must restore all supplied classifiers.
// Apply must atomically replace owned tuples, preserve the closed cohort and
// enforce absolute kernel deadlines, the floor and mapping-generation checks.
// It must retain Authorization's original age anchor, not rebuild a lifetime
// from its diagnostic snapshot or a newly sampled UTC clock.
// A successful callback is not itself packet-level evidence of those properties.
type Enforcement struct {
	// ReconcileOwnership is available only with exact endpoint withdrawal.
	// Classifier changes involving MACs still require a full sealed rotation.
	ReconcileOwnership   func(context.Context, policy.Ownership, state.Classification) error
	Seal                 func(context.Context, state.Classification) error
	Apply                func(context.Context, policy.Authorization, state.Classification) error
	RefreshOwnership     func(context.Context, policy.Ownership) error
	ClearOwnership       func(context.Context) error
	RefreshConfiguration func(context.Context, policy.OwnerConfiguration) error
	ClearConfiguration   func(context.Context) error
	// Close atomically withdraws both positive authority channels and seals
	// application permits while retaining the supplied negative history.
	Close func(context.Context, state.Classification) error
}

// Options contains privileged local dependencies. Bindings must reread an
// independently authenticated, qualified producer on every call. Clock is the
// helper's synchronized UTC source; runtime wiring must independently qualify
// that source. The engine measures elapsed time itself. Reader IPC supplies
// neither time configuration nor ownership evidence.
type Options struct {
	Mode     Mode
	State    Persistence
	Bindings func(context.Context) (binding.Snapshot, error)
	Clock    func() time.Time
	Firewall Enforcement
	// WaitingForClock opts into waiting after sealing startup state. The
	// supervisor is notified before each retry. A nil callback fails fast.
	WaitingForClock func(context.Context) error
}

// Engine owns an immutable compiler and serializes startup, requests and stop.
// The caller retains ownership of the persistent store and backend resources.
// Engine must not be copied or used before Start succeeds.
type Engine struct {
	compiler             *policy.Compiler
	options              Options
	gate                 chan struct{}
	started              bool
	clock                helperClock
	lease                time.Duration
	maximumDevices       int
	startupTime          time.Time
	startupDirectory     time.Time
	observation          observation
	provenance           atomic.Pointer[ipc.ObservationSnapshot]
	named                bool
	requiresBindings     bool
	ownershipFingerprint string
	ownershipEpoch       uint32
	configurationEpoch   uint32
	classification       state.Classification
	classificationFailed bool
}

// New copies and validates the helper-owned baseline. Shadow mode rejects
// firewall callbacks to prevent accidentally mutating packets during an audit.
func New(baseline policy.Baseline, options Options) (*Engine, error) {
	validMode := options.Mode == Shadow || options.Mode == Enforce
	validFirewall := options.Mode == Enforce && options.Firewall.Seal != nil && options.Firewall.Apply != nil ||
		options.Mode == Shadow && options.Firewall.Seal == nil && options.Firewall.Apply == nil
	named := baseline.NetworkModel != nil
	validOwnership := options.Mode == Enforce && named && options.Firewall.RefreshOwnership != nil && options.Firewall.ClearOwnership != nil &&
		options.Firewall.RefreshConfiguration != nil && options.Firewall.ClearConfiguration != nil ||
		(options.Mode == Shadow || !named) && options.Firewall.RefreshOwnership == nil && options.Firewall.ClearOwnership == nil &&
			options.Firewall.RefreshConfiguration == nil && options.Firewall.ClearConfiguration == nil
	validEpoch := options.Mode == Enforce && named && options.State.AdvanceOwnershipEpoch != nil ||
		(options.Mode == Shadow || !named) && options.State.AdvanceOwnershipEpoch == nil
	validClose := options.Firewall.Close == nil || options.Mode == Enforce && named
	if !validMode || !validFirewall || !validOwnership || !validEpoch || !validClose || options.State.Load == nil || options.State.Save == nil ||
		options.Bindings == nil || options.Clock == nil {
		return nil, errors.New("agent: invalid helper dependencies")
	}
	compiler, err := policy.New(baseline)
	if err != nil {
		return nil, err
	}
	return &Engine{
		compiler: compiler, options: options, gate: make(chan struct{}, 1),
		named: named, requiresBindings: named && len(baseline.NetworkModel.ManagedNetworks) != 0, classification: state.EmptyClassification(),
		lease: time.Duration(baseline.LeaseSeconds) * time.Second, maximumDevices: baseline.MaximumDevices,
		observation: observation{report: ipc.Report{
			SchemaVersion: 1, Mode: string(options.Mode), HelperState: "not_started", PermitState: "unobserved",
			BaselineHash: compiler.BaselineHash(), BaselineGeneration: baseline.Generation,
			Rules: []ipc.RuleReference{}, DenialCodes: []string{}, ClockState: "unverified", FloorState: "unverified",
		}},
	}, nil
}

// Start clears application permits before loading state. It never initializes
// missing state or restores a persisted permit. Directory and ownership evidence
// must be freshly observed after startup before they can authorize. Unsafe state
// or clocks leave enforcement closed; kernel classification is a backend gate.
func (engine *Engine) Start(ctx context.Context) error {
	if err := engine.acquire(ctx); err != nil {
		return err
	}
	defer engine.release()
	engine.started = false
	engine.observation.report.HelperState = "startup_failed"
	engine.observation.report.LastFailure = "startup_failed"
	if engine.named && engine.options.Mode == Enforce {
		if err := errors.Join(engine.options.Firewall.ClearOwnership(ctx), engine.options.Firewall.ClearConfiguration(ctx)); err != nil {
			return err
		}
		engine.ownershipFingerprint = ""
		engine.configurationEpoch = 0
		engine.classificationFailed = false
	}
	if err := engine.seal(ctx, state.EmptyClassification()); err != nil {
		return err
	}
	document, err := engine.options.State.Load(ctx)
	if err != nil {
		return fmt.Errorf("agent: load startup state: %w", err)
	}
	document, err = state.Clone(document)
	if err != nil {
		return err
	}
	classification, err := state.Classifiers(document)
	if err != nil {
		return err
	}
	if err := engine.seal(ctx, classification); err != nil {
		return err
	}
	now, err := engine.startupClock(ctx)
	if err != nil {
		return err
	}
	if now.authorization.Before(document.Ledger.LastValidated) {
		return errors.New("agent: unsafe startup clock")
	}
	if engine.named && engine.options.Mode == Enforce {
		if err := engine.advanceOwnershipEpoch(ctx); err != nil {
			return err
		}
		engine.configurationEpoch = engine.ownershipEpoch
		if err := engine.refreshConfiguration(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	engine.started = true
	engine.observation.report.HelperState = "ready"
	engine.observation.report.LastFailure = ""
	engine.startupTime = now.authorization
	engine.startupDirectory = document.LastDirectoryObservedAt
	return nil
}

// Process is the authenticated IPC callback. It observes and saves the complete
// directory watermark/cohort before collecting bindings, then independently
// persists deny-only address history independently of grants, then compiles and
// durably saves deadline/alias anchors before application. Failures
// cannot renew a lease or restore older directory decisions. In enforce mode
// they trigger bounded permit removal, even if the request has been canceled.
func (engine *Engine) Process(
	ctx context.Context,
	snapshot policy.DirectorySnapshot,
) (receipt ipc.Receipt, result error) {
	if err := engine.acquire(ctx); err != nil {
		return ipc.Receipt{}, err
	}
	defer engine.release()
	if !engine.started {
		return ipc.Receipt{}, errors.New("agent: helper is not started")
	}
	classification := state.EmptyClassification()
	defer func() {
		if result != nil {
			receipt = ipc.Receipt{}
			engine.observation.report.LastFailure = "processing_failed"
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			if err := engine.seal(cleanup, classification); err != nil {
				engine.started = false
				engine.observation.report.HelperState = "failed"
				result = errors.Join(result, err)
			}
		}
	}()
	document, err := engine.options.State.Load(ctx)
	if err != nil {
		return ipc.Receipt{}, fmt.Errorf("agent: load request state: %w", err)
	}
	document, err = state.Clone(document)
	if err != nil {
		return ipc.Receipt{}, err
	}
	classification, err = state.Classifiers(document)
	if err != nil {
		return ipc.Receipt{}, err
	}
	if _, err := state.CheckDirectory(document, snapshot); err != nil {
		return ipc.Receipt{}, err
	}
	now, err := engine.now()
	if err != nil {
		return ipc.Receipt{}, err
	}
	isBeforeStartup := snapshot.ObservedAt.Before(engine.startupTime)
	isPersistedReplay := !engine.startupDirectory.IsZero() && !snapshot.ObservedAt.After(engine.startupDirectory)
	if isBeforeStartup || isPersistedReplay || !binding.Fresh(snapshot.ObservedAt, now.utc, engine.lease) {
		return ipc.Receipt{}, errors.New("agent: directory observation predates startup or is not fresh")
	}
	ledger, err := engine.compiler.ObserveDirectory(ctx, snapshot, now.authorization, document.Ledger)
	if err != nil {
		return ipc.Receipt{}, err
	}
	observed, err := state.Advance(document, snapshot, ledger)
	if err != nil {
		return ipc.Receipt{}, err
	}
	classification, err = state.Classifiers(observed)
	if err != nil {
		return ipc.Receipt{}, err
	}
	if err := engine.options.State.Save(ctx, observed); err != nil {
		return ipc.Receipt{}, fmt.Errorf("agent: persist observation: %w", err)
	}
	bindings, err := engine.options.Bindings(ctx)
	if err != nil {
		return ipc.Receipt{}, fmt.Errorf("agent: collect qualified bindings: %w", err)
	}
	now, err = engine.now()
	if err != nil {
		return ipc.Receipt{}, err
	}
	// Validate against actual UTC as well as the conservative authorization
	// clock. Its monotonic lower bound must not admit future-dated evidence.
	if err := binding.Validate(bindings, now.utc, engine.lease, engine.maximumDevices); err != nil {
		return ipc.Receipt{}, err
	}
	if err := engine.checkStartupBindings(ctx, bindings); err != nil {
		return ipc.Receipt{}, err
	}
	addresses, err := engine.compiler.ClassifyBindings(ctx, bindings, classification.MACs, now.utc)
	if err != nil {
		return ipc.Receipt{}, err
	}
	observed, err = state.RememberAddresses(observed, addresses)
	if err != nil {
		return ipc.Receipt{}, err
	}
	classification, err = state.Classifiers(observed)
	if err != nil {
		return ipc.Receipt{}, err
	}
	// Persist deny-only address history before compilation can fail, even for
	// inactive, removed or zero-grant identities. Failure cleanup still receives
	// these new classifiers if a save renamed the state before reporting failure.
	if err := engine.options.State.Save(ctx, observed); err != nil {
		return ipc.Receipt{}, fmt.Errorf("agent: persist address classification: %w", err)
	}
	if err := engine.refreshOwnership(ctx, bindings, classification); err != nil {
		return ipc.Receipt{}, err
	}
	now, err = engine.now()
	if err != nil {
		return ipc.Receipt{}, err
	}
	authorization, err := engine.compiler.CompileAuthorization(ctx, policy.Input{
		Directory: snapshot, Bindings: bindings, Ledger: observed.Ledger, Now: now.authorization,
	}, now.anchor)
	if err != nil {
		return ipc.Receipt{}, err
	}
	candidate, err := authorization.Snapshot(ctx)
	if err != nil {
		return ipc.Receipt{}, err
	}
	next, err := state.Advance(observed, snapshot, candidate.Ledger)
	if err != nil {
		return ipc.Receipt{}, err
	}
	if err := engine.options.State.Save(ctx, next); err != nil {
		return ipc.Receipt{}, fmt.Errorf("agent: persist authorization anchors: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return ipc.Receipt{}, err
	}
	now, err = engine.now()
	if err != nil {
		return ipc.Receipt{}, err
	}
	for index := range candidate.Grants {
		if _, err := authorization.Remaining(index, now.authorization); err != nil {
			return ipc.Receipt{}, fmt.Errorf("agent: authorization expired before application: %w", err)
		}
	}
	status := ipc.StatusShadow
	if engine.options.Mode == Enforce {
		owned, err := state.CloneClassification(classification)
		if err != nil {
			return ipc.Receipt{}, err
		}
		if err := engine.options.Firewall.Apply(ctx, authorization, owned); err != nil {
			return ipc.Receipt{}, fmt.Errorf("agent: apply owned policy: %w", err)
		}
		status = ipc.StatusApplied
	}
	if err := ctx.Err(); err != nil {
		return ipc.Receipt{}, err
	}
	engine.rememberDecision(candidate, authorization, snapshot.ObservedAt, len(bindings.Records))
	engine.rememberProvenance(candidate, snapshot, bindings)
	return ipc.Receipt{SchemaVersion: 1, Status: status, BaselineHash: candidate.BaselineHash,
		CompiledAt: candidate.CompiledAt, GrantCount: len(candidate.Grants), DenialCount: len(candidate.Denials)}, nil
}

func (engine *Engine) checkStartupBindings(ctx context.Context, snapshot binding.Snapshot) error {
	if snapshot.ObservedAt.Before(engine.startupTime) {
		return fmt.Errorf("agent: binding snapshot predates helper startup: %w", errPreStartupBindings)
	}
	for _, record := range snapshot.Records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if record.AssociatedAt.Before(engine.startupTime) {
			return fmt.Errorf("agent: association evidence predates helper startup: %w", errPreStartupBindings)
		}
		for _, address := range record.Addresses {
			if address.ObservedAt.Before(engine.startupTime) {
				return fmt.Errorf("agent: address evidence predates helper startup: %w", errPreStartupBindings)
			}
		}
	}
	return nil
}

// Stop prevents further requests and removes only owned application permits.
// It does not erase durable state or closed classifications.
func (engine *Engine) Stop(ctx context.Context) error {
	if err := engine.acquire(ctx); err != nil {
		return err
	}
	defer engine.release()
	engine.started = false
	engine.observation.report.HelperState = "stopped"
	return engine.close(ctx, state.EmptyClassification())
}

// close is used only for terminal transitions under the engine gate. A named
// backend can compose its existing denial-only changes in one transaction,
// rather than spending the shared shutdown deadline on sequential inspections.
func (engine *Engine) close(ctx context.Context, classification state.Classification) error {
	engine.ownershipFingerprint = ""
	engine.configurationEpoch = 0
	if engine.options.Firewall.Close != nil {
		owned, _, err := engine.classificationUnion(classification)
		if err != nil {
			return err
		}
		if err := engine.options.Firewall.Close(ctx, owned); err != nil {
			engine.observation.report.PermitState = "unknown"
			engine.observation.report.LastFailure = "seal_failed"
			engine.observation.deadlines = []countdown{}
			return err
		}
		engine.classification = owned
		engine.observation.report.PermitState = "sealed"
		engine.observation.deadlines = []countdown{}
		return nil
	}
	var ownershipErr error
	if engine.named && engine.options.Mode == Enforce {
		ownershipErr = errors.Join(engine.options.Firewall.ClearOwnership(ctx), engine.options.Firewall.ClearConfiguration(ctx))
		engine.ownershipFingerprint = ""
		engine.configurationEpoch = 0
	}
	return errors.Join(ownershipErr, engine.seal(ctx, classification))
}

func (engine *Engine) seal(ctx context.Context, classification state.Classification) error {
	if engine.options.Mode == Shadow {
		engine.observation.deadlines = []countdown{}
		engine.observation.report.PermitState = "shadow"
		return nil
	}
	owned, added, err := engine.classificationUnion(classification)
	if err != nil {
		return err
	}
	rotating := engine.named && (engine.classificationFailed || added && engine.configurationEpoch != 0)
	var nextEpoch uint32
	if rotating {
		// Requests, source supervision and stop share the engine gate. Withdraw
		// both positive channels before publishing even a MAC with no known IP.
		// A failed transition requires Start; no later cleanup may republish a
		// cached old epoch, even if a kernel operation committed then failed.
		failed := engine.classificationFailed
		engine.classificationFailed = true
		engine.configurationEpoch = 0
		engine.ownershipFingerprint = ""
		engine.started = false
		if err := errors.Join(engine.options.Firewall.ClearOwnership(ctx), engine.options.Firewall.ClearConfiguration(ctx)); err != nil {
			return err
		}
		if !failed {
			if err := engine.advanceOwnershipEpoch(ctx); err != nil {
				return err
			}
			nextEpoch = engine.ownershipEpoch
		}
	}
	if err := engine.options.Firewall.Seal(ctx, owned); err != nil {
		engine.observation.report.PermitState = "unknown"
		engine.observation.report.LastFailure = "seal_failed"
		// A failed removal gives no reliable local countdown for possible kernel
		// state, including an application that committed before reporting failure.
		engine.observation.deadlines = []countdown{}
		return err
	}
	engine.classification = owned
	if rotating && nextEpoch != 0 {
		engine.configurationEpoch = nextEpoch
		if err := engine.refreshConfiguration(ctx); err != nil {
			engine.configurationEpoch = 0
			return errors.Join(err, engine.options.Firewall.ClearConfiguration(ctx))
		}
		engine.classificationFailed = false
		engine.started = true
	}
	engine.observation.report.PermitState = "sealed"
	engine.observation.deadlines = []countdown{}
	return nil
}

func (engine *Engine) acquire(ctx context.Context) error {
	if engine == nil || engine.gate == nil || ctx == nil {
		return errors.New("agent: invalid engine or context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case engine.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (engine *Engine) release() {
	<-engine.gate
}
