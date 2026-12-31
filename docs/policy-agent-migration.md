# Policy agent implementation and migration checklist

Use this checklist to plan an upgrade to the
[policy agent target design](policy-agent-specification.md). The
[acceptance criteria](policy-agent-specification.md#9-acceptance-criteria)
define release sign-off. Record each site's device inventory, network
mappings, decisions and test evidence in its private deployment records.

**Separate the admission change from firewall enforcement.** Shadow mode
prevents the new agent from writing permissions. A change to FreeRADIUS can
still affect the next login. Test the two changes independently and prepare
a recovery path for each.

## 1. Establish the baseline

- [ ] Pin the deployed router image, component revisions and owner
      configuration. Identify the previous working image and how to restore it.
- [ ] For each SSID and port, record who authenticates a device, which
      network it joins, and what happens on rejection, timeout and restart.
      Compare unknown, disabled and active accounts.
- [ ] Record working and refused traffic in both directions, including
      long-lived connections. Identify which permissions depend on directory
      membership, a previous address or an implicit identity check.
- [ ] Inventory directory groups, invalid or ignored rules, policy attributes
      and membership visibility. Review any newly reachable service with the
      owner before enabling it.

## 2. Build admission and session evidence

### Lanrith and generated FreeRADIUS configuration

- [ ] Configure upstream MAC authentication with local accounting. Keep
      admission independent of the firewall agent and its LDAP reader.
- [ ] Implement [fixed and dynamic placement](policy-agent-specification.md#fixed-and-dynamic-placement)
      per authenticated NAS, SSID or port. Validate scope selection, network
      references and VLAN attributes before replying.
- [ ] Support rejection and local acceptance after a verified remote reject.
      Keep invalid responses, placement failures and timeouts separate.
      Verify the optional wired outage cache on both placement modes.
- [ ] Record upstream result, final response, placement and admission source.
      Correlate the actual accounting session with that decision. Never let a
      locally accepted or cached session supply grants.

### Access points, switches and session collector

- [ ] Verify actual Start, Interim-Update and Stop delivery, timing and
      attachment identifiers. Establish trusted placement evidence when
      accounting omits it. Confirm devices retain ordinary access when
      grant evidence is missing.
- [ ] Bind sessions to current IPv4 ownership and separately proven IPv6
      addresses. Verify packet identity on ingress and delivery.
- [ ] Test repeated session IDs, delayed events, roaming, address reuse and
      router restart while clients stay connected. Demonstrate that a new
      session can qualify without reviving a retired session.

## 3. Implement directory policy and forwarding

### Policy agent

- [ ] Implement [schema 3](policy-agent-specification.md#4-directory-policy)
      for both initiation directions, host, prefix, network and Internet
      peers, transport ports and ranges, ICMP types, all protocols and expiry.
      Preserve valid sibling rules when a named network cannot resolve.
- [ ] Qualify direct membership, active identities, complete snapshots and
      withdrawal through Authentik, Microsoft AD and Samba AD. Match
      networks and prefixes without enumerating their hosts.
- [ ] Implement expiring grants, overlapping contributors and withdrawal
      for established flows. Retire only traffic that has lost its last
      authorization. Check [timing limits](policy-agent-specification.md#5-time-and-revocation)
      under churn, failure and restart.
- [ ] Provide offline validation, disabled, shadow and enforcement modes,
      per-flow explanations, emergency disable and verified recovery.

### Lanrith forwarding integration

- [ ] Add the policy check at the unmatched routed fallback. Remove the need
      for matching owner allow rules, placement groups or delegation lists.
      Preserve independent allows, explicit denials and protected paths.
- [ ] Check original and translated traffic, replies and continuations on
      IPv4, IPv6, WAN NAT, NAT64, NAT46 and hairpin paths. Match the real
      destination service and enforce static restrictions on every leg.
- [ ] Version and validate the compiler, agent, firewall integration and
      evidence contracts together. Test incompatible versions with ordinary
      networking available.

## 4. Prepare the deployment

- [ ] Authorize intended device accounts at the upstream RADIUS application.
      Test a real lab login, the NAS response and actual placement. Confirm
      that the read-only policy directory connection works separately.
- [ ] Stage schema 3 alongside the existing policy attribute or in an
      isolated copy. Compare intended and effective permissions before
      changing readers. Keep the previous reader's input for rollback.
- [ ] Review rules that previously required a grant. Turning them into
      unconditional allows can expose services. Express mandatory boundaries
      explicitly and preserve independent management and automation paths.
- [ ] Compare the new admission policy and firewall decisions against the
      baseline. Resolve missing evidence and unexplained changes before
      enabling enforcement. Keep a record of approved changes in reachability.

## 5. Monitor, qualify and release

- [ ] Monitor remote accepts, rejects, local accepts and cache hits separately.
      Track session conflicts, stale evidence, directory freshness, denied
      rules, installed permissions, withdrawal latency and resource use.
      Alert on missing expected grants even when the helper reports success.
- [ ] Run [T01–T12](policy-agent-specification.md#10-test-plan) on the
      candidate image. Include outages, recovery, unrelated traffic and
      active transfers. Record evidence for AC01–AC19.
- [ ] Qualify capacity per router model. In each of three paired trials
      limit throughput loss to 2% and added p99 latency to 1 ms. Complete
      the 24-hour endurance run within the declared limits.
- [ ] Prove emergency disable and rollback under traffic on a test router.
      Restore the prior admission configuration separately when needed.
      Verify old sessions and grants cannot reappear from saved state.
- [ ] Stage enforcement, check the permitted and refused flows again, and
      compare actual installed permissions with the approved preview. Retire
      legacy inputs only after the rollback path has been qualified.
