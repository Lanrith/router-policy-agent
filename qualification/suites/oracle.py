"""A direct, independent reference model for recorded network experiments.

The input is the fixture timeline. No compiler, wire object, status response,
kernel state or installed policy participates in computing expected delivery.
"""

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class Host:
    address: str
    network: str
    episode: str = ""
    external: bool = False
    routed: bool = True
    protected: bool = False


@dataclass(frozen=True)
class Flow:
    client: Host
    server: Host
    protocol: str
    service: int  # Destination port after all translations or initiating ICMP type.


@dataclass(frozen=True)
class Lease:
    episode: str
    direction: str
    selector: tuple[str, str | bool]
    protocol: str
    services: tuple[tuple[int, int], ...]
    ends: tuple[int, ...]

    def supports(self, flow, now):
        if not self.episode or not self.ends or min(self.ends) <= now:
            return False
        if self.direction == "from_device":
            device, peer = flow.client, flow.server
        elif self.direction == "to_device":
            device, peer = flow.server, flow.client
        else:
            return False
        if device.episode != self.episode:
            return False
        if self.protocol != "all" and (
            self.protocol != flow.protocol
            or not any(lo <= flow.service <= hi for lo, hi in self.services)
        ):
            return False
        kind, value = self.selector
        if kind == "network":
            return peer.network == value
        if kind == "internet":
            return value is True and peer.external
        address = ipaddress.ip_address(peer.address)
        if kind == "host":
            return address == ipaddress.ip_address(value)
        if kind == "cidr":
            return address in ipaddress.ip_network(value)
        return False


@dataclass(frozen=True)
class Rule:
    action: str
    source: str | None = None
    destination: str | None = None
    protocol: str | None = None
    service: int | None = None
    syn_only: bool = False

    def matches(self, flow, fresh):
        return (
            (self.source is None or self.source == flow.client.address)
            and (self.destination is None or self.destination == flow.server.address)
            and (self.protocol is None or self.protocol == flow.protocol)
            and (self.service is None or self.service == flow.service)
            and (not self.syn_only or (fresh and flow.protocol == "tcp"))
        )


def decide(
    flow,
    ordered=(),
    leases=(),
    *,
    now=0,
    fresh=True,
    continuous=frozenset(),
    precondition=True,
    later_check=True,
    reply_permitted=True,
):
    """Return independent request and return verdicts plus their basis."""
    if not precondition:
        return False, False, "guard"
    for rule in ordered:
        if rule.matches(flow, fresh):
            accepted = rule.action == "allow" and later_check
            return accepted, accepted and reply_permitted, "owner_" + rule.action
    if any(not item.routed or item.protected for item in (flow.client, flow.server)):
        return False, False, "protected"
    applicable = {lease.episode for lease in leases if lease.supports(flow, now)}
    if not fresh:
        applicable &= continuous
    if not applicable or not later_check:
        return False, False, "fallback" if not applicable else "guard"
    return True, reply_permitted, "dynamic"
