# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Requesting a tenant, and the gate in front of provisioning (§3.4a, §5.3).

**This application never touches DNS, and never runs Ansible.** DNS is managed
wherever the domain is, by a human — so there is no DNS credential to hold
because there is no DNS operation to perform. And the playbook is executed by a
runner on the host that holds the vault password; this application writes a JOB
and knows only that it asked (§5.3). Driving Ansible from a browser-facing
process would put the highest concentration of authority in the estate behind a
session.

THE DNS CHECK IS A GATE, NOT A STATUS INDICATOR, and that is the whole reason
this module is more than a form. `tenant.yml` provisions an nginx vhost and a
Let's Encrypt certificate per hostname, and issuance validates that the name
resolves here and answers on port 80. Run the playbook before DNS has propagated
and the certificate step fails — **and failed issuance consumes the domain's rate
limit, which is shared by every tenant.**

    A create button that can be pressed early is a button that can exhaust
    certificate issuance for the whole deployment, not just for the tenant being
    created.

So the check blocks the run, it asks the zone's AUTHORITATIVE nameservers rather
than a local resolver, it compares the ADDRESS rather than merely that something
resolves, and it checks EVERY hostname the tenant needs. Each of those is a way
a cheerful green tick can be wrong.

The override exists because the check can fail on a correct setup — split-horizon
DNS, a CDN in front, a zone the administrator does not control. It requires
`system_tenants`, it records who and why, and it is the one path to provisioning
that can burn the rate limit. That is why it is a deliberate act with a name
attached rather than a retry button.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import logging
import re
import socket
from dataclasses import dataclass, field
from typing import Optional, Protocol

log = logging.getLogger("admin_master_control.tenants")

#: §5.3.1. The tenant id becomes a Postgres schema name, an LDAP OU, a hostname
#: and a container label — a crafted value reaches four interpreters. Validated
#: at the boundary, and parameters are passed to Ansible as JSON via
#: --extra-vars, never interpolated into a command line.
# NO HYPHENS, and this is a reachability rule rather than a style one.
#
# The doors resolve a tenant from the leading DNS label by splitting on '-' and
# keeping the FIRST segment, because the label follows `<tenant>-<interface>`:
#
#     acme.example.com          -> acme
#     acme-drive.example.com    -> acme        (WebDAV)
#     acme-staging.example.com  -> acme        (anything after the hyphen)
#
# So a tenant id containing a hyphen can never be reached as itself. `acme-corp`
# would be UNREACHABLE, and `acme-corp.example.com` would serve tenant `acme` —
# which means naming a tenant that way hands its users somebody else's data. The
# suffix is not a fixed list (the bridge treats everything after the first hyphen as
# an interface), so an allow-list of known suffixes would not help.
#
# The registry contains rows like `filenginetest-drive` from before this validation
# existed: the core auto-registers any tenant it is asked about, so browsing to a
# WebDAV host created a tenant out of the interface suffix. Reading those back does
# NOT go through this function — an existing row must remain visible, and the console
# surfaces it as unreachable rather than hiding it.
#
# ALWAYS `fullmatch`. With `re.match`, `$` also matches just before a trailing
# newline, so `acme\n` passed — and its schema name was `tenant_acme`, the SAME
# schema as tenant `acme`, while its hostnames carried the newline into DNS.
TENANT_ID = re.compile(r"[a-z][a-z0-9]{1,30}")

RESERVED_IDS = frozenset({
    "login", "www", "api", "mcp", "admin", "docs", "cms", "dav", "drive",
    "media",     # <tenant>-media: share_service's media origin (MEDIA_SHARE.md)
    "default",   # exists on every deployment
})

# ── states (§3.4a) ─────────────────────────────────────────────────────────
#
# requested → awaiting_dns → verified → provisioning → live
#                                                    └→ failed
#
# DNS comes BEFORE provisioning rather than during it. The proposal records that
# an earlier draft had it the other way round, and the rate-limit argument above
# is why the order matters.
# THE LIFECYCLE IS NOT DEFINED HERE ANY MORE. It lives in registry.py, which reads
# and writes `public.tenants` — the core's table, the one the doors compare against.
#
# This module briefly had its own copy, including a `verified` state and a `failed`
# state that the registry does not have, plus four names that it does. Two
# vocabularies for one tenant is drift with a silent failure mode, so what is left
# here is only what has no other home: validating the id, deriving the hostnames and
# records, and running the DNS check. None of it decides a state.
#
# `verified` in particular is gone rather than renamed. It was a cached summary of
# "the DNS check passed or somebody overrode it", and the registry evaluates that as
# a predicate inside the same UPDATE that claims the request — so there is nothing
# to keep in step. See registry.py.


# --- tenant names taken from a request ------------------------------------------
#
# A tenant name that arrives on a request -- a Host label (after the
# ``<tenant>-<interface>`` hyphen split), an ``X-Tenant`` header, a tenant query
# or body field -- names a tenant only if it FULLY matches ``[a-z0-9_]+``: the
# console's tenant-id rule (admin_master_control ``TENANT_ID``), as
# webdav_bridge's ``extractTenantFromHostname`` applies it. The name goes into an
# LDAP DN, a schema name and the core, so anything else fails closed at the door
# and is never passed through. A value that is only a case variant is
# lower-cased first. ASCII only: ``str.lower`` folds some non-ASCII letters onto
# ASCII ones (KELVIN SIGN U+212A becomes ``k``), which would turn a different
# string into a valid tenant. ``fullmatch``, never ``match``: ``$`` also matches
# just before a trailing newline.
TENANT_NAME = re.compile(r"[a-z0-9_]+")


def valid_tenant_name(value) -> str:
    """``value`` lower-cased if it is a usable tenant name, else ``""``.

    ``""`` means "no usable tenant"; each door keeps its own fail-closed answer
    for it (no tenant / the default for a Host label, a 4xx for an explicit
    header). None may fall back to the raw value."""
    if not isinstance(value, str) or not value.isascii():
        return ""
    name = value.lower()
    return name if TENANT_NAME.fullmatch(name) else ""


#: A registry id from before the console validated ids: the core auto-registered
#: any tenant it was asked about, so browsing to an interface host created rows
#: such as ``filenginetest-drive`` -- rule-shaped segments joined by hyphens. They
#: must stay readable (the console surfaces them as unreachable), so a LOOKUP of
#: an existing row accepts that shape too. It never creates anything: ids for new
#: tenants still go through ``validate_tenant_id``.
LEGACY_REGISTRY_ID = re.compile(r"[a-z0-9_]+(?:-[a-z0-9_]+)+")


def registry_lookup_id(value) -> str:
    """A tenant id from a request path, as the key to look an existing row up by.

    A tenant name (``valid_tenant_name``: lower-cased) or a legacy registry id
    exactly as stored; ``""`` for anything else, which the caller answers as
    "no such tenant" without asking the registry. Never the raw value."""
    name = valid_tenant_name(value)
    if name:
        return name
    if isinstance(value, str) and LEGACY_REGISTRY_ID.fullmatch(value):
        return value
    return ""


class TenantError(ValueError):
    """A request the platform will not accept."""


def base_tenant_id(tenant_id: str) -> str:
    """What the DOORS would resolve this id to: the part before the first hyphen.

    Equal to `tenant_id` for a well-formed one. When it differs, the row is
    unreachable by hostname and the traffic for its host goes to the returned id
    instead.
    """
    return tenant_id.split("-", 1)[0]


def reachable_by_hostname(tenant_id: str) -> bool:
    """Whether the doors would resolve this id to itself."""
    return bool(tenant_id) and base_tenant_id(tenant_id) == tenant_id


def validate_tenant_id(tenant_id: str, *, allow_reserved: bool = False) -> str:
    """§5.3.1's strict pattern, applied at the boundary.

    ``allow_reserved`` is for tenants that ALREADY EXIST. Reservation is a rule about
    what may be requested; the platform's own `default` tenant is reserved precisely
    because it exists, and it still needs hostnames to check. The pattern is enforced
    either way — the id becomes a hostname label.
    """
    if not tenant_id:
        raise TenantError("a tenant id is required")
    if not TENANT_ID.fullmatch(tenant_id):
        # No hyphen in the list: the doors split the leading label on '-', so a
        # hyphen is exactly what this refuses.
        raise TenantError(
            f"{tenant_id!r} is not a valid tenant id: lower-case letters and digits "
            f"only, starting with a letter, 2-31 characters. It becomes "
            f"a schema name, an LDAP OU, a hostname and a container label.")
    if tenant_id in RESERVED_IDS and not allow_reserved:
        raise TenantError(f"{tenant_id!r} is reserved by the platform")
    return tenant_id


#: One DNS label: letters, digits and inner hyphens, 1-63 characters.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
#: A base domain: at least two labels, no trailing dot, at most 253 characters.
BASE_DOMAIN = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})+")


def validate_base_domain(base_domain: str) -> str:
    """The suffix of every hostname, DNS record and the runner's extra-vars, so a
    hostname and nothing else: no whitespace, newline, path or empty label."""
    if not base_domain:
        raise TenantError("a base domain is required")
    if not BASE_DOMAIN.fullmatch(base_domain):
        raise TenantError(f"{base_domain!r} is not a valid base domain: dot-separated "
                          f"labels of letters, digits and inner hyphens")
    return base_domain


def validate_address(address: str) -> str:
    """The A/AAAA value: an IPv4 or IPv6 address, exactly as written."""
    if not address:
        raise TenantError("the address the hostnames must point at is required")
    try:
        # A scoped IPv6 (`fe80::1%eth0`) parses, but a zone id means nothing in DNS.
        if "%" in address:
            raise ValueError(address)
        ipaddress.ip_address(address)
    except ValueError:
        raise TenantError(f"{address!r} is not an IP address") from None
    return address


#: The interfaces a tenant is served on, as hostname suffixes. `""` is the tenant's
#: own host (the SPA and REST API); the rest follow the `<tenant>-<interface>`
#: convention that the doors resolve back to the tenant.
#:
#: EACH ONE IS A SEPARATE SUBDOMAIN needing its own A record and its own certificate.
#: That is the whole reason this list exists rather than being two hardcoded strings:
#: adding an interface adds a record the zone must carry and a certificate the
#: playbook must obtain, so the DNS gate has to know about it or the run gets through
#: the first certificate and stops on the second — half done, and having spent
#: issuance from a limit shared by every tenant on the domain.
#:
#: Deployments with media links on configure "drive,media": the media door is a
#: separate origin on purpose (it alone answers with real media types), so each
#: tenant carries a third record and certificate. AMC_TENANT_INTERFACES is set from
#: share_media_enabled by the Ansible role, so the gate follows the feature switch.
#:
#: WebDAV has its own host because its verbs cannot sit behind a path prefix. MCP and
#: the document server are path-routable today and so do not, but that is a current
#: fact and not a permanent one; when either needs a host, adding it here is the whole
#: change, and every tenant's record set and DNS gate follow.
DEFAULT_INTERFACES = ("", "drive")


def interface_suffixes(configured: str = "") -> tuple[str, ...]:
    """Parse a configured interface list, always including the tenant's own host.

    The bare host is not optional — a tenant that resolves only on `-drive` is not
    reachable — so it is added whether or not it was configured.
    """
    if not configured.strip():
        return DEFAULT_INTERFACES
    out = [""]
    for part in configured.split(","):
        name = part.strip().lower().lstrip("-")
        if name and name not in out:
            out.append(name)
    return tuple(out)


def hostname_for(tenant_id: str, base_domain: str, suffix: str = "") -> str:
    label = f"{tenant_id}-{suffix}" if suffix else tenant_id
    return f"{label}.{base_domain}"


def hostnames_for(tenant_id: str, base_domain: str,
                  interfaces: tuple[str, ...] = DEFAULT_INTERFACES) -> list[str]:
    """Every hostname the tenant needs, which is what the DNS check must cover.

    A missing `<tenant>-drive` "fails later and less legibly" (§3.4a) — the playbook
    gets through the first certificate and stops on the second, by which point the run
    is half done and the domain's issuance limit has been spent.
    """
    # Shape, not reservation: this derives names for tenants that exist, including
    # the reserved `default`. Requests are refused a reserved id in the API, before
    # anything is derived for them. Running the request rule here 500'd the whole
    # tenant list in production once `default` had a base domain.
    validate_tenant_id(tenant_id, allow_reserved=True)
    if not base_domain:
        raise TenantError("a base domain is required")
    return [hostname_for(tenant_id, base_domain, sfx) for sfx in interfaces]


@dataclass(frozen=True)
class DnsRecord:
    """One record for the administrator to paste into the zone."""

    name: str
    type: str
    value: str

    def as_zone_line(self) -> str:
        return f"{self.name}.\t300\tIN\t{self.type}\t{self.value}"


def records_for(tenant_id: str, base_domain: str, address: str,
                interfaces: tuple[str, ...] = DEFAULT_INTERFACES) -> list[DnsRecord]:
    """Exactly the records to create, in a form meant for pasting (§3.4a step 1).

    One per interface, because each is its own subdomain and needs its own record
    before its own certificate can be issued.
    """
    if not address:
        raise TenantError("the address these records must point at is required")
    rtype = "AAAA" if ":" in address else "A"
    return [DnsRecord(name=h, type=rtype, value=address)
            for h in hostnames_for(tenant_id, base_domain, interfaces)]


# ── the DNS gate ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class HostCheck:
    hostname: str
    resolved: tuple[str, ...] = ()
    expected: str = ""
    ok: bool = False
    detail: str = ""


@dataclass(frozen=True)
class DnsVerdict:
    ok: bool
    checks: tuple[HostCheck, ...] = ()
    authoritative: bool = False
    detail: str = ""

    @property
    def blocking_reason(self) -> str:
        """Why the gate did not pass, per hostname, INCLUDING each detail.

        An earlier version listed only the hostnames, which reads as "wait
        longer" for every cause. The causes need opposite responses and only one
        of them improves on its own:

          * "no record" — the administrator has not created it yet, or it is
            still propagating. Waiting is the right move.
          * "resolves to 198.51.100.4, expected 203.0.113.10" — the name points
            at the old host. Waiting will never fix this, and someone watching a
            hostname-only message will wait anyway.
          * "answer was not authoritative" — nothing is wrong with the zone; this
            deployment cannot see it from here, and the override exists for it.

        A message that cannot distinguish those turns the third case into an hour
        of waiting and the second into a support call.
        """
        if self.ok:
            return ""
        bad = [f"{c.hostname} ({c.detail})" if c.detail else c.hostname
               for c in self.checks if not c.ok]
        if bad:
            return f"DNS not ready for: {'; '.join(bad)}"
        return self.detail or "DNS check did not pass"


class Resolver(Protocol):
    """Answers "what does the AUTHORITATIVE nameserver say for this name".

    Injectable because the gate must be testable without DNS, and because the
    real implementation needs the zone's nameservers rather than the local
    resolver — see :class:`SystemResolver` for why that distinction is the whole
    point.
    """

    def addresses(self, hostname: str) -> tuple[tuple[str, ...], bool, str]: ...


@dataclass
class SystemResolver:
    """The LOCAL resolver. Deliberately reports itself as non-authoritative.

    §3.4a: "Query the zone's authoritative nameservers, not the local resolver. A
    cached NXDOMAIN blocks a record that has in fact propagated; a local override
    or a search-domain quirk shows a success the world does not see."

    So this exists as a fallback and says so: `authoritative=False` travels with
    the answer, and :func:`check_dns` refuses to pass a non-authoritative answer
    as a gate. Getting a real one needs a DNS library that can query NS records
    directly (dnspython); until that is a dependency, the honest behaviour is to
    make the administrator use the recorded override rather than to let a local
    lookup masquerade as proof.
    """

    def addresses(self, hostname: str) -> tuple[tuple[str, ...], bool, str]:
        try:
            infos = socket.getaddrinfo(hostname, None)
        except socket.gaierror as e:
            return (), False, f"does not resolve locally ({e.strerror or e})"
        addrs = tuple(sorted({i[4][0] for i in infos}))
        return addrs, False, "answered by the local resolver, which is not authoritative"


@dataclass
class AuthoritativeResolver:
    """Asks the ZONE'S OWN nameservers, and believes only an authoritative answer.

    What §3.4a asks for and SystemResolver could not give. For each hostname:
    find the zone it lives in, find that zone's NS set and their addresses, and send
    the query to each nameserver in turn WITH RECURSION OFF. An answer counts only if
    it carries the AA (authoritative answer) flag; an authoritative NXDOMAIN is "no
    record" — the case where waiting is the right move.

    Its absence was visible in production on 2026-10-01: every hostname of every
    tenant showed a red "no" reading "answered by the local resolver", for names that
    resolved perfectly, because the only resolver was the honest placeholder.

    ``zone_for``, ``nameservers_of`` and ``query`` are injectable so the decision
    logic is tested without a network; the defaults use dnspython.
    """

    timeout: float = 3.0
    zone_for: Optional[object] = None          # hostname -> zone name
    nameservers_of: Optional[object] = None    # zone -> [(ns name, ip)]
    query: Optional[object] = None             # (message, ip) -> response

    def _zone(self, hostname: str) -> str:
        if self.zone_for is not None:
            return self.zone_for(hostname)
        import dns.resolver
        return dns.resolver.zone_for_name(hostname).to_text()

    def _nameservers(self, zone: str) -> list:
        if self.nameservers_of is not None:
            return list(self.nameservers_of(zone))
        import dns.resolver
        out = []
        for ns in dns.resolver.resolve(zone, "NS", lifetime=self.timeout):
            name = ns.target.to_text()
            try:
                for a in dns.resolver.resolve(name, "A", lifetime=self.timeout):
                    out.append((name, a.to_text()))
            except Exception:  # noqa: BLE001 - one unresolvable NS is not fatal
                continue
        return out

    def _ask(self, msg, ip: str):
        if self.query is not None:
            return self.query(msg, ip)
        import dns.query
        return dns.query.udp(msg, ip, timeout=self.timeout)

    def addresses(self, hostname: str) -> tuple[tuple[str, ...], bool, str]:
        import dns.exception
        import dns.flags
        import dns.message
        import dns.rcode
        import dns.rdatatype

        name = hostname.rstrip(".") + "."
        try:
            servers = self._nameservers(self._zone(name))
        except Exception as e:  # noqa: BLE001
            return (), False, f"could not find the zone's nameservers ({e})"
        if not servers:
            return (), False, "could not find the zone's nameservers"

        unanswered = []
        for ns_name, ip in servers:
            q = dns.message.make_query(name, "A")
            q.flags &= ~dns.flags.RD          # ask the zone, not a recursive resolver
            try:
                r = self._ask(q, ip)
            except (dns.exception.DNSException, OSError) as e:
                unanswered.append(f"{ns_name.rstrip('.')}: {type(e).__name__}")
                continue
            if not (r.flags & dns.flags.AA):
                unanswered.append(f"{ns_name.rstrip('.')}: not authoritative")
                continue
            if r.rcode() == dns.rcode.NXDOMAIN:
                return (), True, "no record"
            if r.rcode() != dns.rcode.NOERROR:
                unanswered.append(f"{ns_name.rstrip('.')}: {dns.rcode.to_text(r.rcode())}")
                continue
            addrs = sorted({rd.to_text() for rrset in r.answer
                            if rrset.rdtype == dns.rdatatype.A for rd in rrset})
            if addrs:
                return tuple(addrs), True, ""
            # A CNAME with its target outside this answer: follow it once, the way a
            # resolver would — the CA follows it too.
            targets = [rd.target.to_text() for rrset in r.answer
                       if rrset.rdtype == dns.rdatatype.CNAME for rd in rrset]
            if targets and targets[0] != name:
                got, auth, detail = self.addresses(targets[0])
                return got, auth, detail or f"via CNAME {targets[0].rstrip('.')}"
            return (), True, "no record"
        return (), False, ("no authoritative nameserver answered ("
                           + "; ".join(unanswered) + ")")


@dataclass
class StaticResolver:
    """A resolver with known answers. Real, for development and the tests."""

    answers: dict = field(default_factory=dict)
    authoritative: bool = True
    error: Optional[str] = None

    def addresses(self, hostname: str) -> tuple[tuple[str, ...], bool, str]:
        if self.error:
            return (), self.authoritative, self.error
        got = self.answers.get(hostname)
        if got is None:
            return (), self.authoritative, "no record"
        return tuple(got), self.authoritative, ""


def check_dns(tenant_id: str, base_domain: str, address: str,
              resolver: Resolver,
              interfaces: tuple[str, ...] = DEFAULT_INTERFACES) -> DnsVerdict:
    """The gate. Passes only on an authoritative answer matching the address for
    EVERY hostname.

    Three ways this says no that a naive check would say yes to:

      * the answer came from a non-authoritative source — it may be a local
        override or a stale cache, and neither is what the CA will see;
      * the name resolves but to the wrong address — "a name pointing at the
        previous host resolves perfectly and issues nothing";
      * one hostname is missing — the run would get through the first
        certificate and stop on the second.
    """
    checks: list[HostCheck] = []
    all_authoritative = True
    for host in hostnames_for(tenant_id, base_domain, interfaces):
        addrs, authoritative, detail = resolver.addresses(host)
        all_authoritative = all_authoritative and authoritative
        matches = address in addrs
        ok = bool(addrs) and matches and authoritative
        if not addrs:
            why = detail or "no record"
        elif not matches:
            why = f"resolves to {', '.join(addrs)}, expected {address}"
        elif not authoritative:
            why = detail or "answer was not authoritative"
        else:
            why = ""
        checks.append(HostCheck(hostname=host, resolved=addrs, expected=address,
                                ok=ok, detail=why))

    ok = all(c.ok for c in checks)
    return DnsVerdict(ok=ok, checks=tuple(checks), authoritative=all_authoritative,
                      detail="" if ok else "one or more hostnames are not ready")


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


# ── the job handed to the runner (§5.3) ────────────────────────────────────


def provisioning_job(*, tenant_id: str, base_domain: str, address: str,
                     initial_admin: str, hostnames: list[str], requested_by: str,
                     dns_verified: bool, override_by: str = "",
                     override_reason: str = "") -> dict:
    """What this application writes for the runner to claim.

    Parameters as STRUCTURED DATA, never a command line. §5.3.1: the tenant id
    reaches four interpreters, so it goes to Ansible as JSON via --extra-vars and is
    never interpolated into a shell string. This returns the data; it does not build
    a command, and nothing here knows how the runner invokes anything.

    No credentials. The runner holds the vault password; this application holds none
    and knows only that it asked.

    IT NO LONGER CHECKS THE GATE, and that is a strengthening rather than a
    weakening. It used to refuse unless a request object said `verified`, which was a
    check on a value this process had read earlier — so two callers could both pass
    it. The gate is now the registry's conditional UPDATE, which either claims the
    row or does not; this function is only reached once that has succeeded, and a
    second opinion here could only ever disagree with the one that counts.
    """
    if not requested_by:
        raise TenantError("a provisioning job needs an actor")
    return {
        "playbook": "playbooks/tenant.yml",
        # Ansible reads these as --extra-vars JSON. No shell, no interpolation.
        "extra_vars": {
            "tenant_id": tenant_id,
            "tenant_admin": initial_admin,
            "tenant_hostnames": list(hostnames),
            "tenant_base_domain": base_domain,
            "tenant_address": address,
        },
        "requested_by": requested_by,
        "requested_at": _now(),
        "tenant_id": tenant_id,
        # Carried so the runner's record shows the gate was passed rather than
        # bypassed, and if it was bypassed, BY WHOM AND WHY.
        #
        # The reason was missing here at first while the actor was present, which got
        # the emphasis backwards. If this run fails at the certificate step and
        # consumes issuance for every tenant on the domain, the question is not who
        # pressed it — that is in the audit trail either way — but what they believed
        # was true about the zone.
        "dns_verified": bool(dns_verified),
        "dns_overridden_by": override_by,
        "dns_override_reason": override_reason,
    }
