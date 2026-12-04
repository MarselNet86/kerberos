"""Russian sites directly in the subscription of 3x-ui (tech.md §7.6, §10.2, K29). Pure.

From v3.0 3x-ui hands Happ a routing profile with every subscription: the settings
`subEnableRouting` and `subRoutingRules` become the headers `Routing-Enable` and `Routing`.
`subRoutingRules` is a Happ deeplink (`happ://routing/onadd/<base64 JSON>`), the JSON
itself or, from v3.10, a URL the panel fetches. Before v3.0 only the JSON subscription
takes rules: `subJsonRules`, an array of Xray rules put before the panel's own.

Where 3x-ui hides its secrets in the read of its settings (v3.2+), KERBEROS writes the
profile itself (xui.sub_routing, K33: fixes/xui_subscription.py); on older panels the person
pastes the line KERBEROS gives into the panel. The read of the API has every key of the
release, defaults included, so it also tells which settings the panel has.

K49: what KERBEROS writes is the whole client config of the Remnawave templates (§10.9), not
a short cut of it: the rules of templates/subscription-reserve.json for `subJsonRules`, its
`dns` block for `subJsonDns` (v3.8+) and the same lists in the Happ profile. Only the own
domains (`__OWN_DOMAINS__`: `domain:<zone>`) differ from server to server, so a config of
KERBEROS is recognised whatever own domains it carries.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable, Sequence
from functools import cache
from typing import Any, Optional, Union

from kerberos import templates
from kerberos.copy import t

PREFIXES = ("happ://routing/onadd/", "happ://routing/add/")
REMOTE = "remote"
RU_SITES = ("geosite:category-ru", "geosite:ru")
RU_IP = "geoip:ru"
VERSION = re.compile(r"^(\d+)\.")
OWN_DOMAINS = "__OWN_DOMAINS__"
OWN_PREFIX = "domain:"
# The longest Happ link KERBEROS writes in full: 3x-ui sends an inline value raw in the
# Routing header with no cap, so the cap is KERBEROS's own, as 3x-ui's for a profile at a URL
# (remoteRoutingHappMaxValue = 8 << 10).
HAPP_MAX = 8 << 10
BALANCER = "se-auto"  # the balancer of the template; the JSON subscription has `proxy`

# The routing of the KERBEROS templates (§10.9) in the words of Happ: Russian sites and
# addresses directly, the rest through the proxy, MAX blocked. The field names are the ones
# 3x-ui itself reads from such a profile (internal/sub/json_routing.go).
RU_DIRECT_SITES = ["geosite:category-ru", "geosite:private"]
PROFILE = {
    "Name": "KERBEROS",
    "GlobalProxy": "true",
    "DomainStrategy": "IPIfNonMatch",
    # K36: and the sites checking the IP, so an app asking them sees no server address.
    "DirectSites": [*RU_DIRECT_SITES, *templates.ipcheck_sites()],
    "DirectIp": ["geoip:ru", "geoip:private"],
    "ProxySites": [],
    "ProxyIp": [],
    "BlockSites": ["domain:max.ru", "domain:oneme.ru"],
    "BlockIp": [],
}
# The profile KERBEROS wrote before K36: its own, not the person's, and brought up to date.
BEFORE_K36 = {**PROFILE, "DirectSites": list(RU_DIRECT_SITES)}
# K49: the name of every profile KERBEROS writes for Happ and Incy from now on (the owner:
# «Всегда KERBEROS ROUTING»); PROFILE and BEFORE_K36 keep the old name, as they were written.
NAME = t("xui_routing.profile.name")
ROUTE_ORDER = "block-proxy-direct"
# Why the short profile is written instead of the full one: a text key of copy.py.
SHORT_PROXIED = "fix.xui_routing.short_profile"  # subURI: behind a reverse proxy
SHORT_LONG = "fix.xui_routing.short_profile.long"  # the full link is over HAPP_MAX


def old_json_rules() -> list[dict]:
    """The rules KERBEROS wrote to `subJsonRules` before K49 (K35, K36): PROFILE as Xray
    rules, MAX blocked, Russian sites and addresses directly, then the sites checking the
    IP. Its own: they give way to the full rules without a question."""
    return [
        {"type": "field", "outboundTag": "block", "domain": list(PROFILE["BlockSites"])},
        {"type": "field", "outboundTag": "direct", "domain": list(RU_DIRECT_SITES)},
        {"type": "field", "outboundTag": "direct", "ip": list(PROFILE["DirectIp"])},
        {"type": "field", "outboundTag": "direct", "domain": templates.ipcheck_sites()},
    ]


# -- K49: the full config of the templates of §10.9 ------------------------------------
def _for_3xui(rules: list) -> list[dict]:
    """The rules of templates/subscription-reserve.json as the JSON subscription of 3x-ui
    takes them: its client template has no `dns-out` (the rule of udp 53 goes) and ends with
    its own «everything to `proxy`» (the final rule of the balancer goes); the rules to the
    balancer (DoH of Cloudflare and Google) go to `proxy`, which the config of «🔄 Авто» puts
    on the panel's own balancer (buildBalancerConfig). Order kept."""
    result = []
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("outboundTag") == "dns-out":
            continue
        if rule.get("balancerTag") == BALANCER and set(rule) <= {"type", "network", "balancerTag"}:
            continue  # the final rule: 3x-ui has its own
        if rule.get("balancerTag") == BALANCER:
            rule = {k: v for k, v in rule.items() if k != "balancerTag"}
            rule["outboundTag"] = "proxy"
        result.append(rule)
    return result


@cache
def _marked_text() -> str:
    """The full rules with the marker of the own domains still in place (JSON, cached)."""
    rules = templates.load(templates.RESERVE)["routing"]["rules"]
    return json.dumps(_for_3xui(rules))


def _marked() -> list[dict]:
    return json.loads(_marked_text())


def full_json_rules(domains: Iterable[str] = ()) -> list[dict]:
    """K49: the 16 rules of the template for `subJsonRules`, with the own domains of this
    server and its reserve where `__OWN_DOMAINS__` stood."""
    from kerberos.fixes.subscription import build

    return _for_3xui(build("reserve", list(domains))["routing"]["rules"])


def full_dns(domains: Iterable[str] = ()) -> dict:
    """K49: the `dns` block of the template for `subJsonDns`, with the same own domains."""
    from kerberos.fixes.subscription import build

    return build("reserve", list(domains))["dns"]


def _own_entries(values: list) -> bool:
    return all(isinstance(v, str) and v.startswith(OWN_PREFIX) for v in values)


def _fits(rule: Any, marked: dict) -> bool:
    """`rule` is `marked` with any own domains (`domain:<zone>`) where the marker stands."""
    if not isinstance(rule, dict) or set(rule) != set(marked):
        return False
    for key, want in marked.items():
        have = rule[key]
        if not (isinstance(want, list) and OWN_DOMAINS in want):
            if have != want:
                return False
            continue
        if not isinstance(have, list):
            return False
        at = want.index(OWN_DOMAINS)
        head, tail = want[:at], want[at + 1 :]
        if len(have) < len(head) + len(tail) or have[: len(head)] != head:
            return False
        if have[len(have) - len(tail) :] != tail or not _own_entries(
            have[len(head) : len(have) - len(tail)]
        ):
            return False
    return True


def is_full_rule(rule: Any) -> bool:
    """One of the full rules of KERBEROS, with any own domains."""
    return any(_fits(rule, marked) for marked in _marked())


def is_kerberos_rule(rule: Any) -> bool:
    """A rule KERBEROS wrote: one of the four before K49 or a full one with any own domains.
    It gives way to the full rules of this run: no duplicates, no question."""
    return rule in old_json_rules() or is_full_rule(rule)


def has_full_rules(rules: list) -> bool:
    """Every full rule of KERBEROS is there, whatever own domains it carries."""
    return all(any(_fits(rule, marked) for rule in rules) for marked in _marked())


def merged_rules(rules: list, domains: Iterable[str] = ()) -> list:
    """`subJsonRules` as KERBEROS writes it: the person's rules as they were, first (their
    choice wins), then the full rules; rules of KERBEROS already there go."""
    return [r for r in rules if not is_kerberos_rule(r)] + full_json_rules(domains)


def _zones(values: Iterable[Any], base: set) -> list[str]:
    """The own zones among `domain:<zone>` entries: those the config without own domains has
    not."""
    return [v[len(OWN_PREFIX) :] for v in values
            if isinstance(v, str) and v.startswith(OWN_PREFIX) and v not in base]  # fmt: skip


def _server_domains(dns: dict) -> list:
    servers = dns.get("servers") if isinstance(dns.get("servers"), list) else []
    return [d for s in servers if isinstance(s, dict) and isinstance(s.get("domains"), list)
            for d in s["domains"]]  # fmt: skip


def is_kerberos_dns(dns: Any) -> bool:
    """The `dns` block of the template with any own domains: one KERBEROS wrote."""
    if not isinstance(dns, dict):
        return False
    base = set(_server_domains(full_dns()))
    return dns == full_dns(_zones(_server_domains(dns), base))


def dns_text(domains: Iterable[str] = ()) -> str:
    """`subJsonDns` as KERBEROS writes it: the block of the template, compact."""
    return json.dumps(full_dns(domains), separators=(",", ":"), ensure_ascii=False)


def wanted_dns(text: str, domains: Iterable[str] = ()) -> Optional[str]:
    """What `subJsonDns` should hold: the block of the template where it is empty or a DNS of
    KERBEROS (with these or other own domains); None: the person's own DNS stays."""
    value = dns_text(domains)
    if not (text or "").strip():
        return value
    try:
        current = json.loads(text)
    except ValueError:
        return None  # not KERBEROS's: the panel checks what it takes
    return value if is_kerberos_dns(current) else None


def _unique(values: Iterable[Any]) -> list:
    return list(dict.fromkeys(v for v in values if isinstance(v, str)))


def _host(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0]


def dns_fields(dns: dict) -> dict:
    """The DNS of the template in the fields of a Happ profile: the remote DoH is its first
    server (Cloudflare), the domestic one the server of the Russian domains (Yandex), each
    with the first address `hosts` gives its name; `DnsHosts` with one address a name."""
    hosts = {name: value[0] if isinstance(value, list) else value
             for name, value in (dns.get("hosts") or {}).items()
             if isinstance(value, str) or (isinstance(value, list) and value)}  # fmt: skip
    servers = dns.get("servers") or []
    remote = next((s for s in servers if isinstance(s, str)), "")
    domestic = next((s["address"] for s in servers if isinstance(s, dict)
                     and RU_SITES[0] in (s.get("domains") or [])), "")  # fmt: skip
    return {
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": remote,
        "RemoteDNSIP": hosts.get(_host(remote), ""),
        "DomesticDNSType": "DoH",
        "DomesticDNSDomain": domestic,
        "DomesticDNSIP": hosts.get(_host(domestic), ""),
        "DnsHosts": hosts,
    }


def _profile(direct_sites: list, direct_ip: list, block_sites: list, template: dict) -> dict:
    """A profile «KERBEROS ROUTING» with these lists, and what the full and the short one
    share: the DNS of the template (dns_fields), its DoH rules to `proxy`, block first, then
    proxy, then direct. No links to geo files and no `LastUpdated`: the profile stays the
    same from run to run."""
    rules = _for_3xui(template["routing"]["rules"])
    return {
        "Name": NAME,
        "GlobalProxy": "true",
        **dns_fields(template["dns"]),
        "RouteOrder": ROUTE_ORDER,
        "DirectSites": direct_sites,
        "DirectIp": direct_ip,
        "ProxySites": _entries(rules, "proxy", "domain"),
        "ProxyIp": _entries(rules, "proxy", "ip"),
        "BlockSites": block_sites,
        "BlockIp": [],
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": "false",
    }


def _entries(rules: list, tag: str, field: str) -> list:
    """The values of `field` of every rule to `tag`, in order and once each."""
    return _unique(v for r in rules if r.get("outboundTag") == tag
                   for v in r.get(field) or [])  # fmt: skip


def full_profile(domains: Iterable[str] = ()) -> dict:
    """K49: the Happ profile «KERBEROS ROUTING» of the full rules, in the shape of a profile
    Happ itself exports: the domains and addresses of every rule to `direct` (own domains
    included), the domains of every rule to `block`. Rules by protocol or port have no field
    in it."""
    from kerberos.fixes.subscription import build

    template = build("reserve", list(domains))
    rules = _for_3xui(template["routing"]["rules"])
    return _profile(_entries(rules, "direct", "domain"), _entries(rules, "direct", "ip"),
                    _entries(rules, "block", "domain"), template)  # fmt: skip


def short_profile() -> dict:
    """K49: the profile «KERBEROS ROUTING» where the full one would not pass: the lists of
    before v62 (Russian sites, the sites checking the IP and Russian addresses directly, MAX
    blocked) with the same name and the same DNS. Also the line to paste where KERBEROS does
    not write the settings."""
    return json.loads(_short_text())


@cache
def _short_text() -> str:
    from kerberos.fixes.subscription import build

    lists = [list(PROFILE[key]) for key in ("DirectSites", "DirectIp", "BlockSites")]
    return json.dumps(_profile(*lists, build("reserve", [])), ensure_ascii=False)


def is_full_profile(profile: Any) -> bool:
    """The full profile of KERBEROS, with any own domains."""
    if not isinstance(profile, dict) or not isinstance(profile.get("DirectSites"), list):
        return False
    base = set(full_profile()["DirectSites"])
    return profile == full_profile(_zones(profile["DirectSites"], base))


def link_of(profile: dict) -> str:
    """A Happ deeplink of a profile, one line."""
    compact = json.dumps(profile, separators=(",", ":"), ensure_ascii=False)
    return PREFIXES[0] + base64.b64encode(compact.encode("utf-8")).decode("ascii")


def short_reason(domains: Sequence[str] = (), proxied: bool = False) -> Optional[str]:
    """Why xui.sub_routing writes the short profile, a text key; None: the full one goes.
    3x-ui sends the link raw in the Routing header to every client of the subscription:
    behind a reverse proxy (`subURI` set) a header of 7 KB would not pass nginx's 4 KB of
    `proxy_buffer_size`, and every client would get 502."""
    if proxied:
        return SHORT_PROXIED
    if len(link_of(full_profile(domains))) > HAPP_MAX:
        return SHORT_LONG
    return None


def written_profile(domains: Sequence[str] = (), proxied: bool = False) -> dict:
    """The profile xui.sub_routing writes for Happ and Incy: the full one, or the short one
    when the full one would not pass (short_reason)."""
    if short_reason(domains, proxied):
        return short_profile()
    return full_profile(domains)


def written_link(domains: Sequence[str] = (), proxied: bool = False) -> str:
    return link_of(written_profile(domains, proxied))


def profile_current(profile: Any, domains: Sequence[str] = (), proxied: bool = False) -> bool:
    """A Happ profile of KERBEROS that needs nothing: the one KERBEROS would write now, the
    full one with any own domains or the short one where the full one would not pass."""
    if short_reason(domains, proxied):
        return profile == short_profile()
    return is_full_profile(profile)


def is_kerberos(profile: Any) -> bool:
    """A Happ profile KERBEROS wrote: «KERBEROS» of before K36 and of K36 to K48, and from
    K49 «KERBEROS ROUTING», short or full with any own domains. Never the person's: it is
    brought up to date without a question."""
    if profile in (PROFILE, BEFORE_K36):
        return True
    return profile == short_profile() or is_full_profile(profile)


def reserve_domains(info: dict) -> list[str]:
    """K49: the own domain of each reserve whose Reality stands on the site of KERBEROS: its
    first name (§7.6 «Свой домен резерва»)."""
    sites = ((info or {}).get("reserve") or {}).get("sites") or []
    return [s["names"][0] for s in sites if s.get("own") and s.get("names")]


def profile_ipcheck_direct(profile: dict) -> bool:
    """K36: every site checking the IP goes directly in a Happ profile."""
    return set(templates.ipcheck_sites()) <= set(_strings(profile.get("DirectSites")))


def parse_json_rules(text: str) -> Optional[list]:
    """`subJsonRules` as a list; [] for nothing; None: not a JSON array (the panel ignores
    it, and KERBEROS does not write over it)."""
    if not (text or "").strip():
        return []
    try:
        rules = json.loads(text)
    except ValueError:
        return None
    return rules if isinstance(rules, list) else None


def routing_link() -> str:
    """The Happ deeplink of the short profile, one line, to paste into the panel where
    KERBEROS does not write the settings (before v3.2): short enough to paste."""
    return link_of(short_profile())


def parse_routing(value: str) -> Union[dict, str, None]:
    """The profile of `subRoutingRules`: a dict, REMOTE for a URL KERBEROS cannot see, None
    for nothing readable (empty, `happ://routing/off`, broken)."""
    text = (value or "").strip()
    if not text or text == "happ://routing/off":
        return None
    if text.startswith(("http://", "https://")):
        return REMOTE
    payload: Optional[bytes] = None
    if text.startswith("{"):
        payload = text.encode("utf-8")
    for prefix in PREFIXES:
        if text.startswith(prefix):
            raw = text[len(prefix) :]
            try:
                payload = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=False)
            except (binascii.Error, ValueError):
                return None
    if payload is None:
        return None
    try:
        profile = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return profile if isinstance(profile, dict) else None


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def profile_ru_direct(profile: dict) -> bool:
    """Russian sites and addresses go directly in a Happ profile."""
    sites, ips = _strings(profile.get("DirectSites")), _strings(profile.get("DirectIp"))
    return any(s in sites for s in RU_SITES) and RU_IP in ips


def json_rules_ru_direct(text: str) -> bool:
    """`subJsonRules` of v2 sends Russian sites and addresses to the direct outbound."""
    try:
        rules = json.loads(text or "[]")
    except ValueError:
        return False
    if not isinstance(rules, list):
        return False
    sites = ips = False
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("outboundTag") != "direct":
            continue
        sites = sites or any(s in _strings(rule.get("domain")) for s in RU_SITES)
        ips = ips or RU_IP in _strings(rule.get("ip"))
    return sites and ips


def routing_supported(version: str, settings: dict) -> bool:
    """Happ routing in the subscription: 3x-ui v3.0 and later. An unknown version counts
    by the keys the panel has saved."""
    match = VERSION.match(version or "")
    if match:
        return int(match.group(1)) >= 3
    return "subEnableRouting" in settings or "subRoutingRules" in settings


def routing_info(version: str, settings: dict) -> dict:
    """What `panel_info` keeps of the routing of the subscription (no secrets in it)."""
    return {
        "happ": routing_supported(version, settings),
        "enabled": settings.get("subEnableRouting", "").lower() == "true",
        "rules": settings.get("subRoutingRules", ""),
        "json": settings.get("subJsonEnable", "").lower() == "true",
        "jsonRules": settings.get("subJsonRules", ""),
    }


def truthy(value: Any) -> bool:
    """A setting as the table ("true") or the API (true) holds it."""
    return str(value).strip().lower() == "true"


def with_settings(routing: dict, view: Optional[dict]) -> dict:
    """K33: the routing info with what the read of the API says; `view` None: the table's
    values stay and nothing is written (`writable` false). `incy` and `ping` are there only
    when the release has their keys (v3.5, v3.8)."""
    result = dict(routing, writable=view is not None, incy=None, ping=None)
    if view is None:
        return result
    if "subEnableRouting" in view:
        result.update(happ=True, enabled=truthy(view["subEnableRouting"]),
                      rules=str(view.get("subRoutingRules") or ""))  # fmt: skip
    if "subIncyRoutingRules" in view:
        result["incy"] = {"enabled": truthy(view.get("subIncyEnableRouting")),
                          "rules": str(view.get("subIncyRoutingRules") or "")}  # fmt: skip
    if "subJsonEnable" in view:  # K35: the JSON subscription, as the API reads it
        result.update(json=truthy(view["subJsonEnable"]),
                      jsonRules=str(view.get("subJsonRules") or ""),
                      jsonRouting=str(view.get("subJsonRoutingRules") or ""))  # fmt: skip
        # K49: the DNS of the JSON subscription, v3.8+; None: this release has no such key
        result["jsonDns"] = str(view.get("subJsonDns") or "") if "subJsonDns" in view else None
    # K49: the subscription behind a reverse proxy (`subURI`, v3.4+): the short Happ profile.
    # Only whether it is set: the address itself stays out of the run.
    result["proxied"] = bool(str(view.get("subURI") or "").strip())
    if "subHappPingType" in view:
        result["ping"] = {"autoDetect": truthy(view.get("subHappAutoDetect")),
                          "type": str(view.get("subHappPingType") or "")}  # fmt: skip
    return result
