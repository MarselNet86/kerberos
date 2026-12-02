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
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Optional, Union

from kerberos import templates

PREFIXES = ("happ://routing/onadd/", "happ://routing/add/")
REMOTE = "remote"
RU_SITES = ("geosite:category-ru", "geosite:ru")
RU_IP = "geoip:ru"
VERSION = re.compile(r"^(\d+)\.")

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


def json_rules() -> list[dict]:
    """K35: PROFILE as Xray rules for `subJsonRules` of the JSON subscription, whose own
    client template has the outbounds `direct`, `block` and `proxy`: MAX blocked first,
    then Russian sites and addresses directly; K36: then the sites checking the IP, a rule
    of their own, so rules written before K36 only get it added."""
    return [
        {"type": "field", "outboundTag": "block", "domain": list(PROFILE["BlockSites"])},
        {"type": "field", "outboundTag": "direct", "domain": list(RU_DIRECT_SITES)},
        {"type": "field", "outboundTag": "direct", "ip": list(PROFILE["DirectIp"])},
        {"type": "field", "outboundTag": "direct", "domain": templates.ipcheck_sites()},
    ]


def is_kerberos(profile: Any) -> bool:
    """A Happ profile KERBEROS wrote, of now or of before K36."""
    return profile in (PROFILE, BEFORE_K36)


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
    """The Happ deeplink of PROFILE, one line, to paste into the panel."""
    compact = json.dumps(PROFILE, separators=(",", ":"), ensure_ascii=False)
    return PREFIXES[0] + base64.b64encode(compact.encode("utf-8")).decode("ascii")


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
    if "subHappPingType" in view:
        result["ping"] = {"autoDetect": truthy(view.get("subHappAutoDetect")),
                          "type": str(view.get("subHappPingType") or "")}  # fmt: skip
    return result
