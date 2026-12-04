"""Which name may stand in Reality's SNI (tech.md §6 S7, §10.2 `reality.panel_domain`, K53).

The domain of «Свой домен» goes into every ClientHello in the clear. The panel's own domain
there gives the panel away, and blocking that name would also cut the way into the panel; a
first label that says panel, admin, vpn and the like tells a censor what the server is. One
pure rule judges a typed domain, a domain KERBEROS would put in by itself, and the names
Reality already shows.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Optional

# Words that give a proxy away in the first label of a name, looked for case-insensitively.
TELLING_WORDS = ("panel", "admin", "vpn", "proxy", "xui", "xray", "v2ray", "vless", "reality",
                 "tunnel")  # fmt: skip


def clean(name: str) -> str:
    return str(name or "").strip().lower().rstrip(".")


def zone_of(name: str) -> str:
    return ".".join(clean(name).split(".")[-2:])


def telling_word(name: str) -> Optional[str]:
    """The first word of TELLING_WORDS the first label of `name` contains, or None."""
    first = clean(name).split(".")[0]
    return next((word for word in TELLING_WORDS if word in first), None)


def example_for(name: str, panels: Iterable[Optional[str]] = ()) -> str:
    """Another name of the same zone to suggest: www.<zone>, or the next plain label when
    that is the name itself or the panel's domain."""
    zone, taken = zone_of(name), {clean(name), *(clean(p) for p in panels if p)}
    choices = [f"{label}.{zone}" for label in ("www", "site", "home", "shop")]
    return next((c for c in choices if c not in taken), choices[-1])


def refusal(name: str, panels: Iterable[Optional[str]]) -> Optional[tuple[str, dict]]:
    """(text key, its parameters) when `name` may not be the domain of «Свой домен»: the
    panel's own domain, or a first label with a telling word. None: the name may go."""
    name = clean(name)
    if not name:
        return None
    panels = [clean(p) for p in panels if p]
    if name in panels:
        return "domain.refused.panel", {"example": example_for(name, panels)}
    word = telling_word(name)
    if word is not None:
        return "domain.refused.word", {"word": word, "example": example_for(name, panels)}
    return None


def refused(name: str, panels: Iterable[Optional[str]]) -> bool:
    return refusal(name, panels) is not None


def panel_names(snapshot: object, location: object = None) -> list[str]:
    """The panel's own domains: PANEL_DOMAIN of Remnawave, webDomain of 3x-ui and the name of
    the 3x-ui panel's certificate (K38), which the installer leaves out of webDomain."""
    info = getattr(snapshot, "panel_info", None) or {}
    found = [
        getattr(snapshot, "panel_domain", None),
        info.get("certDomain"),
        getattr(location, "panel_domain", None) if location is not None else None,
    ]
    names: list[str] = []
    for name in found:
        name = clean(str(name or ""))
        if name and name not in names:
            names.append(name)
    return names
