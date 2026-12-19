"""Client-IP helpers (Phase 11). Honeypot attribution is only as good as the source address."""
from __future__ import annotations


def parse_client_ip(peer_ip: str | None, forwarded_for: str | None, trusted_proxy_count: int) -> str:
    """Return the client address.

    ``trusted_proxy_count`` is the number of reverse proxies that append to X-Forwarded-For.
    With 0 (default) the header is ignored entirely so it cannot be spoofed by a client.
    With N, the entry N hops from the right is the address seen by the outermost trusted proxy.
    """
    peer = (peer_ip or "unknown").strip()
    if trusted_proxy_count <= 0 or not forwarded_for:
        return peer
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    if len(hops) < trusted_proxy_count:
        return peer
    return hops[-trusted_proxy_count][:64]


def client_ip(request) -> str:
    from app.config import settings

    peer = request.client.host if request.client else None
    return parse_client_ip(peer, request.headers.get("x-forwarded-for"), settings.trusted_proxy_count)
