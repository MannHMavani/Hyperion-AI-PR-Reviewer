"""
SSRF-Hardened Network Transports with Socket Pinning and Strict Subnet Filtering.
Eliminates Time-of-Check to Time-of-Use (TOCTOU) DNS Rebinding vulnerabilities
by forcing underlying sync/async TCP socket connections directly to pre-resolved, validated IPs.
"""

import ipaddress
import socket
import typing
import anyio
import httpcore
from httpcore._backends.sync import SyncBackend, SyncStream
from httpcore._backends.anyio import AnyIOBackend, AnyIOStream
import httpx

# Subnet for Carrier-Grade NAT (RFC 6598) frequently used for cloud internal VPCs
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def is_ip_forbidden(ip_obj: typing.Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """
    Checks if an IP address belongs to a forbidden range:
    private (RFC 1918 / RFC 4193), loopback (127.0.0.0/8, ::1),
    link-local (169.254.0.0/16, fe80::/10), reserved, multicast,
    unspecified (0.0.0.0, ::), or Carrier-Grade NAT (100.64.0.0/10).
    """
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        return True

    # Carrier-Grade NAT (RFC 6598) check for IPv4
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True

    return False


def resolve_and_validate_host(host: str, port: int) -> str:
    """
    Resolves hostname via socket.getaddrinfo (supporting both IPv4 and IPv6)
    and strictly validates that EVERY returned IP is non-private and safe.
    Returns the first verified IP address for socket pinning.
    """
    try:
        addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except Exception as exc:
        raise httpcore.ConnectError(f"DNS resolution failed for '{host}': {exc}")

    if not addr_info:
        raise httpcore.ConnectError(f"No IP addresses resolved for host '{host}'")

    first_ip = None
    for entry in addr_info:
        resolved_ip = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
        except ValueError:
            raise httpcore.ConnectError(f"Invalid resolved IP '{resolved_ip}' for host '{host}'")

        if is_ip_forbidden(ip_obj):
            raise httpcore.ConnectError(
                f"SSRF blocked: Hostname '{host}' resolved to forbidden IP '{resolved_ip}'"
            )

        if first_ip is None:
            first_ip = resolved_ip

    return first_ip


class PinningSyncBackend(SyncBackend):
    """Sync network backend that forces connection directly to the pre-resolved, validated IP."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable = None,
    ) -> httpcore.NetworkStream:
        pinned_ip = resolve_and_validate_host(host, port)
        address = (pinned_ip, port)
        source_address = None if local_address is None else (local_address, 0)
        sock = socket.create_connection(address, timeout, source_address=source_address)
        if socket_options:
            for option in socket_options:
                sock.setsockopt(*option)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return SyncStream(sock)


class AsyncPinningBackend(AnyIOBackend):
    """Async network backend that forces connection directly to the pre-resolved, validated IP."""

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable = None,
    ) -> httpcore.AsyncNetworkStream:
        pinned_ip = resolve_and_validate_host(host, port)
        stream = await anyio.connect_tcp(pinned_ip, port, local_address=local_address)
        return AnyIOStream(stream)


class PinningTransport(httpx.HTTPTransport):
    """
    SSRF-hardened HTTPTransport that enforces DNS resolution validation and forces
    TCP connection directly to the verified IP address, preventing DNS rebinding (TOCTOU) attacks.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("verify", True)
        super().__init__(*args, **kwargs)
        self._pool._network_backend = PinningSyncBackend()


class AsyncPinningTransport(httpx.AsyncHTTPTransport):
    """
    SSRF-hardened AsyncHTTPTransport that enforces DNS resolution validation and forces
    TCP connection directly to the verified IP address, preventing DNS rebinding (TOCTOU) attacks.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("verify", True)
        super().__init__(*args, **kwargs)
        self._pool._network_backend = AsyncPinningBackend()


# Backward-compatible alias for existing imports in tools and authentication handlers
SSRFBlockingTransport = AsyncPinningTransport
