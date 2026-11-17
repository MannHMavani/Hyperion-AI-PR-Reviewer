"""
Unit tests for SSRF-hardened transports and subnet filtering in src/pr_review_crew/security/ssrf_transport.py.
Verifies rejection of loopback, private RFC-1918, link-local, CGNAT (RFC-6598), and DNS rebinding vectors.
"""

import os
import sys
import ipaddress
import pytest
import httpx

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.pr_review_crew.security.ssrf_transport import (
    is_ip_forbidden,
    resolve_and_validate_host,
    PinningTransport,
    AsyncPinningTransport,
    SSRFBlockingTransport,
)


def test_is_ip_forbidden_ranges():
    # Forbidden IPs: private, loopback, link-local, reserved, multicast, unspecified, CGNAT
    forbidden_ips = [
        "127.0.0.1",
        "127.0.0.2",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "10.0.0.1",
        "10.255.255.255",
        "192.168.0.1",
        "192.168.1.100",
        "172.16.0.1",
        "172.31.255.255",
        "0.0.0.0",
        "::",
        "100.64.0.1",       # CGNAT start
        "100.100.50.1",     # CGNAT middle
        "100.127.255.254",   # CGNAT end
        "224.0.0.1",       # Multicast
        "240.0.0.1",       # Reserved
    ]
    for ip_str in forbidden_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        assert is_ip_forbidden(ip_obj) is True, f"Expected {ip_str} to be forbidden!"

    # Allowed safe public IPs
    allowed_ips = [
        "8.8.8.8",
        "1.1.1.1",
        "140.82.121.4",     # github.com IP
        "2606:4700:4700::1111",
    ]
    for ip_str in allowed_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        assert is_ip_forbidden(ip_obj) is False, f"Expected {ip_str} to be allowed!"


def test_resolve_and_validate_host_blocks_private():
    import httpcore
    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        resolve_and_validate_host("127.0.0.1", 80)

    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        resolve_and_validate_host("169.254.169.254", 80)

    with pytest.raises(httpcore.ConnectError, match="SSRF blocked"):
        resolve_and_validate_host("100.64.0.1", 80)


def test_resolve_and_validate_host_fails_invalid_dns():
    import httpcore
    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        resolve_and_validate_host("nonexistent.invalid", 80)


@pytest.mark.anyio
async def test_async_pinning_transport_blocks_private_destinations():
    transport = AsyncPinningTransport()
    async with httpx.AsyncClient(transport=transport) as client:
        # Loopback
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            await client.get("http://127.0.0.1:8080")

        # Cloud Metadata
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            await client.get("http://169.254.169.254/latest/meta-data")

        # RFC-1918 Private
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            await client.get("http://10.0.0.1/")

        # CGNAT (RFC-6598)
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            await client.get("http://100.64.1.1/")


def test_sync_pinning_transport_blocks_private_destinations():
    transport = PinningTransport()
    with httpx.Client(transport=transport) as client:
        # Loopback
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            client.get("http://127.0.0.1:8080")

        # Cloud Metadata
        with pytest.raises(httpx.ConnectError, match="SSRF blocked"):
            client.get("http://169.254.169.254/latest/meta-data")


def test_ssrf_blocking_transport_alias_compatibility():
    # Verify SSRFBlockingTransport is an alias of AsyncPinningTransport
    assert SSRFBlockingTransport is AsyncPinningTransport


@pytest.mark.anyio
async def test_async_pinning_backend_connect_tcp_signature_compatibility():
    """Verify AsyncPinningBackend.connect_tcp accepts local_address and delegates to super()."""
    from src.pr_review_crew.security.ssrf_transport import AsyncPinningBackend
    from httpcore._backends.anyio import AnyIOBackend
    from unittest.mock import patch, AsyncMock

    backend = AsyncPinningBackend()
    with patch("src.pr_review_crew.security.ssrf_transport.resolve_and_validate_host", return_value="93.184.216.34"):
        with patch.object(AnyIOBackend, "connect_tcp", new_callable=AsyncMock) as mock_super_connect:
            mock_super_connect.return_value = "mock_stream"
            result = await backend.connect_tcp("example.com", 443, timeout=5.0, local_address="127.0.0.1")
            assert result == "mock_stream"
            mock_super_connect.assert_awaited_once_with(
                host="93.184.216.34",
                port=443,
                timeout=5.0,
                local_address="127.0.0.1",
                socket_options=None,
            )


def test_sync_pinning_backend_connect_tcp_signature_compatibility():
    """Verify PinningSyncBackend.connect_tcp accepts local_address and delegates to super()."""
    from src.pr_review_crew.security.ssrf_transport import PinningSyncBackend
    from httpcore._backends.sync import SyncBackend
    from unittest.mock import patch

    backend = PinningSyncBackend()
    with patch("src.pr_review_crew.security.ssrf_transport.resolve_and_validate_host", return_value="93.184.216.34"):
        with patch.object(SyncBackend, "connect_tcp", return_value="mock_stream") as mock_super_connect:
            result = backend.connect_tcp("example.com", 443, timeout=5.0, local_address="127.0.0.1")
            assert result == "mock_stream"
            mock_super_connect.assert_called_once_with(
                host="93.184.216.34",
                port=443,
                timeout=5.0,
                local_address="127.0.0.1",
                socket_options=None,
            )
