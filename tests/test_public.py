"""Public smoke tests for DHCP snooping."""

from __future__ import annotations

import pytest

from dhcpsnoop import batch_check, check_options, check_port, parse_dhcp


def _packet(**overrides):
    packet = {
        "op": 1,
        "xid": 7,
        "yiaddr": "0.0.0.0",
        "giaddr": "0.0.0.0",
        "chaddr": "AA:BB:CC:00:11:22",
        "options": {53: "1"},
    }
    packet.update(overrides)
    return packet


def test_invalid_relay_address_reports_a_stable_code() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_dhcp(_packet(giaddr="not-an-address"))
    assert str(excinfo.value) == "dhcp:invalid-giaddr"


def test_lease_time_above_the_cap_is_reported() -> None:
    assert check_options({51: "7200"}, {"max_lease": 3600}) == [
        "options:lease-too-long"
    ]
    assert check_options({51: "3600"}, {"max_lease": 3600}) == []


def test_relay_agent_information_is_reported() -> None:
    assert check_options({82: "relay-1"}, {}) == ["options:option82"]
    assert check_options({82: "relay-1"}, {"strip_option82": False}) == []


def test_batch_items_use_their_own_lease_table() -> None:
    port = {"name": "gi1/0/1", "trusted": True}
    items = [
        (_packet(op=2, yiaddr="10.0.0.5", options={53: "5", 51: "600"}), port, {}, {}),
        (_packet(op=2, yiaddr="10.0.0.6", options={53: "5", 51: "600"}), port, {}, {}),
    ]
    assert batch_check(items) == [
        {"chaddr": "aa:bb:cc:00:11:22", "problems": [], "bound": ["10.0.0.5"]},
        {"chaddr": "aa:bb:cc:00:11:22", "problems": [], "bound": ["10.0.0.6"]},
    ]


def test_replies_on_untrusted_ports_are_reported() -> None:
    assert check_port({"name": "gi1/0/1", "trusted": True}, {"op": 2}) == []
    assert check_port({"name": "gi1/0/5", "trusted": False}, {"op": 2}) == [
        "port:untrusted-reply"
    ]
    assert check_port({"name": "gi1/0/5", "trusted": False}, {"op": 1}) == []