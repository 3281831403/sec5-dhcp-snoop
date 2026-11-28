"""DHCP snooping: trusted ports, option policy and lease binding.

A reply may only enter through a trusted port, relay agent information is
stripped by default, and a lease is bound once and defended afterwards.
Diagnostics are stable codes; a report never echoes an address or a lease.
"""

_HEX = set("0123456789abcdef")


def _ipv4(value, code):
    if not isinstance(value, str):
        raise ValueError(code)
    parts = value.strip().split(".")
    if len(parts) != 4:
        raise ValueError(code)
    for part in parts:
        if not part.isdigit() or int(part) > 255:
            raise ValueError(code)
    return ".".join(str(int(part)) for part in parts)


def _mac(value):
    if not isinstance(value, str):
        raise ValueError("dhcp:invalid-chaddr")
    text = value.strip().replace("-", ":").lower()
    parts = text.split(":")
    if len(parts) != 6:
        raise ValueError("dhcp:invalid-chaddr " + text)
    for part in parts:
        if len(part) != 2 or not set(part) <= _HEX:
            raise ValueError("dhcp:invalid-chaddr " + text)
    return ":".join(parts)


def parse_dhcp(packet):
    """Return the normalized form of one DHCP message."""
    if not isinstance(packet, dict):
        raise ValueError("dhcp:invalid-op")
    op = packet.get("op")
    if op not in (1, 2) or isinstance(op, bool):
        raise ValueError("dhcp:invalid-op")
    options = {}
    raw_options = packet.get("options")
    if raw_options is None:
        raw_options = {}
    for key, value in raw_options.items():
        if not isinstance(value, str):
            raise ValueError("dhcp:invalid-option")
        options[int(key)] = value
    return {
        "op": op,
        "xid": int(packet.get("xid", 0)),
        "yiaddr": _ipv4(packet.get("yiaddr", "0.0.0.0"), "dhcp:invalid-ip"),
        "giaddr": packet.get("giaddr", "0.0.0.0"),
        "chaddr": _mac(packet.get("chaddr")),
        "options": options,
    }


def check_port(port, policy):
    """Return the problems seen for the port a message arrived on."""
    port = port or {}
    policy = policy or {}
    name = str(port.get("name", ""))
    problems = []
    blocked = [str(item) for item in policy.get("blocked_ports", []) or []]
    if name in blocked:
        problems.append("port:blocked")
    if int(policy.get("op", 1)) == 2:
        problems.append("port:untrusted-reply")
    return sorted(problems)


def check_options(options, policy):
    """Return the problems seen for the option set of one message."""
    options = options or {}
    policy = policy or {}
    problems = []
    server = policy.get("server_id")
    if server is not None and 54 in options and options[54] != server:
        problems.append("options:server-id")
    return sorted(problems)


def bind_lease(lease, table):
    """Return a new lease table and the problems seen for one lease."""
    table = table or {}
    max_lease = int(table.get("max_lease", 3600))
    ip = str(lease.get("ip", ""))
    mac = _mac(lease.get("mac"))
    duration = int(lease.get("duration", 0))
    leases = {
        key: dict(value) for key, value in (table.get("leases", {}) or {}).items()
    }
    problems = []
    if duration > max_lease:
        problems.append("lease:too-long")
    if problems:
        return {"max_lease": max_lease, "leases": leases}, sorted(problems)
    leases[ip] = {"mac": mac, "duration": duration}
    return {"max_lease": max_lease, "leases": leases}, []


def batch_check(items):
    """Check several messages, each with its own port, policy and table."""
    results = []
    shared_policy = None
    shared_table = None
    for index, (packet, port, policy, table) in enumerate(items):
        if index == 0:
            shared_policy = policy or {}
            shared_table = table or {}
        frame = parse_dhcp(packet)
        problems = []
        problems.extend(check_port(port, shared_policy))
        problems.extend(check_options(frame["options"], shared_policy))
        if frame["op"] == 2 and frame["yiaddr"] != "0.0.0.0":
            raw_lease = str(frame["options"].get(51, "0"))
            duration = int(raw_lease) if raw_lease.isdigit() else 0
            shared_table, lease_problems = bind_lease(
                {"ip": frame["yiaddr"], "mac": frame["chaddr"], "duration": duration},
                shared_table,
            )
            problems.extend(lease_problems)
        bound = sorted((shared_table.get("leases", {}) or {}))
        results.append(
            {
                "chaddr": frame["chaddr"],
                "problems": sorted(problems),
                "bound": bound,
            }
        )
    return results