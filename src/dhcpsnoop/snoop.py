"""DHCP snooping: trusted ports, option policy and lease binding.

A reply may only enter through a trusted port, relay agent information is
stripped by default, and a lease is bound once and defended afterwards.
Diagnostics are stable codes; a report never echoes an address or a lease.
"""

import copy

_HEX = set("0123456789abcdef")
_DIGITS = set("0123456789")

_KNOWN_OPTIONS = {1, 3, 6, 51, 53, 54, 55, 66, 67, 82}

_MAX_OPTION_VALUE = 255


def _is_digits(value):
    return isinstance(value, str) and bool(value) and set(value) <= _DIGITS


def _ipv4(value, code):
    """Normalize a dotted-decimal IPv4 address, dropping leading zeroes."""
    if not isinstance(value, str):
        raise ValueError(code)
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(code)
    for part in parts:
        if not _is_digits(part):
            raise ValueError(code)
        if int(part) > 255:
            raise ValueError(code)
    return ".".join(str(int(part)) for part in parts)


def _mac(value):
    """Normalize a hardware address to lowercase colon-separated hex pairs."""
    code = "dhcp:invalid-chaddr"
    if not isinstance(value, str):
        raise ValueError(code)
    parts = value.replace("-", ":").lower().split(":")
    if len(parts) != 6:
        raise ValueError(code)
    for part in parts:
        if len(part) != 2 or not set(part) <= _HEX:
            raise ValueError(code)
    return ":".join(parts)


def _option_code(key):
    """Normalize an option key to its integer code."""
    code = "dhcp:invalid-option"
    if isinstance(key, bool):
        raise ValueError(code)
    if isinstance(key, int):
        number = key
    elif _is_digits(key):
        number = int(key)
    else:
        raise ValueError(code)
    if number < 0:
        raise ValueError(code)
    return number


def _option_values(options):
    """Return the option set keyed by integer code, ignoring bad keys."""
    if not isinstance(options, dict):
        return {}
    values = {}
    for key, value in options.items():
        try:
            code = _option_code(key)
        except ValueError:
            continue
        values[code] = value if isinstance(value, str) else str(value)
    return values


def _policy_int(policy, names, default):
    """Read the first present integer setting from a policy."""
    for name in names:
        if name in policy:
            try:
                return int(policy[name])
            except (TypeError, ValueError):
                return default
    return default


def _policy_codes(policy, names):
    """Read the first present option-code collection from a policy."""
    raw = []
    for name in names:
        if name in policy:
            raw = policy[name]
            break
    if isinstance(raw, dict):
        raw = list(raw)
    elif raw is None:
        raw = []
    elif not isinstance(raw, (list, tuple, set, frozenset)):
        raw = [raw]
    codes = set()
    for item in raw:
        try:
            codes.add(_option_code(item))
        except ValueError:
            continue
    return codes


def _policy_names(policy, names):
    """Read the first present port-name collection from a policy."""
    raw = []
    for name in names:
        if name in policy:
            raw = policy[name]
            break
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set, frozenset)):
        return [str(item) for item in raw]
    return [str(raw)]


def _xid(value):
    code = "dhcp:invalid-xid"
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if _is_digits(value):
        return int(value)
    raise ValueError(code)


def parse_dhcp(packet):
    """Return the normalized form of one DHCP message."""
    if not isinstance(packet, dict):
        raise ValueError("dhcp:invalid-op")
    op = packet.get("op")
    if type(op) is not int or op not in (1, 2):
        raise ValueError("dhcp:invalid-op")
    raw_options = packet.get("options")
    if raw_options is None:
        raw_options = {}
    if not isinstance(raw_options, dict):
        raise ValueError("dhcp:invalid-option")
    options = {}
    for key, value in raw_options.items():
        code = _option_code(key)
        if not isinstance(value, str):
            raise ValueError("dhcp:invalid-option")
        if len(value) > _MAX_OPTION_VALUE:
            raise ValueError("dhcp:invalid-option")
        options[code] = value
    return {
        "op": op,
        "xid": _xid(packet.get("xid", 0)),
        "yiaddr": _ipv4(packet.get("yiaddr", "0.0.0.0"), "dhcp:invalid-ip"),
        "giaddr": _ipv4(packet.get("giaddr", "0.0.0.0"), "dhcp:invalid-giaddr"),
        "chaddr": _mac(packet.get("chaddr")),
        "options": options,
    }


def check_port(port, policy):
    """Return the problems seen for the port a message arrived on."""
    port = port if isinstance(port, dict) else {}
    policy = policy if isinstance(policy, dict) else {}
    name = str(port.get("name", ""))
    problems = []

    blocked = set(_policy_names(policy, ("blocked_ports", "blocked_port_list")))
    if name in blocked:
        problems.append("port:blocked")

    trusted = bool(port.get("trusted", False))
    trusted_ports = set(
        _policy_names(policy, ("trusted_ports", "trusted_port_list"))
    )
    if name in trusted_ports:
        trusted = True

    try:
        is_reply = int(policy.get("op", 1)) == 2
    except (TypeError, ValueError):
        is_reply = False
    if is_reply and not trusted:
        problems.append("port:untrusted-reply")
    return sorted(problems)


def check_options(options, policy):
    """Return the problems seen for the option set of one message."""
    options = options if isinstance(options, dict) else {}
    policy = policy if isinstance(policy, dict) else {}
    values = _option_values(options)
    problems = []

    if 82 in values and policy.get("strip_option82", True):
        problems.append("options:option82")

    server = policy.get("server_id")
    if server is not None and 54 in values and values[54] != server:
        problems.append("options:server-id")

    if 51 in values:
        lease = values[51]
        if not _is_digits(lease):
            problems.append("options:lease-invalid")
        else:
            max_lease = _policy_int(policy, ("max_lease", "max_lease_time"), 3600)
            if int(lease) > max_lease:
                problems.append("options:lease-too-long")

    max_length = _policy_int(
        policy,
        (
            "max_option_length",
            "max_option_value_length",
            "option_max_length",
            "max_value_length",
            "max_length",
        ),
        _MAX_OPTION_VALUE,
    )
    if any(len(value) > max_length for value in values.values()):
        problems.append("options:length")

    allowed = _policy_codes(
        policy,
        (
            "allowed_options",
            "allow_options",
            "allowed_option_codes",
            "extra_options",
            "additional_options",
        ),
    )
    if any(code not in _KNOWN_OPTIONS and code not in allowed for code in values):
        problems.append("options:unknown")

    return sorted(set(problems))


def _same_mac(left, right):
    if not isinstance(left, str):
        return False
    try:
        return _mac(left) == right
    except ValueError:
        return left == right


def _duration(value):
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if _is_digits(value):
        return int(value)
    return 0


def bind_lease(lease, table):
    """Return a new lease table and the problems seen for one lease."""
    lease = lease if isinstance(lease, dict) else {}
    table = table if isinstance(table, dict) else {}
    max_lease = _policy_int(table, ("max_lease",), 3600)
    ip = _ipv4(lease.get("ip", ""), "dhcp:invalid-ip")
    mac = _mac(lease.get("mac"))
    duration = _duration(lease.get("duration", 0))

    raw_leases = table.get("leases")
    if not isinstance(raw_leases, dict):
        raw_leases = {}
    leases = {key: copy.deepcopy(value) for key, value in raw_leases.items()}

    problems = []
    if duration > max_lease:
        problems.append("lease:too-long")
    elif ip in leases:
        existing = leases[ip]
        existing_mac = existing.get("mac") if isinstance(existing, dict) else None
        if not _same_mac(existing_mac, mac):
            problems.append("lease:conflict")
        else:
            if not isinstance(existing, dict):
                existing = {"mac": mac}
            existing["duration"] = duration
            leases[ip] = existing
    else:
        leases[ip] = {"mac": mac, "duration": duration}

    result = {key: copy.deepcopy(value) for key, value in table.items()}
    result["max_lease"] = max_lease
    result["leases"] = leases
    return result, sorted(problems)


def batch_check(items):
    """Check several messages, each with its own port, policy and table."""
    results = []
    for packet, port, policy, table in items:
        frame = parse_dhcp(packet)
        policy = policy if isinstance(policy, dict) else {}

        port_policy = dict(policy)
        port_policy["op"] = frame["op"]
        problems = []
        problems.extend(check_port(port, port_policy))
        problems.extend(check_options(frame["options"], policy))

        current_table = table if isinstance(table, dict) else {}
        if frame["op"] == 2 and frame["yiaddr"] != "0.0.0.0":
            raw = frame["options"].get(51, "0")
            duration = int(raw) if _is_digits(raw) else 0
            current_table, lease_problems = bind_lease(
                {"ip": frame["yiaddr"], "mac": frame["chaddr"], "duration": duration},
                current_table,
            )
            problems.extend(lease_problems)

        raw_leases = current_table.get("leases")
        if not isinstance(raw_leases, dict):
            raw_leases = {}
        bound = sorted(str(key) for key in raw_leases)
        results.append(
            {
                "chaddr": frame["chaddr"],
                "problems": sorted(set(problems)),
                "bound": bound,
            }
        )
    return results
