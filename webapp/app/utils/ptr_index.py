"""Timestamped PTR evidence shared by capture writers and search readers."""

import ipaddress


def ptr_history_key(ip):
    """Keep equivalent IPv6 spellings on the same host timeline."""
    return f"ip_ptr_seen:{ipaddress.ip_address(ip)}"


def merge_ptr_history(*histories):
    """Keep the greatest observation timestamp for each name."""
    merged = {}
    for history in histories:
        for name, seen in history.items():
            merged[name] = max(merged.get(name, -1), int(seen))
    return merged


def queue_ptr_history(pipe, uid, ip, history):
    """Write all directions of the PTR index in the capture transaction."""
    if history:
        pipe.hset(f"ptr_seen:{uid}", mapping=history)
        pipe.zadd(
            ptr_history_key(ip),
            {f"{uid}|{name}": seen for name, seen in history.items()},
        )
        for name in history:
            pipe.sadd(f"ptr:{name}", uid)


def read_ptr_history(client, ip):
    """Return unique names in descending observation order, then by name."""
    history = {}
    for member, score in client.zrange(ptr_history_key(ip), 0, -1, withscores=True):
        name = member.partition("|")[2]
        history[name] = max(history.get(name, -1), int(score))
    return [
        {"name": name, "last_seen": seen if seen >= 0 else None}
        for name, seen in sorted(history.items(), key=lambda item: (-item[1], item[0]))
    ]


def read_latest_ptrs(client, ips):
    """Read every name tied at the newest observation time for each IP."""
    ips = list(dict.fromkeys(ips))
    if not ips:
        return {}
    pipe = client.pipeline(transaction=False)
    for ip in ips:
        pipe.zrange(ptr_history_key(ip), -1, -1, withscores=True)
    observed = {ip: tail[0][1] for ip, tail in zip(ips, pipe.execute()) if tail}
    if not observed:
        return {}
    for ip, seen in observed.items():
        pipe.zrangebyscore(ptr_history_key(ip), seen, seen)
    return {
        ip: {member.partition("|")[2] for member in members}
        for ip, members in zip(observed, pipe.execute())
    }
