"""
Generic utils library
"""

import uuid
import ipaddress

try:
    from .domains import is_hostname_syntax, parse_hostname
except ImportError:
    from domains import is_hostname_syntax, parse_hostname

MAX_SCAN_UNIT_COUNT = 2**63 - 1


def classify_target_is_ip_cidr(value):
    """Classify stored syntax, independently of public-IP admission policy.

    Retain legacy/private-suffix hostnames; reject unclassifiable values rather
    than silently treating corrupt IP strings as FQDNs. Never normalize here.
    """
    if not isinstance(value, str) or not value:
        raise ValueError("Target must be an IP, CIDR or FQDN")
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        if is_hostname_syntax(value):
            return False
        raise ValueError("Target must be an IP, CIDR or FQDN") from None


def is_valid_uuid(value):
    """
    Validate a UID format
    """
    try:
        uuid.UUID(str(value))
        return True
    except ValueError:
        return False


def is_valid_fqdn(hostname, extra_suffixes=()):
    """Validate a hostname with the shared pyfaup parser."""
    return parse_hostname(hostname, extra_suffixes) is not None


def is_valid_ip(value):
    """
    Validate an IP only public ones
    """
    try:
        ip_obj = ipaddress.ip_address(value)
        if ip_obj.is_private:
            return False
        return True
    except ValueError:
        return False


def is_valid_cidr(value):
    """
    Validate a CIDR (IPv4 or IPv6) also only public
    """
    try:
        net = ipaddress.ip_network(value, strict=False)
        # Exclude private networks
        if net.is_private:
            return False
        return True
    except ValueError:
        return False


def is_valid_ip_or_cidr(value: str):
    """
    Validate an IP or CIDR.
    Returns the normalized IP or network string if public, else False.
    """
    try:
        # try as IP
        ip_obj = ipaddress.ip_address(value)
        if ip_obj.is_private:
            return False
        return str(ip_obj)
    except ValueError:
        pass

    try:
        # try as network (CIDR)
        net = ipaddress.ip_network(value, strict=False)
        if net.is_private:
            return False
        return str(net)
    except ValueError:
        return False


def compute_scan_unit_count(value: str) -> int:
    """
    Return the number of concrete scan units represented by a target value.

    FQDNs and single IPs count as one unit. CIDR ranges count by address count.
    The value is capped to SQLite's signed integer range for very large IPv6
    networks.
    """
    value = str(value or "").strip().rstrip(".")
    if not value:
        return 1

    try:
        ipaddress.ip_address(value)
        return 1
    except ValueError:
        pass

    try:
        return min(
            int(ipaddress.ip_network(value, strict=False).num_addresses),
            MAX_SCAN_UNIT_COUNT,
        )
    except ValueError:
        return 1


def compute_scan_unit_count_list(values: str) -> int:
    """
    Return the scan-unit count for a comma-separated job target list.
    """
    total = 0
    for value in str(values or "").split(","):
        value = value.strip()
        if not value:
            continue
        total = min(total + compute_scan_unit_count(value), MAX_SCAN_UNIT_COUNT)
    return max(total, 1)


def get_country(value):
    """
    GeoIP
    #TODO the Code
    """
    _ = value
    return "WW"


def flat_marsh_error(err_msg):
    """
    Flatten a Marshmallow error validation message
    """
    for key, value in err_msg.items():
        if isinstance(value, list) and len(value) > 0:
            return f"{value[0]} in {key}"


def package_list(source, size):
    """
    return chunk of lists
    """
    return [source[i : i + size] for i in range(0, len(source), size)]


def normalized_field_values(values):
    """Yield nonempty field strings in the form used for indexing and matching."""
    for value in values:
        if value is not None:
            text = str(value).strip().lower()
            if text:
                yield text


def lowercase_dict(input_dict):
    """
    Lowercase_values of dict of list

    :param input_dict: Description
    """
    # lowercase strings and lists of strings
    output_dict = {}
    for key, value in input_dict.items():
        if isinstance(value, list):
            output_dict[key] = [element.lower() for element in value]
        elif isinstance(value, str):
            output_dict[key] = value.lower()
        else:
            output_dict[key] = value
    return output_dict
