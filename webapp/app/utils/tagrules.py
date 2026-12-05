"""
Helpers for YAML-backed search tag rules.
"""

import ipaddress
import logging
import re
from copy import deepcopy
from functools import lru_cache
from threading import RLock
from uuid import UUID

import yaml
from plum_antibodies import validate_tags, validate_term_whitespace

try:
    from .mutils import lowercase_dict, normalized_field_values
    from .search_query import Expression, iter_criteria, map_criteria, tokenize_query
except ImportError:
    from mutils import lowercase_dict, normalized_field_values
    from search_query import Expression, iter_criteria, map_criteria, tokenize_query

logger = logging.getLogger("flask_appbuilder")

TAG_SPLIT_RE = re.compile(r"[\n,]+")


def normalize_rule_uuid(raw_uuid):
    """Return one canonical UUID rule identity or reject missing/malformed input."""
    if not isinstance(raw_uuid, str):
        raise ValueError("Tag rule YAML requires a canonical 'uuid'")
    value = raw_uuid.strip()
    try:
        parsed = UUID(value)
    except ValueError as error:
        raise ValueError("Tag rule YAML requires a canonical 'uuid'") from error
    if str(parsed) != value:
        raise ValueError("Tag rule YAML requires a canonical 'uuid'")
    return value


def normalize_rule_name(raw_name):
    """Return a display name from YAML; names are intentionally non-unique."""
    if not isinstance(raw_name, str):
        raise ValueError("Tag rule YAML requires a non-empty 'name'")
    value = raw_name.strip()
    if not value or len(value) > 256:
        raise ValueError(
            "Tag rule YAML requires a non-empty 'name' up to 256 characters"
        )
    return value


def analyze_header_dependencies(criteria_groups):
    """Analyze compiled criteria for exact and ambiguous HTTP header needs."""
    exact = {}
    ambiguous = []
    for criteria in iter_criteria(criteria_groups):
        for field, values in (criteria or {}).items():
            base, _, modifier = str(field).lower().removeprefix("!").partition(".")
            if base not in ("http_header", "http_headval"):
                continue
            values = values if isinstance(values, list) else [values]
            if base == "http_header" and modifier:
                ambiguous.extend(str(value).strip().lower() for value in values)
                continue
            for value in values:
                candidate = str(value or "").strip().lower()
                if base == "http_headval":
                    candidate = candidate.split(":", 1)[0].strip()
                if candidate and re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9a-z]+", candidate):
                    exact[candidate] = (
                        exact.get(candidate, False) or base == "http_headval"
                    )
    return {"exact": exact, "ambiguous": sorted(set(ambiguous))}


def normalize_tags(tags):
    """
    Validate and normalize tag values through Plum-Antibodies.

    The canonical stored value is namespace:value, for example product:gitlab.
    Invalid or duplicate values raise ``TagValidationError`` before a rule can
    be stored. Legacy tag:namespace:value inputs are collapsed to the canonical
    form by the shared validator.
    """
    return validate_tags(tags or [], allow_empty=True)


def parse_tags_text(tags_value):
    """
    Parse editable tag text or a YAML list into normalized tags.
    """
    if tags_value is None:
        return []
    if isinstance(tags_value, list):
        return normalize_tags(tags_value)

    chunks = []
    for part in TAG_SPLIT_RE.split(str(tags_value)):
        candidate = str(part).strip()
        if candidate:
            chunks.append(candidate)
    return normalize_tags(chunks)


def format_tags_text(tags):
    """
    Serialize tags to the editable newline-separated DB format.
    """
    normalized = parse_tags_text(tags)
    return "\n".join(normalized)


def _validate_rule_operands(query):
    """Check authored terms before the runtime parser normalizes legacy queries."""
    for token in tokenize_query(query):
        if token.kind == "TERM":
            validate_term_whitespace(token.value)


def parse_tag_rule_yaml(yaml_body, *, validate_operands=True):
    """
    Parse a rule YAML. Deletion by UUID may read a legacy query without linting it.
    """
    try:
        payload = yaml.safe_load(yaml_body or "")
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid YAML: {error}") from error

    if not isinstance(payload, dict):
        raise ValueError("Tag rule YAML must be a mapping")

    description = str(payload.get("description") or "").strip()
    rule_uuid = normalize_rule_uuid(payload.get("uuid"))
    name = normalize_rule_name(payload.get("name"))
    query = str(payload.get("query") or "").strip()
    raw_tags = payload.get("tags") or []

    if isinstance(raw_tags, str):
        raw_tags = [raw_tags]
    if not isinstance(raw_tags, list):
        raise ValueError("'tags' must be a YAML list")

    tags = parse_tags_text(raw_tags)
    if not description:
        raise ValueError("Tag rule YAML requires a non-empty 'description'")
    if not query:
        raise ValueError("Tag rule YAML requires a non-empty 'query'")
    if not tags:
        raise ValueError("Tag rule YAML requires at least one tag")
    if validate_operands:
        _validate_rule_operands(query)

    return {
        "uuid": rule_uuid,
        "name": name,
        "description": description,
        "query": query,
        "tags": tags,
    }


def normalize_tag_rule_fields(description, query, tags_value):
    """
    Normalize directly editable DB fields for one tag rule.
    """
    description = str(description or "").strip()
    query = str(query or "").strip()
    tags = parse_tags_text(tags_value)
    if not description:
        raise ValueError("Tag rule requires a non-empty description")
    if not query:
        raise ValueError("Tag rule requires a non-empty search query")
    if not tags:
        raise ValueError("Tag rule requires at least one tag")
    _validate_rule_operands(query)
    return {
        "description": description,
        "query": query,
        "tags": tags,
        "tags_text": format_tags_text(tags),
    }


def validate_search_query(query, *, for_tag_rule=False):
    """
    Validate and compile one search query using the live parser semantics.
    """
    try:
        from ..views import KVSearchView
    except ImportError:
        from views import KVSearchView

    criteria_groups, status, msg_error = KVSearchView().parse_query(
        query, for_tag_rule=for_tag_rule
    )
    if not status:
        raise ValueError(msg_error or "Invalid search query")
    return map_criteria(criteria_groups, lowercase_dict)


_criteria_lock = RLock()


@lru_cache(maxsize=4096)
def _compiled_criteria(query):
    """Share the parser work between header collection and rule evaluation."""
    criteria = validate_search_query(query, for_tag_rule=True)
    uses_body = any(
        field.removeprefix("!").partition(".")[0] == "nse_body"
        for group in iter_criteria(criteria)
        for field in group
    )
    return criteria, uses_body


def compile_tag_rule_definition(name, description, query, tags):
    """Compile one rule. Legacy consumers own their mutable criteria lists."""
    with _criteria_lock:
        criteria, uses_body = _compiled_criteria(query)
    return {
        "name": str(name or description or "").strip(),
        "description": str(description or "").strip(),
        "query": str(query or "").strip(),
        "tags": normalize_tags(tags),
        "criteria_groups": (
            criteria if isinstance(criteria, Expression) else deepcopy(criteria)
        ),
        "uses_nse_body": uses_body,
    }


def compile_tag_rule_records(records):
    """
    Compile active DB-backed tag rule rows, skipping invalid entries.
    """
    compiled_rules = []
    for record in records or []:
        try:
            compiled_rules.append(
                compile_tag_rule_definition(
                    getattr(record, "name", ""),
                    getattr(record, "description", ""),
                    getattr(record, "query", ""),
                    parse_tags_text(getattr(record, "tags", "")),
                )
            )
        except Exception as error:
            logger.warning(
                "Skipping invalid tag rule %s: %s",
                getattr(record, "name", "<unknown>"),
                error,
            )
    return compiled_rules


def nse_output_by_script(source):
    """Read port-script output directly from a raw scan document."""
    outputs = {}
    for port in (source.get("body") or {}).get("ports") or []:
        for script in port.get("scripts") or []:
            name = script.get("id")
            output = script.get("output")
            if isinstance(name, str) and name and isinstance(output, str) and output:
                outputs.setdefault(name.lower(), []).append(output)
    return outputs


def _normalized_document_values(document, field, script_id=""):
    """
    Read one parsed-document field as lowercase comparable strings.
    """
    if field == "ip":
        values = [document.get("ip")]
    elif field == "tag":
        values = []
    elif field == "nse_body":
        outputs = document.get("nse_body", {})
        values = (
            outputs.get(script_id, [])
            if script_id
            else [output for group in outputs.values() for output in group]
        )
    else:
        values = document.get(field, [])

    if not isinstance(values, list):
        values = [values]

    return list(dict.fromkeys(normalized_field_values(values)))


def _document_field_matches(document, field, suffix, value):
    """
    Evaluate one field constraint against one parsed document.
    """
    value = str(value).strip().lower()
    if not value:
        return False

    if field == "net":
        ip_value = str(document.get("ip") or "").strip()
        if not ip_value:
            return False
        try:
            is_inside = ipaddress.ip_address(ip_value) in ipaddress.ip_network(
                value, strict=False
            )
        except ValueError:
            return False
        if suffix in ("not", "nt"):
            return not is_inside
        return is_inside

    script_id = ""
    if field == "nse_body":
        script_id, _, value = value.partition(":")
        value = value.strip()
        if not value:
            return False
    candidates = _normalized_document_values(document, field, script_id)
    if field == "http_headval":
        header, separator, value = value.partition(":")
        if not separator or not value:
            return False
        prefix = header + ":"
        candidates = [
            candidate[len(prefix):]
            for candidate in candidates
            if candidate.startswith(prefix)
        ]
    if suffix in ("like", "lk"):
        return any(value in candidate for candidate in candidates)
    if suffix in ("begin", "bg"):
        return any(candidate.startswith(value) for candidate in candidates)
    if suffix in ("not", "nt"):
        return value not in candidates
    return value in candidates


def document_matches_criteria_groups(document, criteria_groups):
    """
    Return True when one OR group fully matches the parsed document.
    """
    if isinstance(criteria_groups, Expression):
        if criteria_groups.kind == "criteria":
            return document_matches_criteria_groups(
                document, [criteria_groups.criteria()]
            )
        matches = (
            document_matches_criteria_groups(document, child)
            for child in criteria_groups.children
        )
        return all(matches) if criteria_groups.kind == "all" else any(matches)
    for criteria in criteria_groups or []:
        group_matches = True
        for field, values in criteria.items():
            negate = field.startswith("!")
            field = field.removeprefix("!")
            base_field, suffix = (field.split(".", 1) + [""])[:2]
            if not isinstance(values, list):
                values = [values]
            for value in values:
                matches = _document_field_matches(document, base_field, suffix, value)
                if matches == negate:
                    group_matches = False
                    break
            if not group_matches:
                break
        if group_matches:
            return True
    return False


def apply_tag_rules_to_document(parsed_doc, tag_rules=None, *, source=None):
    """
    Return tags computed from matched rules.
    """
    merged_tags = []
    for compiled_rule in tag_rules or []:
        if (
            source is not None
            and compiled_rule.get("uses_nse_body")
            and "nse_body" not in parsed_doc
        ):
            parsed_doc = dict(parsed_doc, nse_body=nse_output_by_script(source))
        if document_matches_criteria_groups(
            parsed_doc, compiled_rule.get("criteria_groups", [])
        ):
            merged_tags.extend(compiled_rule.get("tags", []))
    return normalize_tags(merged_tags)
