"""
 .--. .-..-..-.                     .-.
: .--': :: :: :                     : :
: : _ : :: :: :       .--.  .--.  .-' : .--.
: :; :: :; :: :      '  ..'' .; :' .; :' '_.'
`.__.'`.__.':_;      `.__.'`.__.'`.__.'`.__.'

This module contains all code related to the GUI.
"""

import calendar
import csv
from datetime import datetime, timedelta, timezone
from functools import partial
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shlex
import threading
import time
import uuid
import zipfile
import yaml

from flask import render_template, redirect, make_response, send_file, flash, url_for, g
from flask import request, jsonify, abort, current_app
from flask_appbuilder import BaseView
from flask_appbuilder import ModelView, action, has_access
from flask_appbuilder.api import expose
from flask_appbuilder.filemanager import FileManager
from flask_appbuilder.models.sqla.interface import SQLAInterface
from flask_appbuilder.widgets import ListWidget
from flask_appbuilder.security.decorators import permission_name
from flask_login import current_user
from flask_wtf import FlaskForm
from flask_wtf.csrf import generate_csrf, validate_csrf
from flask_wtf.file import FileField, FileAllowed
from markupsafe import Markup, escape
from meilisearch import Client
from meilisearch.errors import MeilisearchApiError
import requests
from redis.exceptions import RedisError

from sqlalchemy import String, cast, or_
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash
from wtforms import (
    BooleanField,
    StringField,
    TextAreaField,
    SubmitField,
    Field,
    ValidationError,
    SelectField,
)
from wtforms.validators import Optional, NumberRange
from wtforms.widgets import html_params
from app import app
from .models import (
    Bots,
    Targets,
    Jobs,
    ApiKeys,
    Nses,
    TagRules,
    Reports,
    Protos,
    CollectedHeaders,
    ScanProfiles,
    Ports,
    TargetScanStates,
    ScanProfileCycles,
    FilteredScanTargets,
    ensure_default_collected_headers,
    ensure_rule_required_headers,
    is_valid_http_header_name,
)
from .utils.mutils import is_valid_uuid, is_valid_ip, is_valid_cidr
from .utils.mutils import is_valid_ip_or_cidr, is_valid_fqdn
from .utils.kvrocks import KVrocksIndexer
from .utils.index_generations import (
    generation_identity,
    reader_generation,
    restore_reader_generation,
)
from .utils.index_activity import (
    prioritized_read as pinned_read,
    prioritized_search,
    pacing_status,
)
from .utils.index_reconciliation import reconciliation_status, state_directory
from .utils.index_retry import transient_error
from .utils.ip_links import port_web_scheme
from .utils.cipher_audit import cipher_audit_display
from .utils.scanner_reports import display_scripts, report_engine
from .utils.ptr_index import read_latest_ptrs, read_ptr_history
from .utils.detection_stats import OVERVIEW_FILE, read_snapshot
from .utils.scan_stats import PERIODS, activity_series, ingestion_series
from .utils import requested_history
from .utils.requested_search import RequestedMatches
from .utils.search_debug import profile_search_page
from .utils.search_limit import LimitedIPSearch, split_result_limit
from .utils.search_query import (
    compile_query,
    parse_nse_body_term,
    tokenize_query,
)
from .utils.search_plan import CandidatePlanner, build_plan
from .utils.search_existence import BATCH_SIZE, evaluate_observation_batch, plan_terms
from .utils.filtered_query import compile_filtered_query
from .utils.filtered_scans import (
    _matching_ports,
    first_scan_candidate,
    filtered_candidates,
    filter_progress,
)
from .utils.scan_ports import DIRECT_PORT_FIELDS, proven_indexed_ports, read_scan_ports
from .utils.scan_port_backfill import scan_port_backfill_status
from ptrclassify import PTRClassifier
from .utils.search_timestamps import search_timestamps
from .utils.resolved_export import csv_cell, write_resolved_csv
from .utils.report_query import validate_report_query
from .utils.network_enrichment import refresh_target_network
from .utils.ip_whois import WhoisLookupError, lookup_domain_whois
from .utils.enrichment_cache import (
    network_whois,
    passive_dns as cached_passive_dns,
    passive_dns_enabled,
    PassiveDNSError,
    ip_information,
)
from .utils.lookup_cache import cache_metadata, LookupBusy
from .utils.ip2asn import parse_network_information, target_type
from .utils.pdns_resolve import add_resolve_tokens, verify_resolve_token, resolve_a
from .utils.tagrules import (
    compile_tag_rule_records,
    compile_tag_rule_definition,
    normalize_tags,
    normalize_tag_rule_fields,
)
from .utils.tag_runtime import notify_rule_change
from .utils.reports import (
    build_report_markdown,
    compute_new_open_ports,
    collect_report_ports,
    collect_report_passive_dns_fqdns,
    collect_report_ptr_fqdns,
    collect_report_requested_fqdns,
    collect_report_tags,
    compute_next_report_run,
    compute_report_interval,
    compute_report_ptr_cutoff,
    compute_previous_report_interval,
    datetime_to_epoch,
    generate_report_pdf,
    normalize_report_fields,
    render_report_markdown_html,
    send_report_markdown,
)
from .utils.scan_cycles import (
    reconcile_scanprofile_cycle,
    release_orphaned_scan_states_for_profile,
)
from .utils.timeutils import ensure_utc_naive, utcnow_iso, utcnow_naive


from . import appbuilder, db

logger = logging.getLogger("flask_appbuilder")
ptr_classifier = PTRClassifier()
EXPORT_JOB_STATES = {}
EXPORT_JOB_STATES_LOCK = threading.Lock()
RESOLVED_EXPORT_SLOTS = threading.BoundedSemaphore(2)
SEARCH_SESSION_STATES = {}
SEARCH_SESSION_STATES_LOCK = threading.Lock()
REPORT_PREVIEW_STATES = {}
REPORT_PREVIEW_STATES_LOCK = threading.Lock()
REPORT_PREVIEW_RETENTION_SECONDS = 1800
TAG_REINDEX_STATES = {}
TAG_REINDEX_STATES_LOCK = threading.Lock()
TAG_REINDEX_STALE_SECONDS = 300


def _tag_reindex_owner_alive(state):
    """Return whether the process recorded for a reindex is still alive."""
    try:
        pid = int(state.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _tag_reindex_is_stale(state):
    """Detect an interrupted shared reindex without trusting its stale flag."""
    if not state or state.get("status") != "running":
        return False
    if not _tag_reindex_owner_alive(state):
        return True
    heartbeat = state.get("heartbeat_at")
    if not heartbeat:
        return False
    try:
        heartbeat_at = datetime.fromisoformat(str(heartbeat).replace("Z", "+00:00"))
        if heartbeat_at.tzinfo is None:
            heartbeat_at = heartbeat_at.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - heartbeat_at).total_seconds()
    except (TypeError, ValueError):
        return False
    return age > TAG_REINDEX_STALE_SECONDS


def cleanup_report_preview_states():
    """
    Drop old preview jobs kept only to serve a finished preview once.
    """
    cutoff = time.time() - REPORT_PREVIEW_RETENTION_SECONDS
    with REPORT_PREVIEW_STATES_LOCK:
        old_job_ids = [
            job_id
            for job_id, state in REPORT_PREVIEW_STATES.items()
            if state.get("created_at", 0) < cutoff
        ]
        for job_id in old_job_ids:
            REPORT_PREVIEW_STATES.pop(job_id, None)


def set_report_preview_state(job_id, **updates):
    """
    Update one async report preview state.
    """
    updates["updated_at"] = time.time()
    with REPORT_PREVIEW_STATES_LOCK:
        state = REPORT_PREVIEW_STATES.setdefault(job_id, {})
        state.update(updates)
        return dict(state)


def get_report_preview_state(job_id):
    """
    Return a copy of one async report preview state.
    """
    with REPORT_PREVIEW_STATES_LOCK:
        state = REPORT_PREVIEW_STATES.get(job_id)
        return dict(state) if state else None


def build_priority_field(label="Priority"):
    """
    Shared priority field limited to the five supported queues: 0, 1, 2, 3, 4.
    """
    return SelectField(
        label,
        coerce=int,
        choices=[
            (0, "0 - Background"),
            (1, "1 - Low"),
            (2, "2 - Normal"),
            (3, "3 - High"),
            (4, "4 - Urgent"),
        ],
        validators=[
            Optional(),
            NumberRange(min=0, max=4, message="Priority must be between 0 and 4"),
        ],
        default=0,
    )


class ScanFrequencyField(StringField):
    """Edit a minute-backed scan interval as minutes or whole days."""

    def process_data(self, value):
        """Show exact day multiples compactly; keep other values in minutes."""
        if value is None:
            self.data = None
            return
        minutes = int(value)
        self.data = (
            f"{minutes // 1440}d"
            if minutes >= 1440 and minutes % 1440 == 0
            else str(minutes)
        )

    def process_formdata(self, valuelist):
        """Convert submitted values to minutes before FAB writes the model."""
        raw = valuelist[0].strip() if valuelist else ""
        self.data = raw
        value = raw.lower()
        days = value.endswith("d")
        number = value[:-1] if days else value
        if not number.isascii() or not number.isdecimal() or int(number) <= 0:
            raise ValueError("Enter positive minutes (90) or days (15d).")
        minutes = int(number) * (1440 if days else 1)
        if minutes > 2**63 - 1:
            raise ValueError("Scan frequency is too large.")
        self.data = minutes


def normalize_priority(item):
    """
    Apply the supported priority range server-side as a last safety net.
    """
    if getattr(item, "priority", None) is None:
        item.priority = 0
    item.priority = int(item.priority)
    if item.priority < 0 or item.priority > 4:
        raise ValueError("Priority must be between 0 and 4")
    return item.priority


class RemoteSelect2ManyWidget:
    """
    Render a multiple select fed by remote Select2 calls.
    """

    def __init__(self, endpoint, placeholder="Select Value"):
        self.endpoint = endpoint
        self.placeholder = placeholder

    def __call__(self, field, **kwargs):
        kwargs.setdefault("id", field.id)
        kwargs.setdefault("name", field.name)
        kwargs["class"] = "plum-select2-remote form-control"
        kwargs["multiple"] = "multiple"
        kwargs["data-placeholder"] = self.placeholder
        endpoint = self.endpoint
        if not endpoint.startswith("/"):
            endpoint = url_for(endpoint)
        kwargs["data-remote-url"] = endpoint

        options = []
        for value, label in field.selected_options():
            options.append(
                f'<option value="{escape(value)}" selected="selected">{escape(label)}</option>'
            )

        return Markup(f"<select {html_params(**kwargs)}>{''.join(options)}</select>")


class RemoteSelect2Widget:
    """
    Render a single select fed by remote Select2 calls.
    """

    def __init__(self, endpoint, placeholder="Select Value"):
        self.endpoint = endpoint
        self.placeholder = placeholder

    def __call__(self, field, **kwargs):
        kwargs.setdefault("id", field.id)
        kwargs.setdefault("name", field.name)
        kwargs["class"] = "plum-select2-remote form-control"
        kwargs["data-placeholder"] = self.placeholder
        endpoint = self.endpoint
        if not endpoint.startswith("/"):
            endpoint = url_for(endpoint)
        kwargs["data-remote-url"] = endpoint

        options = ['<option value=""></option>']
        for value, label in field.selected_options():
            options.append(
                f'<option value="{escape(value)}" selected="selected">{escape(label)}</option>'
            )

        return Markup(f"<select {html_params(**kwargs)}>{''.join(options)}</select>")


class RemoteRelatedMultipleField(Field):
    """
    Lightweight remote-loaded relation field for many-to-many selections.
    """

    def __init__(
        self,
        label=None,
        validators=None,
        datamodel=None,
        col_name=None,
        endpoint=None,
        **kwargs,
    ):
        super().__init__(label, validators, **kwargs)
        self.datamodel = datamodel
        self.col_name = col_name
        self._invalid_formdata = []
        self.widget = RemoteSelect2ManyWidget(endpoint)

    def _get_related_interface(self):
        return self.datamodel.get_related_interface(self.col_name)

    def process_data(self, value):
        self.data = list(value) if value else []

    def process_formdata(self, valuelist):
        rel_datamodel = self._get_related_interface()
        self._invalid_formdata = []
        if not valuelist:
            self.data = []
            return

        items = []
        for raw_value in valuelist:
            obj = rel_datamodel.get(raw_value)
            if obj is None:
                self._invalid_formdata.append(raw_value)
            else:
                items.append(obj)
        self.data = items

    def pre_validate(self, form):
        if self._invalid_formdata:
            raise ValidationError("Not a valid choice")

    def selected_options(self):
        rel_datamodel = self._get_related_interface()
        for obj in self.data or []:
            yield str(rel_datamodel.get_pk_value(obj)), str(obj)


class RemoteRelatedField(Field):
    """
    Lightweight remote-loaded relation field for single-value selections.
    """

    def __init__(
        self,
        label=None,
        validators=None,
        datamodel=None,
        col_name=None,
        endpoint=None,
        **kwargs,
    ):
        super().__init__(label, validators, **kwargs)
        self.datamodel = datamodel
        self.col_name = col_name
        self._invalid_formdata = []
        self.widget = RemoteSelect2Widget(endpoint)

    def _get_related_interface(self):
        return self.datamodel.get_related_interface(self.col_name)

    def process_data(self, value):
        if not value:
            self.data = None
            return

        if hasattr(value, "__table__"):
            self.data = value
            return

        rel_datamodel = self._get_related_interface()
        lookup_value = int(value) if str(value).isdigit() else value
        self.data = rel_datamodel.get(lookup_value)

    def process_formdata(self, valuelist):
        rel_datamodel = self._get_related_interface()
        self._invalid_formdata = []

        raw_value = None
        for candidate in valuelist or []:
            candidate = str(candidate).strip()
            if candidate:
                raw_value = candidate
                break

        if raw_value is None:
            self.data = None
            return

        lookup_value = int(raw_value) if raw_value.isdigit() else raw_value
        obj = rel_datamodel.get(lookup_value)
        if obj is None:
            self._invalid_formdata.append(raw_value)
            self.data = None
            return

        self.data = obj

    def pre_validate(self, form):
        if self._invalid_formdata:
            raise ValidationError("Not a valid choice")

    def selected_options(self):
        rel_datamodel = self._get_related_interface()
        if self.data is None:
            return
        yield str(rel_datamodel.get_pk_value(self.data)), str(self.data)


def get_job_uid(pk):
    """
    For Jinja and ajax queries, get a UID from ID
    """
    result = db.session.query(Jobs.uid).filter(Jobs.id == pk).scalar()
    return result


def masscan_banner_agent_available():
    """Check recent startup inventories for profile configuration feedback."""
    return ScanProfiles.banner_agent_available(db.session)


def blocked_masscan_banner_profiles():
    """Warn about existing banner profiles when their scanner capacity disappears."""
    return (
        not masscan_banner_agent_available()
        and db.session.query(ScanProfiles.id)
        .filter(
            ScanProfiles.scan_tool == "masscan", ScanProfiles.detect_protocol == True
        )
        .first()
        is not None
    )


def get_target_value(pk):
    """
    For Jinja and ajax queries, build the structured search query for a target.
    """
    result = db.session.query(Targets.value).filter(Targets.id == pk).scalar()
    if not result:
        return ""

    normalized_target = is_valid_ip_or_cidr(result)
    if normalized_target:
        if "/" in normalized_target:
            return f"net:{normalized_target}"
        return f"ip:{normalized_target}"

    normalized_fqdn = str(result).strip().rstrip(".").lower()
    return f"fqdn_requested:{normalized_fqdn}"


def get_target_requested_hostname(pk):
    """
    Return the target FQDN when the target is a requested hostname.
    """
    result = db.session.query(Targets.value).filter(Targets.id == pk).scalar()
    if not result:
        return ""

    target_value = str(result).strip().rstrip(".").lower()
    if is_valid_fqdn(target_value, app.config.get("TLDADD", ())):
        return target_value
    return ""


def _format_datetime_for_ui(value):
    """
    Render datetimes consistently on helper-backed templates.
    """
    value = ensure_utc_naive(value)
    if value is None:
        return None
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _format_scan_duration(last_scan, previous_scan):
    """
    Compute a human-readable duration from two timestamps.
    """
    last_scan = ensure_utc_naive(last_scan)
    previous_scan = ensure_utc_naive(previous_scan)
    if not last_scan or not previous_scan:
        return "∞"

    diff = last_scan - previous_scan
    total_seconds = int(diff.total_seconds())
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)

    if hours:
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    if minutes:
        return f"{minutes:02d}:{seconds:02d}"
    return f"{seconds}s"


def get_target_profile_stats(pk):
    """
    Return the effective profile runtime stats for one target.
    """
    target = db.session.query(Targets).filter(Targets.id == pk).one_or_none()
    if target is None:
        return []

    profiles = {profile.id: profile for profile in target.scanprofiles}
    apply_all_profiles = (
        db.session.query(ScanProfiles)
        .filter(ScanProfiles.apply_to_all == True)
        .order_by(ScanProfiles.name.asc())
        .all()
    )
    for profile in apply_all_profiles:
        profiles.setdefault(profile.id, profile)

    states = {
        state.scanprofile_id: state
        for state in db.session.query(TargetScanStates)
        .filter(TargetScanStates.target_id == pk)
        .all()
    }

    rows = []
    for profile in sorted(
        profiles.values(), key=lambda item: (item.name or "").lower()
    ):
        state = states.get(profile.id)
        last_scan = ensure_utc_naive(state.last_scan) if state else None
        previous_scan = ensure_utc_naive(state.last_previous_scan) if state else None
        rows.append(
            {
                "profile_id": profile.id,
                "profile_name": profile.name,
                "scan_cycle_minutes": profile.scan_cycle_minutes,
                "apply_to_all": profile.apply_to_all,
                "working": bool(state.working) if state else False,
                "last_scan": _format_datetime_for_ui(last_scan),
                "last_previous_scan": _format_datetime_for_ui(previous_scan),
                "duration": _format_scan_duration(last_scan, previous_scan),
            }
        )

    return rows


def get_scanprofile_cycle_table(pk):
    """
    Return retained scan profile cycles and their target column.
    """
    cycles = (
        db.session.query(ScanProfileCycles, ScanProfiles.apply_to_all)
        .join(ScanProfiles, ScanProfiles.id == ScanProfileCycles.scanprofile_id)
        .filter(ScanProfileCycles.scanprofile_id == pk)
        .order_by(
            ScanProfileCycles.started_at.desc(),
            ScanProfileCycles.id.desc(),
        )
        .limit(2)
        .all()
    )

    apply_to_all = not cycles or cycles[0].apply_to_all
    rows = []
    finished_count = 0
    for cycle, _ in cycles:
        if cycle.status == "running":
            label = "Current"
        else:
            finished_count += 1
            label = "Last" if finished_count == 1 else "Previous"

        rows.append(
            {
                "label": label,
                "status": cycle.status_html(),
                "started_at": _format_datetime_for_ui(cycle.started_at),
                "finished_at": _format_datetime_for_ui(cycle.finished_at),
                "duration": cycle.duration_html(),
                "progress": cycle.progress_html(),
                "target_value": (
                    cycle.max_target_id
                    if apply_to_all
                    else cycle.completed_target_count
                ),
                "blockers": cycle.blocker_summary(),
                "evaluating": cycle.preparation_status
                in {"pending", "extracting", "retry"}
                and cycle.status == "running"
                and cycle.filter_query,
            }
        )

    return {
        "target_heading": "Max Target ID" if apply_to_all else "Port Scanned",
        "rows": rows,
    }


def get_target_search_time_range(pk):
    """
    Return a search range from the oldest displayed target scan stat through now.
    """
    timestamps = []
    states = (
        db.session.query(TargetScanStates)
        .filter(TargetScanStates.target_id == pk)
        .all()
    )
    for state in states:
        for value in (state.last_scan, state.last_previous_scan):
            timestamp_value = ensure_utc_naive(value)
            if timestamp_value is not None:
                timestamps.append(timestamp_value)

    if not timestamps:
        return {}

    from_date = min(timestamps)
    to_date = datetime.now(timezone.utc)
    return {
        "from_ts": int(from_date.replace(tzinfo=timezone.utc).timestamp()),
        "to_ts": int(to_date.timestamp()),
    }


@app.template_filter("detection_chart_csv")
def detection_chart_csv(chart):
    """Export the displayed snapshot's legend, including zero-count slices."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("Detection", "Ports", "Share (%)"))
    for row in chart["slices"]:
        writer.writerow((csv_cell(row["label"]), row["count"], f"{row['percent']:.1f}"))
    return output.getvalue()


# Add a Functions to jinja
app.jinja_env.globals["get_job_uid"] = get_job_uid
app.jinja_env.filters["scanner_scripts"] = display_scripts
app.jinja_env.filters["cipher_audit"] = cipher_audit_display
app.jinja_env.globals["masscan_banner_agent_available"] = masscan_banner_agent_available
app.jinja_env.globals["blocked_masscan_banner_profiles"] = (
    blocked_masscan_banner_profiles
)
app.jinja_env.globals["csrf_token"] = generate_csrf
app.jinja_env.globals["get_target_value"] = get_target_value
app.jinja_env.globals["get_target_requested_hostname"] = get_target_requested_hostname
app.jinja_env.globals["get_target_profile_stats"] = get_target_profile_stats
app.jinja_env.globals["get_scanprofile_cycle_table"] = get_scanprofile_cycle_table
app.jinja_env.globals["get_target_search_time_range"] = get_target_search_time_range


@appbuilder.app.errorhandler(404)
def page_not_found(e):
    """
    Application wide 404 error handler
    """
    _ = e
    return (
        render_template(
            "404.html", base_template=appbuilder.base_template, appbuilder=appbuilder
        ),
        404,
    )


# Connect to the Mieili DB
client = Client(
    db.app.config.get("MEILI_DATABASE_URI"),
    db.app.config.get("MEILI_KEY"),
)


class MeiliSearchView(BaseView):
    """
    This class interact with the meili database and allow basic search
    """

    default_view = "search"

    @expose("/query")
    @has_access
    def query(self):
        """
        This Function send the query back to meilisearch.
        """
        query = request.args.get("q", "")
        index = client.index("plum")
        results = index.search(query)
        return jsonify(results)

    @expose("/search")
    @has_access
    def search(self):
        """
        This function display the search page
        """
        return self.render_template("search_meili.html")

    @expose("/getuid")
    @has_access
    def getuid(self):
        """
        This function retrieve a document from the meili.

        """
        uid = request.args.get("uid", "")
        index = client.index("plum")
        try:
            result = index.get_document(uid)
            return jsonify(vars(result))  # doc is already a dict-like
        except Exception as e:
            return jsonify({"error": str(e)}), 404


class KVSearchView(BaseView):
    """
    This class interact with the KvRocks database and allow basic search
    It return found document sorted by IP's.
    """

    default_view = "search"
    DEFAULT_SEARCH_MONTHS = 3
    SEARCH_PAGE_LIMIT = 100
    SEARCH_WINDOW_SECONDS = 24 * 60 * 60
    MAX_EXPORT_WARNINGS = 20
    EXPORT_TAG_BATCH_SIZE = 500
    SEARCH_SESSION_TTL_SECONDS = 3600
    TAG_SUGGEST_LIMIT = 12
    TAG_SUGGEST_SCAN_LIMIT = 4096
    TAG_CATALOGUE_TTL_SECONDS = 60
    _tag_catalogue_cache = None
    _tag_catalogue_lock = threading.Lock()
    TAG_LOOKUP_BATCH_LIMIT = 5
    IP_EXPANSION_BATCH_LIMIT = 200
    HTTP_HEADER_SUGGEST_LIMIT = 128
    TAG_NAMESPACE_PREFERRED_ORDER = ["lang", "soft", "hard"]
    SINCE_PREFIX = "since:"

    @staticmethod
    def _subtract_months(date_value, months):
        """
        Subtract whole calendar months while keeping the date valid.
        """
        month = date_value.month - months
        year = date_value.year + (month - 1) // 12
        month = (month - 1) % 12 + 1
        day = min(date_value.day, calendar.monthrange(year, month)[1])
        return date_value.replace(year=year, month=month, day=day)

    @staticmethod
    def _timestamp_to_iso(timestamp):
        """
        Format epoch seconds as UTC ISO for API responses.
        """
        return (
            datetime.fromtimestamp(timestamp, timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )

    @classmethod
    def _default_time_range(cls):
        """
        Return the default search range: now back to three calendar months.
        """
        to_date = datetime.now(timezone.utc)
        from_date = cls._subtract_months(to_date, cls.DEFAULT_SEARCH_MONTHS)
        return int(from_date.timestamp()), int(to_date.timestamp())

    @classmethod
    def _resolve_since_time_range(cls, since_days):
        """
        Convert `since:N` to an inclusive UTC day range.
        """
        try:
            since_days = int(since_days)
        except (TypeError, ValueError):
            return None, False, "since: expects a positive integer number of days"

        if since_days <= 0:
            return None, False, "since: expects a positive integer number of days"

        now_utc = datetime.now(timezone.utc)
        from_date = now_utc.replace(
            hour=0, minute=0, second=0, microsecond=0
        ) - timedelta(days=since_days)
        to_date = now_utc.replace(hour=23, minute=59, second=59, microsecond=0)
        return (
            {
                "from_ts": int(from_date.timestamp()),
                "to_ts": int(to_date.timestamp()),
                "from_iso": cls._timestamp_to_iso(int(from_date.timestamp())),
                "to_iso": cls._timestamp_to_iso(int(to_date.timestamp())),
            },
            True,
            None,
        )

    @classmethod
    def _extract_since_days(cls, query):
        """
        Extract one optional `since:N` directive from a user query.
        """
        try:
            parts = [token.value for token in tokenize_query(query)]
        except ValueError as error:
            return None, False, f"Invalid query syntax: {error}"

        since_values = []
        for part in parts:
            if str(part).lower().startswith(cls.SINCE_PREFIX):
                since_values.append(part.split(":", 1)[1].strip())

        if not since_values:
            return None, True, None
        if len(since_values) > 1:
            return None, False, "Only one since: directive is allowed"

        raw_value = since_values[0]
        if not raw_value.isdecimal() or int(raw_value) <= 0:
            return None, False, "since: expects a positive integer number of days"

        return int(raw_value), True, None

    @classmethod
    def _resolve_time_range(cls, from_value=None, to_value=None, query=None):
        """
        Parse and validate request-provided timestamps.
        """
        since_days, since_status, since_error = cls._extract_since_days(query)
        if not since_status:
            return None, False, since_error

        default_from, default_to = cls._default_time_range()
        from_ts = KVrocksIndexer.normalize_timestamp(from_value)
        to_ts = KVrocksIndexer.normalize_timestamp(to_value)

        if since_days is not None and (
            from_value in (None, "") or to_value in (None, "")
        ):
            return cls._resolve_since_time_range(since_days)

        if from_value in (None, ""):
            from_ts = default_from
        if to_value in (None, ""):
            to_ts = default_to

        if from_ts is None or to_ts is None:
            return None, False, "Invalid time range"
        if from_ts > to_ts:
            return None, False, "Start time must be before end time"

        return (
            {
                "from_ts": from_ts,
                "to_ts": to_ts,
                "from_iso": cls._timestamp_to_iso(from_ts),
                "to_iso": cls._timestamp_to_iso(to_ts),
            },
            True,
            None,
        )

    @staticmethod
    def _build_timestamp_array(indexer, results_ip):
        """Read matching capture timestamps with bounded scalar replies."""
        return search_timestamps(indexer, results_ip)

    @staticmethod
    def _build_requested_hostname_array(
        indexer, results_ip, bounds=None, *, overlap=False
    ):
        """
        Build UID -> requested hostnames metadata for a search result map.
        """
        uids = []
        for uid_list in (results_ip or {}).values():
            uids.extend(uid_list or [])

        names = indexer.get_requested_hostnames_for_uids(uids)
        if bounds:
            for uid, history in requested_history.read_histories(
                indexer.r, uids
            ).items():
                names[uid] = requested_history.names_in_window(
                    history, *bounds, overlap=overlap
                )
        return names

    @classmethod
    def _sort_tag_namespaces(cls, namespaces):
        """
        Sort namespaces with the preferred helper order first.
        """
        preferred_index = {
            value: index
            for index, value in enumerate(cls.TAG_NAMESPACE_PREFERRED_ORDER)
        }
        return sorted(
            namespaces,
            key=lambda value: (preferred_index.get(value, len(preferred_index)), value),
        )

    @staticmethod
    def _collect_rule_tags():
        """
        Return distinct lowercase tags from active DB-backed rules.
        """
        tags = []
        seen = set()
        for rule in (
            db.session.query(TagRules)
            .filter(TagRules.active == True)
            .order_by(TagRules.id.asc())
            .all()
        ):
            for tag in normalize_tags(rule.tags_list()):
                candidate = str(tag).strip().lower()
                if not candidate or candidate in seen:
                    continue
                seen.add(candidate)
                tags.append(candidate)
        return tags

    @classmethod
    def _collect_tag_catalogue(cls):
        """Group observed indexed tags, cached per backend for sixty seconds."""
        endpoint = (db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"])
        indexer = KVrocksIndexer(*endpoint, socket_timeout=5)
        cache_key = (*endpoint, generation_identity(indexer.r))
        # Serialize refreshes within each worker to avoid a request stampede.
        with cls._tag_catalogue_lock:
            cached = cls._tag_catalogue_cache
            if (
                cached is None
                or cached[0] != cache_key
                or cached[1] <= time.monotonic()
            ):
                tags = tuple(indexer.get_observed_tags())
                cls._tag_catalogue_cache = (
                    cache_key,
                    time.monotonic() + cls.TAG_CATALOGUE_TTL_SECONDS,
                    tags,
                )
            else:
                tags = cached[2]
        columns = [
            {"namespace": namespace, "label": label, "tags": []}
            for namespace, label in (
                ("proto", "Proto"),
                ("type", "Type"),
                ("product", "Products"),
                ("vendor", "Vendors"),
                ("vuln", "Vulns"),
            )
        ]
        groups = {column["namespace"]: column["tags"] for column in columns}
        for tag in sorted(set(tags)):
            namespace = tag.partition(":")[0]
            if namespace in groups:
                groups[namespace].append(
                    {"label": tag, "term": "tag:" + shlex.quote(tag)}
                )
        return columns

    @classmethod
    def _collect_tag_suggestion_values(cls, prefix=""):
        """
        Prefer live Kvrocks tags, then merge active rule tags as fallback.
        """
        values = []
        try:
            indexer = KVrocksIndexer(
                db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
            )
            values = indexer.get_indexed_values(
                "tag",
                limit=cls.TAG_SUGGEST_SCAN_LIMIT,
            )
        except Exception:
            logger.exception("Unable to load tag suggestions from Kvrocks")
        values = normalize_tags(values)
        seen = set(values)
        for tag in cls._collect_rule_tags():
            if tag in seen:
                continue
            seen.add(tag)
            values.append(tag)
        return values

    @staticmethod
    def _sort_tag_matches(tags, needle="", namespace=""):
        """
        Sort tag matches by closeness to the searched suffix fragment.
        """
        needle = str(needle or "").strip().lower()
        namespace = str(namespace or "").strip().lower()

        def sort_key(tag):
            candidate = str(tag).strip().lower()
            suffix = candidate.split(":", 1)[1] if ":" in candidate else candidate
            suffix_index = suffix.find(needle) if needle else 0
            full_index = candidate.find(needle) if needle else 0
            suffix_starts = 0 if needle and suffix.startswith(needle) else 1
            exact_namespace = (
                0 if namespace and candidate.startswith(f"{namespace}:") else 1
            )
            return (
                exact_namespace,
                suffix_starts,
                suffix_index if suffix_index >= 0 else 9999,
                full_index if full_index >= 0 else 9999,
                len(candidate),
                candidate,
            )

        return sorted(tags, key=sort_key)

    @classmethod
    def _build_tag_suggestions(cls, raw_term):
        """
        Build tag helper suggestions for the current query token.
        """
        term = str(raw_term or "").strip().lower()
        if not term.startswith("tag:"):
            return []

        tag_fragment = term[4:]
        all_tags = cls._collect_tag_suggestion_values(prefix=tag_fragment)
        if not all_tags:
            all_tags = cls._collect_rule_tags()

        if ":" not in tag_fragment:
            namespace_prefix = tag_fragment
            namespaces = []
            seen_namespaces = set()
            for tag in all_tags:
                namespace = tag.split(":", 1)[0].strip().lower()
                if not namespace:
                    continue
                if namespace_prefix and not namespace.startswith(namespace_prefix):
                    continue
                if namespace in seen_namespaces:
                    continue
                seen_namespaces.add(namespace)
                namespaces.append(namespace)

            suggestions = []
            for namespace in cls._sort_tag_namespaces(namespaces)[
                : cls.TAG_SUGGEST_LIMIT
            ]:
                suggestions.append(
                    {
                        "label": namespace,
                        "value": f"tag:{namespace}:",
                        "kind": "namespace",
                    }
                )
            if namespace_prefix:
                matching_tags = []
                for tag in all_tags:
                    suffix = tag.split(":", 1)[1] if ":" in tag else tag
                    if namespace_prefix not in suffix and namespace_prefix not in tag:
                        continue
                    matching_tags.append(tag)

                remaining_slots = cls.TAG_SUGGEST_LIMIT - len(suggestions)
                for tag in cls._sort_tag_matches(
                    matching_tags, needle=namespace_prefix
                )[:remaining_slots]:
                    suggestions.append(
                        {
                            "label": tag,
                            "value": f"tag:{tag}",
                            "kind": "tag",
                        }
                    )
            return suggestions

        namespace, suffix_prefix = tag_fragment.split(":", 1)
        namespace = namespace.strip().lower()
        suffix_prefix = suffix_prefix.strip().lower()
        if not namespace:
            return []

        matching_tags = []
        for tag in all_tags:
            if not tag.startswith(f"{namespace}:"):
                continue
            suffix = tag.split(":", 1)[1]
            if suffix_prefix and suffix_prefix not in suffix:
                continue
            matching_tags.append(tag)

        return [
            {
                "label": tag,
                "value": f"tag:{tag}",
                "kind": "tag",
            }
            for tag in cls._sort_tag_matches(
                matching_tags,
                needle=suffix_prefix,
                namespace=namespace,
            )[: cls.TAG_SUGGEST_LIMIT]
        ]

    @classmethod
    def _build_header_suggestions(cls, raw_term):
        """
        Build http_headval header-name suggestions for the current query token.
        """
        term = str(raw_term or "").strip().lower()
        prefix = "http_headval:"
        if not term.startswith(prefix):
            return []

        header_fragment = term[len(prefix) :]
        if ":" in header_fragment:
            return []

        for suffix in (".like", ".begin", ".lk", ".bg"):
            if header_fragment.endswith(suffix):
                header_fragment = header_fragment[: -len(suffix)]
                break

        if len(header_fragment) > cls.HTTP_HEADER_SUGGEST_LIMIT:
            return []
        if header_fragment and not re.fullmatch(
            r"[!#$%&'*+\-.^_`|~0-9a-z]+", header_fragment
        ):
            return []

        query = db.session.query(CollectedHeaders).order_by(
            CollectedHeaders.header_name.asc()
        )
        query = query.filter(CollectedHeaders.collect_value == True)
        if header_fragment:
            query = query.filter(
                CollectedHeaders.header_name.contains(header_fragment, autoescape=True)
            )

        headers = query.limit(cls.TAG_SUGGEST_LIMIT).all()
        return [
            {
                "label": header.header_name,
                "value": f"http_headval:{header.header_name}:",
                "kind": "header",
            }
            for header in headers
        ]

    def _get_matching_uids(
        self, indexer, criteria_groups, scoped_uids=None, diagnostics=None
    ):
        """Plan equivalent UID predicates using request-local cardinalities."""
        return CandidatePlanner(
            indexer, criteria_groups, scoped_uids, diagnostics
        ).execute()

    @staticmethod
    def _get_export_jobs_folder():
        export_jobs_folder = db.app.config["EXPORT_JOBS_FOLDER"]
        os.makedirs(export_jobs_folder, exist_ok=True)
        return export_jobs_folder

    @classmethod
    def _get_search_session_ttl_seconds(cls):
        try:
            configured_ttl = int(
                db.app.config.get(
                    "SEARCH_SESSION_TTL_SECONDS", cls.SEARCH_SESSION_TTL_SECONDS
                )
            )
        except (TypeError, ValueError):
            configured_ttl = cls.SEARCH_SESSION_TTL_SECONDS
        return max(1, configured_ttl)

    @staticmethod
    def _create_search_session(query, from_ts, to_ts):
        search_id = uuid.uuid4().hex
        now_ts = time.time()
        with SEARCH_SESSION_STATES_LOCK:
            SEARCH_SESSION_STATES[search_id] = {
                "search_id": search_id,
                "owner_user_id": getattr(current_user, "id", None),
                "query": query,
                "from_ts": from_ts,
                "to_ts": to_ts,
                "seen_ips": [],
                "generation": reader_generation(app.config),
                "created_ts": now_ts,
                "updated_ts": now_ts,
            }
        return search_id

    @staticmethod
    def _get_search_session(search_id):
        if not search_id:
            return None
        with SEARCH_SESSION_STATES_LOCK:
            session_state = SEARCH_SESSION_STATES.get(search_id)
            return dict(session_state) if session_state else None

    @staticmethod
    def _touch_search_session(search_id, **updates):
        with SEARCH_SESSION_STATES_LOCK:
            session_state = SEARCH_SESSION_STATES.get(search_id)
            if not session_state:
                return None
            session_state.update(updates)
            session_state["updated_ts"] = time.time()
            return dict(session_state)

    @classmethod
    def cleanup_expired_search_sessions(cls):
        cutoff_ts = time.time() - cls._get_search_session_ttl_seconds()
        removed_count = 0
        with SEARCH_SESSION_STATES_LOCK:
            expired_ids = [
                search_id
                for search_id, session_state in SEARCH_SESSION_STATES.items()
                if session_state.get("updated_ts", session_state.get("created_ts", 0))
                < cutoff_ts
            ]
            for search_id in expired_ids:
                SEARCH_SESSION_STATES.pop(search_id, None)
                removed_count += 1
        if removed_count:
            logger.info(
                "Cleanup Search Sessions TASK: %s expired search sessions removed",
                removed_count,
            )
        return removed_count

    @staticmethod
    def _get_owned_search_session(search_id):
        session_state = KVSearchView._get_search_session(search_id)
        if not session_state:
            return None
        if session_state["owner_user_id"] != getattr(current_user, "id", None):
            return False
        return session_state

    @staticmethod
    def _serialize_job_state(job_state):
        elapsed_seconds = max(
            0.0,
            time.time() - job_state["created_ts"],
        )
        return {
            "job_id": job_state["job_id"],
            "status": job_state["status"],
            "export_type": job_state.get("export_type", "full_json"),
            "query": job_state["query"],
            "from_ts": job_state.get("from_ts"),
            "to_ts": job_state.get("to_ts"),
            "processed_uids": job_state["processed_uids"],
            "total_uids": job_state["total_uids"],
            "progress_percent": job_state["progress_percent"],
            "elapsed_seconds": elapsed_seconds,
            "download_ready": bool(job_state["file_path"])
            and job_state["status"] == "done",
            "error": job_state["error"],
            "warnings": job_state.get("warnings", []),
            "warning_count": job_state.get(
                "warning_count", len(job_state.get("warnings", []))
            ),
        }

    @staticmethod
    def _set_job_state(job_id, **updates):
        with EXPORT_JOB_STATES_LOCK:
            job_state = EXPORT_JOB_STATES.get(job_id)
            if not job_state:
                return None
            job_state.update(updates)
            total_uids = job_state.get("total_uids", 0) or 0
            processed_uids = job_state.get("processed_uids", 0) or 0
            if total_uids > 0:
                job_state["progress_percent"] = min(
                    100.0, (processed_uids / total_uids) * 100.0
                )
            elif job_state.get("status") == "done":
                job_state["progress_percent"] = 100.0
            else:
                job_state["progress_percent"] = 0.0
            return dict(job_state)

    @staticmethod
    def _add_job_warning(job_id, message):
        with EXPORT_JOB_STATES_LOCK:
            job_state = EXPORT_JOB_STATES.get(job_id)
            if not job_state:
                return None
            warnings = job_state.setdefault("warnings", [])
            job_state["warning_count"] = job_state.get("warning_count", 0) + 1
            if len(warnings) < KVSearchView.MAX_EXPORT_WARNINGS:
                warnings.append(message)
            return dict(job_state)

    @staticmethod
    def _get_job_state(job_id):
        with EXPORT_JOB_STATES_LOCK:
            job_state = EXPORT_JOB_STATES.get(job_id)
            return dict(job_state) if job_state else None

    @staticmethod
    def _get_owned_job(job_id):
        job_state = KVSearchView._get_job_state(job_id)
        if not job_state:
            return None
        if job_state["owner_user_id"] != getattr(current_user, "id", None):
            return False
        return job_state

    @staticmethod
    def _build_full_export_payload(query, results):
        index = client.index("plum")
        export_payload = {
            "query": query,
            "time_range": results.get("time_range"),
            "generated_at": utcnow_iso(),
            "results": {},
        }

        total_uids = sum(len(uids) for uids in results["results"].values())
        return export_payload, index, total_uids

    @staticmethod
    def _is_missing_meili_document(error):
        return "document_not_found" in str(error)

    @staticmethod
    def _load_meili_document(index, uid):
        """
        Load one Meilisearch document, tolerating missing documents.
        """
        try:
            result = index.get_document(uid)
            return vars(result), None, None
        except MeilisearchApiError as error:
            if not KVSearchView._is_missing_meili_document(error):
                raise
            warning = "document_not_found"
            warning_message = (
                f"Document {uid} is indexed in Kvrocks but missing "
                "from Meilisearch; exported metadata only."
            )
            return None, warning, warning_message

    @staticmethod
    def load_meili_document(index, uid):
        """
        Public wrapper for tolerant Meilisearch document loading.
        """
        return KVSearchView._load_meili_document(index, uid)

    @staticmethod
    def timestamp_to_iso(timestamp):
        """
        Public wrapper around UTC ISO timestamp formatting.
        """
        return KVSearchView._timestamp_to_iso(timestamp)

    @staticmethod
    def _iter_export_tags(indexer, uids):
        """Read tags only for matching UIDs, using bounded Kvrocks pipelines."""
        uids = list(uids)
        for offset in range(0, len(uids), KVSearchView.EXPORT_TAG_BATCH_SIZE):
            batch = uids[offset : offset + KVSearchView.EXPORT_TAG_BATCH_SIZE]
            with indexer.r.pipeline(transaction=False) as pipeline:
                for uid in batch:
                    pipeline.smembers(f"tags:{uid}")
                tag_sets = pipeline.execute()
            for uid, tags in zip(batch, tag_sets):
                yield uid, sorted(normalize_tags(tags), key=str.lower)

    @staticmethod
    @pinned_read
    def _run_full_export_job(job_id):
        with app.app_context():
            job_state = KVSearchView._get_job_state(job_id)
            if not job_state:
                return

            query = job_state["query"]
            results = KVSearchView().execute_search(
                query, job_state.get("from_ts"), job_state.get("to_ts")
            )
            if not results["status"]:
                KVSearchView._set_job_state(
                    job_id,
                    status="error",
                    error=results.get("msg_error") or "Invalid query",
                )
                return

            export_payload, index, total_uids = KVSearchView._build_full_export_payload(
                query, results
            )
            KVSearchView._set_job_state(
                job_id,
                status="running",
                total_uids=total_uids,
                processed_uids=0,
                error="",
            )

            processed_uids = 0
            try:
                indexer = KVrocksIndexer(
                    db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
                )
                for ip, uids in sorted(results["results"].items()):
                    ip_timestamps = results["timestamps"].get(ip, {})
                    export_payload["results"][ip] = []
                    for uid, tags in KVSearchView._iter_export_tags(indexer, uids):
                        document, warning, warning_message = (
                            KVSearchView._load_meili_document(index, uid)
                        )
                        if warning_message:
                            logger.warning(warning_message)
                            KVSearchView._add_job_warning(job_id, warning_message)

                        export_entry = {
                            "uid": uid,
                            "tags": tags,
                            "first_seen": ip_timestamps.get(uid, {}).get("first_seen"),
                            "last_seen": ip_timestamps.get(uid, {}).get("last_seen"),
                            "document": document,
                            "requested_hostnames": results.get(
                                "requested_hostnames", {}
                            ).get(uid, []),
                        }
                        if warning:
                            export_entry["warning"] = warning
                        export_payload["results"][ip].append(export_entry)
                        processed_uids += 1
                        KVSearchView._set_job_state(
                            job_id,
                            processed_uids=processed_uids,
                        )

                export_jobs_folder = KVSearchView._get_export_jobs_folder()
                file_path = os.path.join(export_jobs_folder, f"{job_id}.json")
                tmp_path = f"{file_path}.tmp"
                with open(tmp_path, "w", encoding="utf-8") as export_file:
                    json.dump(export_payload, export_file, indent=2)
                os.replace(tmp_path, file_path)

                KVSearchView._set_job_state(
                    job_id,
                    status="done",
                    processed_uids=processed_uids,
                    file_path=file_path,
                    finished_at=utcnow_iso(),
                )
            except Exception as error:
                logger.exception("Full export job %s failed", job_id)
                KVSearchView._set_job_state(
                    job_id,
                    status="error",
                    error=str(error),
                )

    @staticmethod
    def _run_ip_export_job(job_id):
        with app.app_context():
            job_state = KVSearchView._get_job_state(job_id)
            if not job_state:
                return

            query = job_state["query"]
            KVSearchView._set_job_state(job_id, status="running", error="")
            try:
                results = KVSearchView().execute_search(
                    query, job_state.get("from_ts"), job_state.get("to_ts")
                )
                if not results["status"]:
                    KVSearchView._set_job_state(
                        job_id,
                        status="error",
                        error=results.get("msg_error") or "Invalid query",
                    )
                    return

                ips = sorted(results["results"].keys())
                KVSearchView._set_job_state(
                    job_id,
                    total_uids=len(ips),
                    processed_uids=0,
                )

                export_jobs_folder = KVSearchView._get_export_jobs_folder()
                file_path = os.path.join(export_jobs_folder, f"{job_id}.txt")
                tmp_path = f"{file_path}.tmp"
                processed_ips = 0
                with open(tmp_path, "w", encoding="utf-8") as export_file:
                    for ip in ips:
                        export_file.write(f"{ip}\n")
                        processed_ips += 1
                        if processed_ips % 100 == 0 or processed_ips == len(ips):
                            KVSearchView._set_job_state(
                                job_id,
                                processed_uids=processed_ips,
                            )
                os.replace(tmp_path, file_path)

                KVSearchView._set_job_state(
                    job_id,
                    status="done",
                    processed_uids=processed_ips,
                    file_path=file_path,
                    finished_at=utcnow_iso(),
                )
            except Exception as error:
                logger.exception("IP export job %s failed", job_id)
                KVSearchView._set_job_state(
                    job_id,
                    status="error",
                    error=str(error),
                )

    @staticmethod
    def _run_resolved_export_job(job_id):
        """Enrich the full filtered IP set, with a bounded worker and atomic file."""
        tmp_path = None
        try:
            with app.app_context():
                state = KVSearchView._get_job_state(job_id)
                if not state:
                    return
                KVSearchView._set_job_state(job_id, status="running", error="")
                results = KVSearchView().execute_search(
                    state["query"], state.get("from_ts"), state.get("to_ts")
                )
                if not results["status"]:
                    KVSearchView._set_job_state(
                        job_id, status="error", error="Invalid search query"
                    )
                    return
                total = len(results["results"])
                KVSearchView._set_job_state(job_id, total_uids=total, processed_uids=0)
                index = client.index("plum")
                indexer = KVrocksIndexer(
                    db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
                )
                criteria, valid, _error, _limit = KVSearchView().parse_search_query(
                    state["query"]
                )
                if not valid:
                    raise ValueError("Invalid search query")
                plan = build_plan(criteria, scoped_membership=True, factor=False)
                terms = tuple(dict.fromkeys(plan_terms(plan)))
                direct_fields = DIRECT_PORT_FIELDS | {"port", "port_protocol"}
                requires_port_evidence = any(
                    term.fields[0][0].partition(".")[0] in direct_fields | {"tag"}
                    for term in terms
                )
                rules = None

                def load_document(uid):
                    document, warning, _ = KVSearchView.load_meili_document(index, uid)
                    if warning:
                        KVSearchView._add_job_warning(
                            job_id,
                            "A matching scan document is missing; its stored PTR names are unavailable.",
                        )
                    return document

                def matching_ports(ip, uids, load_source):
                    nonlocal rules
                    ports = set()
                    address = ipaddress.ip_address(ip)
                    for offset in range(0, len(uids), BATCH_SIZE):
                        candidates = [
                            (uid, address) for uid in uids[offset : offset + BATCH_SIZE]
                        ]
                        if requires_port_evidence:
                            observations = list(
                                evaluate_observation_batch(indexer, terms, candidates)
                            )
                            indexed = proven_indexed_ports(
                                indexer.r, plan, observations, direct_fields
                            )
                            for values in indexed.values():
                                ports.update(values)
                        else:
                            summaries = read_scan_ports(
                                indexer.r, [uid for uid, _ in candidates]
                            )
                            indexed = {
                                uid: (
                                    {summary["open_tcp_port"]}
                                    if summary.get("open_tcp_port")
                                    else set()
                                )
                                for uid, summary in summaries.items()
                            }
                            for values in indexed.values():
                                ports.update(values)
                        for uid, _ in candidates:
                            if uid in indexed:
                                continue
                            document = load_source(uid)
                            if not document:
                                continue
                            if requires_port_evidence:
                                if rules is None:
                                    records = (
                                        db.session.query(TagRules)
                                        .filter(TagRules.active.is_(True))
                                        .all()
                                    )
                                    rules = compile_tag_rule_records(records)
                                ports.update(
                                    _matching_ports(
                                        document,
                                        criteria,
                                        rules,
                                        app.config,
                                        direct_fields,
                                    )
                                )
                            else:
                                for port in (document.get("body") or {}).get(
                                    "ports"
                                ) or []:
                                    if not isinstance(port, dict):
                                        continue
                                    port_state = port.get("state") or {}
                                    if not isinstance(port_state, dict):
                                        continue
                                    try:
                                        number = int(port.get("portid"))
                                    except (TypeError, ValueError):
                                        continue
                                    if (
                                        str(port.get("protocol") or "").lower() == "tcp"
                                        and 1 <= number <= 65535
                                        and port_state.get("state") == "open"
                                    ):
                                        ports.add(number)
                    return ports

                file_path = os.path.join(
                    KVSearchView._get_export_jobs_folder(), f"{job_id}.csv"
                )
                tmp_path = file_path + ".tmp"
                with open(tmp_path, "w", encoding="utf-8", newline="") as output:
                    write_resolved_csv(
                        output,
                        results,
                        app.config,
                        progress=lambda done: KVSearchView._set_job_state(
                            job_id, processed_uids=done
                        ),
                        warning=lambda message: KVSearchView._add_job_warning(
                            job_id, message
                        ),
                        document_loader=load_document,
                        port_lookup=matching_ports,
                    )
                os.replace(tmp_path, file_path)
                tmp_path = None
                KVSearchView._set_job_state(
                    job_id,
                    status="done",
                    processed_uids=total,
                    file_path=file_path,
                    finished_at=utcnow_iso(),
                )
        except Exception as error:  # pylint: disable=broad-exception-caught
            # Never expose upstream credentials, raw query or exception text.
            logger.error("Resolved export failed (%s)", type(error).__name__)
            KVSearchView._set_job_state(
                job_id, status="error", error="Resolved export failed; please retry."
            )
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    logger.warning("Temporary resolved export could not be removed")
            RESOLVED_EXPORT_SLOTS.release()

    @staticmethod
    def _parse_http_headval_term(part):
        """
        Parse http_headval:header[.modifier]:value query syntax.
        """
        prefix = "http_headval:"
        raw_part = str(part or "")
        if not raw_part.lower().startswith(prefix):
            return None, None, False, "Bad http_headval query"

        payload = raw_part[len(prefix) :]
        if ":" not in payload:
            return (
                None,
                None,
                False,
                "Bad http_headval syntax, expected http_headval:header:value",
            )

        header_expr, header_value = payload.split(":", 1)
        header_expr = header_expr.strip().lower()
        header_value = header_value.strip()
        if not header_expr or not header_value:
            return (
                None,
                None,
                False,
                "Bad http_headval syntax, expected http_headval:header:value",
            )

        modifier = ""
        valid_value_modifiers = {
            ".lk": ".lk",
            ".like": ".like",
            ".bg": ".bg",
            ".begin": ".begin",
        }
        for suffix, normalized_suffix in valid_value_modifiers.items():
            if header_expr.endswith(suffix):
                header_expr = header_expr[: -len(suffix)]
                modifier = normalized_suffix
                break

        if not is_valid_http_header_name(header_expr):
            return None, None, False, "Bad http_headval header name"

        key = f"http_headval{modifier}"
        value = f"{header_expr}:{header_value}"
        return key, value, True, None

    @staticmethod
    def search_keywords():
        """Expose the same supported fields to the parser and read API."""
        return [
            "ip",
            "net",
            # "as",
            # "as_number",
            # "as_name",
            # "as_description",
            # "as_country",
            "fqdn",
            "fqdn_requested",
            "ptr",
            "lastptr",
            "host",
            "domain",
            "domain_requested",
            "tld",
            "tag",
            # "url_path",
            "port",
            # "protocol",
            "http_title",
            "http_favicon_path",
            "http_favicon_mmhash",
            "http_favicon_md5",
            "http_favicon_sha256",
            # "http_filename",
            "http_cookiename",
            "http_etag",
            "http_header",
            "http_server",
            # "email",
            "x509_issuer",
            "x509_issuer_cn",
            "x509_md5",
            "x509_sha1",
            "x509_sha256",
            "x509_subject",
            "x509_subject_cn",
            "x509_san",
            # "time_filter_before_after",
            # "ssh_fingerprint",
            # "ttl_count",
            # "hsh"
            "banner",
            "service",
            "engine",
            "nodata",
        ]

    @classmethod
    def _search_suggestion_keywords(cls, *, result_limits=False):
        """Expose parser fields and separately handled directives to the UI."""
        keywords = set(cls.search_keywords()) | {"http_headval", cls.SINCE_PREFIX[:-1]}
        if result_limits:
            keywords.add("limit")
        return sorted(keywords)

    def parse_query_group(self, query, *, for_tag_rule=False):
        """Validate one AND-only group using the shared field catalogue."""
        valid_keywords = self.search_keywords()
        valid_modifiers = {".lk", ".like", ".bg", ".begin", ".not", ".nt"}
        exact_only_keywords = {"tag", "engine", "nodata"}

        result = {}
        msg_error = None
        if isinstance(query, (list, tuple)):
            parts = list(query)
        else:
            try:
                parts = shlex.split(query or "")
            except ValueError as error:
                return {}, False, f"Invalid query syntax: {error}"
        for part in parts:
            if str(part).upper() == "AND":
                continue
            if part.lower() == "nodata":
                part = "nodata:true"
            if for_tag_rule and part.lower().startswith(("nse.body:", "nse.body.")):
                try:
                    key, value = parse_nse_body_term(part)
                except ValueError as error:
                    return {}, False, str(error)
                result.setdefault(key, []).append(value)
                continue
            if str(part).lower().startswith("http_headval:"):
                key, value, term_status, term_error = self._parse_http_headval_term(
                    part
                )
                if not term_status:
                    msg_error = term_error
                    continue
                if key not in result:
                    result[key] = [value]
                else:
                    result[key].append(value)
                continue
            if ":" not in part:
                msg_error = f"Bad keyword/value: {part}"
                continue

            key, value = part.split(":", 1)
            key = key.lower()
            value = value.strip()
            # Determine base key without modifier
            base_key = key
            matched_suffix = ""
            for suf in valid_modifiers:
                if key.endswith(suf):
                    base_key = key[: -len(suf)]
                    matched_suffix = suf
                    break

            if base_key not in valid_keywords:
                msg_error = f"Bad keyword: {key}"
                continue
            if base_key in exact_only_keywords and matched_suffix:
                msg_error = f"Bad modifier for keyword: {key}"
                continue
            if base_key in {"ptr", "lastptr"}:
                if for_tag_rule:
                    msg_error = f"{base_key} is a search field"
                    continue
                if matched_suffix in {".not", ".nt"}:
                    msg_error = f"Use NOT to exclude {base_key} matches"
                    continue
                value = value.lower() if matched_suffix else value.lower().rstrip(".")
                if not value:
                    msg_error = f"Empty value for keyword: {key}"
                    continue

            if base_key == "tag":
                # CPE aliases resolve to the URI-style identity stored in the index.
                if value[:6].lower() in {"cpe:a:", "cpe:h:", "cpe:o:"}:
                    value = "cpe:/" + value[4:]

            if base_key == "engine":
                value = value.strip().lower()
                if value not in {"nmap", "masscan"}:
                    msg_error = (
                        f"Invalid engine: {value or '(empty)'}. "
                        "Expected nmap or masscan"
                    )
                    continue
            if base_key == "nodata":
                value = value.strip().lower()
                if value != "true":
                    if not (
                        value.isascii()
                        and value.isdecimal()
                        and len(value) <= 5
                        and int(value) <= 65535
                    ):
                        msg_error = "Expected nodata or nodata:<port number>"
                        continue
                    value = str(int(value))

            # store values in list to allow multiple occurrences
            if key not in result:
                result[key] = [value]
            else:
                result[key].append(value)

        if "true" in result.get("nodata", ()) and "port" in result:
            # A historical capture may contain several ports. Use the exact
            # nodata membership for each port requested in this AND group.
            result["nodata"] = [
                value for value in result["nodata"] if value != "true"
            ] + result["port"]
        status = True
        if msg_error:
            status = False
        return result, status, msg_error

    def _parse_query_group_with_not(
        self, parts, allow_negative_only=False, *, for_tag_rule=False
    ):
        """Compile unary NOT terms separately from the existing positive AND group."""
        positive_parts = []
        negative_parts = []
        tokens = iter(parts)
        for part in tokens:
            if part.upper() == "NOT":
                negative = next(tokens, None)
                if negative is None or negative.upper() in {"AND", "OR", "NOT"}:
                    return {}, False, "NOT must be followed by a field:value term"
                negative_parts.append(negative)
            else:
                positive_parts.append(part)
        if negative_parts and not positive_parts and not allow_negative_only:
            return {}, False, "Each OR group with NOT requires a positive search term"
        result, status, error = self.parse_query_group(
            positive_parts, for_tag_rule=for_tag_rule
        )
        if not status:
            return result, status, error
        for part in negative_parts:
            negative, status, error = self.parse_query_group(
                [part], for_tag_rule=for_tag_rule
            )
            if not status:
                return {}, False, error
            for field, values in negative.items():
                if field.rsplit(".", 1)[-1] in {"not", "nt"}:
                    return (
                        {},
                        False,
                        "Use NOT with an exact, like or begin term, not .not/.nt",
                    )
                result.setdefault(f"!{field}", []).extend(values)
        return result, True, ""

    def parse_query(
        self,
        query,
        allow_since_directive=False,
        allow_debug_directive=False,
        *,
        for_tag_rule=False,
    ):
        """Compile flat queries or one-level parentheses without backend I/O."""
        parse_group = partial(self._parse_query_group_with_not, for_tag_rule=for_tag_rule)
        return compile_query(
            parse_group, query, allow_since_directive, allow_debug_directive
        )

    def parse_search_query(self, query):
        """Compile a Search Scans query with its optional total row limit."""
        try:
            predicates, cap = split_result_limit(query)
        except ValueError as error:
            return [], False, f"Invalid query syntax: {error}", None
        criteria, valid, error = self.parse_query(predicates, True, True)
        return criteria, valid, error, cap

    @prioritized_search
    def execute_search(self, query, from_ts=None, to_ts=None):
        """
        Shared search executor used by both JSON and export endpoints.
        """
        start_time = time.time()
        query = query or ""
        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        count_objects = indexer.objects_count()  # Get object count in db
        time_range, time_status, time_error = self._resolve_time_range(
            from_ts, to_ts, query=query
        )
        if not time_status:
            end_time = time.time()
            return {
                "status": False,
                "results": {},
                "timestamps": {},
                "msg_error": time_error or "Invalid time range",
                "processingTimeMs": (end_time - start_time) * 1000,
                "uid_count": count_objects.get("uid_count"),
                "ip_count": count_objects.get("ip_count"),
                "time_range": {},
            }

        criteria_groups, status, msg_error, cap = self.parse_search_query(query)
        results_ip = {}
        timestamp_array = {}

        if status:
            scoped = RequestedMatches.load(
                indexer,
                criteria_groups,
                time_range["from_ts"],
                time_range["to_ts"],
                overlap=True,
            )
            if cap is None:
                time_uids = indexer.get_uids_by_time_range(
                    time_range["from_ts"], time_range["to_ts"]
                )
                uids = self._get_matching_uids(indexer, criteria_groups).intersection(
                    time_uids
                )
                results_ip = indexer.get_ip_from_uids(uids)
            else:
                results_ip = LimitedIPSearch(
                    indexer,
                    criteria_groups,
                    (time_range["from_ts"], time_range["to_ts"]),
                    overlap=True,
                    excluded=scoped.shared,
                ).select(cap, additional_ips=scoped.rows)
            results_ip = scoped.apply(results_ip)
            timestamp_array = scoped.timestamps(
                self._build_timestamp_array(indexer, results_ip)
            )
            requested_hostname_array = scoped.hostnames(
                self._build_requested_hostname_array(
                    indexer,
                    results_ip,
                    (time_range["from_ts"], time_range["to_ts"]),
                    overlap=True,
                )
            )

            sorted_ips = sorted(
                results_ip,
                key=lambda ip: (
                    -(timestamp_array.get(ip, {}).get("max_seen") or -1),
                    ip,
                ),
            )
            sorted_ips = sorted_ips[:cap]
            results_ip = {ip: results_ip[ip] for ip in sorted_ips}
            if scoped.shared and cap is not None:
                kept = {uid for uids in results_ip.values() for uid in uids}
                requested_hostname_array = {
                    uid: names
                    for uid, names in requested_hostname_array.items()
                    if uid in kept
                }
            timestamp_array = {ip: timestamp_array[ip] for ip in sorted_ips}
        else:
            requested_hostname_array = {}

        end_time = time.time()
        processingtimems = (end_time - start_time) * 1000
        returned_results = len(results_ip) if status else 0

        return {
            "status": status,
            "results": results_ip if status else {},
            "timestamps": timestamp_array if status else {},
            "requested_hostnames": requested_hostname_array if status else {},
            "msg_error": msg_error or "",
            "processingTimeMs": processingtimems,
            "uid_count": count_objects.get("uid_count"),
            "ip_count": count_objects.get("ip_count"),
            "time_range": time_range,
            "pagination": {
                "offset": 0,
                "limit": cap,
                "returned": returned_results,
                "total": returned_results,
                "has_more": False,
                "next_offset": returned_results,
            },
            "search_id": None,
        }

    @profile_search_page
    @prioritized_search
    def execute_search_page(
        self,
        query,
        from_ts=None,
        to_ts=None,
        cursor_ts=None,
        seen_ips=None,
        limit=None,
        window_days=None,
        _diagnostics=None,
    ):
        """
        Fast UI search: inspect one last_seen window backwards from cursor_ts.
        """
        start_time = time.time()
        query = query or ""
        limit = limit or self.SEARCH_PAGE_LIMIT
        seen_ips = set(seen_ips or [])
        try:
            window_days = max(1, min(int(window_days or 1), 4096))
        except (TypeError, ValueError):
            window_days = 1
        window_seconds = window_days * self.SEARCH_WINDOW_SECONDS
        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        if _diagnostics:
            _diagnostics.instrument(indexer.r)
            _diagnostics.checkpoint("setup")
        count_objects = indexer.objects_count()
        if _diagnostics:
            _diagnostics.checkpoint("object_counts")
        time_range, time_status, time_error = self._resolve_time_range(
            from_ts, to_ts, query=query
        )
        if not time_status:
            return {
                "status": False,
                "results": {},
                "timestamps": {},
                "msg_error": time_error or "Invalid time range",
                "processingTimeMs": (time.time() - start_time) * 1000,
                "uid_count": count_objects.get("uid_count"),
                "ip_count": count_objects.get("ip_count"),
                "time_range": {},
                "pagination": {},
            }

        criteria_groups, status, msg_error, cap = self.parse_search_query(query)
        remaining = max(0, cap - len(seen_ips)) if cap is not None else None
        probe_limit = min(limit + 1, remaining) if remaining is not None else limit + 1
        results_ip = {}
        timestamp_array = {}
        requested_hostname_array = {}
        scanned_days = 0
        exhausted = True

        cursor_ts = KVrocksIndexer.normalize_timestamp(cursor_ts)
        if cursor_ts is None or cursor_ts > time_range["to_ts"]:
            cursor_ts = time_range["to_ts"]
        if cursor_ts < time_range["from_ts"]:
            cursor_ts = time_range["from_ts"] - 1

        next_cursor = cursor_ts
        stopped_in_window = False
        if _diagnostics:
            _diagnostics.checkpoint("parse_and_dates")
            _diagnostics.counts.update(seen_ips=len(seen_ips), limit=limit)
        if status and probe_limit and cursor_ts >= time_range["from_ts"]:
            current_to = cursor_ts
            current_from = max(
                current_to - window_seconds + 1,
                time_range["from_ts"],
            )
            scanned_days = max(
                1,
                int((current_to - current_from) / self.SEARCH_WINDOW_SECONDS) + 1,
            )
            scoped = RequestedMatches.load(
                indexer, criteria_groups, current_from, current_to
            )
            if cap is None:
                window_uids = indexer.get_uids_by_last_seen_range(
                    current_from, current_to
                )
                if _diagnostics:
                    _diagnostics.checkpoint("time_scope")
                    _diagnostics.counts["window_uids"] = len(window_uids)
                page_uids = self._get_matching_uids(
                    indexer,
                    criteria_groups,
                    scoped_uids=window_uids,
                    diagnostics=_diagnostics,
                )
                if _diagnostics:
                    _diagnostics.checkpoint("criteria")
                    _diagnostics.counts["matched_uids"] = len(page_uids)
                day_ip_map = indexer.get_ip_from_uids(page_uids)
            else:
                day_ip_map = LimitedIPSearch(
                    indexer,
                    criteria_groups,
                    (current_from, current_to),
                    diagnostics=_diagnostics,
                    excluded=scoped.shared,
                ).select(probe_limit, seen_ips, additional_ips=scoped.rows)
            day_ip_map = scoped.apply(day_ip_map)
            if _diagnostics:
                _diagnostics.window.update(from_ts=current_from, to_ts=current_to)
                _diagnostics.checkpoint("uid_to_ip")
                _diagnostics.counts["candidate_ips"] = len(day_ip_map)
            day_timestamps = scoped.timestamps(
                self._build_timestamp_array(indexer, day_ip_map)
            )
            if _diagnostics:
                _diagnostics.checkpoint("ip_history_timestamps")
            sorted_ips = sorted(
                day_ip_map,
                key=lambda ip: (
                    -(day_timestamps.get(ip, {}).get("max_seen") or -1),
                    ip,
                ),
            )

            for ip in sorted_ips:
                if ip in seen_ips or ip in results_ip:
                    continue
                results_ip[ip] = day_ip_map[ip]
                timestamp_array[ip] = day_timestamps[ip]
                if len(results_ip) >= probe_limit:
                    stopped_in_window = True
                    break

            if stopped_in_window:
                next_cursor = current_to
                exhausted = False
            else:
                next_cursor = current_from - 1
                exhausted = next_cursor < time_range["from_ts"]

            if _diagnostics:
                _diagnostics.checkpoint("sort_and_select")
                _diagnostics.counts["probe_ips"] = len(results_ip)
        has_more = bool(status and not exhausted)
        if status and len(results_ip) > limit:
            displayed_ips = list(results_ip)[:limit]
            results_ip = {ip: results_ip[ip] for ip in displayed_ips}
            timestamp_array = {
                ip: timestamp_array[ip] for ip in displayed_ips if ip in timestamp_array
            }
        returned_results = len(results_ip) if status else 0
        shown_count = len(seen_ips) + returned_results
        if cap is not None and shown_count >= cap:
            has_more = False
            next_cursor = None
        if results_ip:
            requested_hostname_array = scoped.hostnames(
                self._build_requested_hostname_array(
                    indexer, results_ip, (current_from, current_to)
                )
            )
        if _diagnostics:
            _diagnostics.checkpoint("requested_hostnames")
            _diagnostics.counts["returned_ips"] = returned_results

        return {
            "status": status,
            "results": results_ip if status else {},
            "timestamps": timestamp_array if status else {},
            "requested_hostnames": requested_hostname_array if status else {},
            "msg_error": msg_error or "",
            "processingTimeMs": (time.time() - start_time) * 1000,
            "uid_count": count_objects.get("uid_count"),
            "ip_count": count_objects.get("ip_count"),
            "time_range": time_range,
            "pagination": {
                "limit": limit,
                "returned": returned_results,
                "shown": shown_count,
                "result_limit": cap,
                "has_more": has_more,
                "next_cursor": next_cursor,
                "scanned_days": scanned_days,
                "window_days": window_days,
                "stopped_in_window": stopped_in_window,
            },
            "search_id": None,
        }

    @expose("/query")
    @has_access
    def query(self):
        """
        This Function send the query back to KVRocks
        """
        query = request.args.get("q", "")
        search_id = request.args.get("search_id", "").strip()
        cursor_ts = request.args.get("cursor_ts")
        first_page_started = (
            time.perf_counter() if not search_id and not cursor_ts else None
        )
        try:
            limit = min(max(int(request.args.get("limit", 100)), 1), 500)
        except (TypeError, ValueError):
            return jsonify({"status": False, "msg_error": "Invalid pagination"}), 400

        if search_id:
            search_session = self._get_owned_search_session(search_id)
            if search_session is None:
                return (
                    jsonify(
                        {
                            "status": False,
                            "msg_error": "Search session expired",
                        }
                    ),
                    410,
                )
            if search_session is False:
                return (
                    jsonify(
                        {
                            "status": False,
                            "msg_error": "Search session access denied",
                        }
                    ),
                    403,
                )

            query = search_session["query"]
            from_ts = search_session.get("from_ts")
            to_ts = search_session.get("to_ts")
            seen_ips = search_session.get("seen_ips", [])
            restore_reader_generation(app.config, search_session.get("generation"))
        else:
            from_ts = request.args.get("from_ts")
            to_ts = request.args.get("to_ts")
            seen_ips = []

        results = self.execute_search_page(
            query,
            from_ts,
            to_ts,
            cursor_ts=cursor_ts,
            seen_ips=seen_ips,
            limit=limit,
            window_days=request.args.get("window_days"),
        )
        if not results.get("status"):
            return jsonify(results)

        returned_ips = list((results.get("results") or {}).keys())
        if not search_id:
            search_id = self._create_search_session(
                query,
                results.get("time_range", {}).get("from_ts"),
                results.get("time_range", {}).get("to_ts"),
            )
            search_session = self._get_search_session(search_id)

        if search_id and search_session:
            updated_seen_ips = [
                *(search_session.get("seen_ips") or []),
                *returned_ips,
            ]
            self._touch_search_session(search_id, seen_ips=updated_seen_ips)
        results["search_id"] = search_id
        response = jsonify(results)
        if first_page_started is not None:
            logger.debug(
                "GUI search first page: response_ms=%.1f",
                (time.perf_counter() - first_page_started) * 1000,
            )
        return response

    @expose("/tag_suggest")
    @has_access
    @prioritized_search
    def tag_suggest(self):
        """
        AJAX helper for tag: query autocompletion.
        """
        return jsonify(
            {"suggestions": self._build_tag_suggestions(request.args.get("term", ""))}
        )

    @expose("/header_suggest")
    @has_access
    @prioritized_search
    def header_suggest(self):
        """
        AJAX helper for http_headval: header-name autocompletion.
        """
        return jsonify(
            {
                "suggestions": self._build_header_suggestions(
                    request.args.get("term", "")
                )
            }
        )

    @staticmethod
    def _matching_ports_by_ip(indexer, criteria, ip_uids, eligible_uids, proofs=None):
        """Label results using only port evidence from matching indexed observations."""
        plan = build_plan(criteria, scoped_membership=True, factor=False)
        terms = tuple(dict.fromkeys(plan_terms(plan)))
        direct = DIRECT_PORT_FIELDS | {"port", "port_protocol"}
        if not any(
            term.fields[0][0].partition(".")[0] in direct | {"tag"} for term in terms
        ):
            return {}
        result = {}
        for ip, uids in ip_uids.items():
            address = ipaddress.ip_address(ip)
            candidates = [(uid, address) for uid in uids if uid in eligible_uids]
            ports = set()
            for offset in range(0, len(candidates), BATCH_SIZE):
                batch = list(
                    evaluate_observation_batch(
                        indexer, terms, candidates[offset : offset + BATCH_SIZE]
                    )
                )
                if proofs:
                    for uid, ip_address, _ in batch:
                        for proof in proofs.get(uid, ()):
                            ports.update(
                                proven_indexed_ports(
                                    indexer.r, plan, [(uid, ip_address, proof)], direct
                                ).get(uid, ())
                            )
                    batch = [entry for entry in batch if entry[0] not in proofs]
                for numbers in proven_indexed_ports(
                    indexer.r, plan, batch, direct
                ).values():
                    ports.update(numbers)
            result[ip] = sorted(ports)
        return result

    @expose("/tags", methods=["POST"])
    @has_access
    @prioritized_search
    def tags(self):
        """
        Return tags, requested hostnames and PTRs for a bounded batch of IPs.

        Scope tags and requested hostnames by date. Read each IP's latest PTR.
        """
        payload = request.get_json(silent=True) or {}
        raw_ips = payload.get("ips")
        if not isinstance(raw_ips, list):
            return jsonify({"error": "ips must be a list"}), 400

        ips = []
        seen_ips = set()
        for raw_ip in raw_ips:
            ip = str(raw_ip or "").strip()
            if not ip or ip in seen_ips or not is_valid_ip(ip):
                continue
            seen_ips.add(ip)
            ips.append(ip)
            if len(ips) >= self.TAG_LOOKUP_BATCH_LIMIT:
                break

        if not ips:
            return jsonify({"tags_by_ip": {}, "requested_hostnames_by_ip": {}})

        time_range, time_status, time_error = self._resolve_time_range(
            payload.get("from_ts"), payload.get("to_ts")
        )
        if not time_status:
            return jsonify({"error": time_error or "Invalid time range"}), 400

        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        ip_pipeline = indexer.r.pipeline(transaction=False)
        for ip in ips:
            ip_pipeline.smembers(f"ip:{ip}")
        ip_uids = {
            ip: sorted(set(uids or [])) for ip, uids in zip(ips, ip_pipeline.execute())
        }
        all_uids = sorted({uid for uids in ip_uids.values() for uid in uids})
        latest_ptrs = read_latest_ptrs(indexer.r, ips)
        ptr_hostnames_by_ip = {ip: sorted(latest_ptrs.get(ip, ()))[:1] for ip in ips}
        if not all_uids:
            return jsonify(
                {
                    "tags_by_ip": {ip: [] for ip in ips},
                    "requested_hostnames_by_ip": {ip: [] for ip in ips},
                    "ptr_hostnames_by_ip": ptr_hostnames_by_ip,
                }
            )

        doc_pipeline = indexer.r.pipeline(transaction=False)
        for uid in all_uids:
            doc_pipeline.hgetall(f"doc:{uid}")
        documents = dict(zip(all_uids, doc_pipeline.execute()))
        eligible_uids = set()
        for uid, document in documents.items():
            first_seen, last_seen = indexer.normalize_seen_range(
                document.get("first_seen"), document.get("last_seen")
            )
            if (
                first_seen is not None
                and last_seen is not None
                and last_seen >= time_range["from_ts"]
                and first_seen <= time_range["to_ts"]
            ):
                eligible_uids.add(uid)

        tag_pipeline = indexer.r.pipeline(transaction=False)
        eligible_list = sorted(eligible_uids)
        for uid in eligible_list:
            tag_pipeline.smembers(f"tags:{uid}")
        tags_by_uid = dict(zip(eligible_list, tag_pipeline.execute()))
        hostname_pipeline = indexer.r.pipeline(transaction=False)
        for uid in eligible_list:
            hostname_pipeline.smembers(f"fqdn_requesteds:{uid}")
        hostnames_by_uid = dict(zip(eligible_list, hostname_pipeline.execute()))
        histories = requested_history.read_histories(indexer.r, eligible_list)
        for uid, history in histories.items():
            hostnames_by_uid[uid] = requested_history.names_in_window(
                history, time_range["from_ts"], time_range["to_ts"], overlap=True
            )
        tags_by_ip = {}
        requested_hostnames_by_ip = {}
        timestamps_by_ip = {}
        for ip in ips:
            tags = []
            requested_hostnames = set()
            first_seen_values = []
            last_seen_values = []
            for uid in ip_uids[ip]:
                tags.extend(tags_by_uid.get(uid) or [])
                if uid not in eligible_uids:
                    continue
                requested_hostnames.update(hostnames_by_uid.get(uid) or [])
                document = documents.get(uid) or {}
                first_seen, last_seen = indexer.normalize_seen_range(
                    document.get("first_seen"), document.get("last_seen")
                )
                if first_seen is not None:
                    first_seen_values.append(first_seen)
                if last_seen is not None:
                    last_seen_values.append(last_seen)
            tags_by_ip[ip] = sorted(normalize_tags(tags), key=str.lower)
            requested_hostnames_by_ip[ip] = sorted(
                {
                    str(hostname or "").strip().lower()
                    for hostname in requested_hostnames
                    if str(hostname or "").strip()
                }
            )
            timestamps_by_ip[ip] = {
                "min_seen": min(first_seen_values) if first_seen_values else None,
                "max_seen": max(last_seen_values) if last_seen_values else None,
            }

        response = {
            "tags_by_ip": tags_by_ip,
            "timestamps_by_ip": timestamps_by_ip,
            "requested_hostnames_by_ip": requested_hostnames_by_ip,
            "ptr_hostnames_by_ip": ptr_hostnames_by_ip,
        }
        query = payload.get("query")
        if isinstance(query, str) and 0 < len(query) <= 2048:
            criteria, valid, _error, _limit = self.parse_search_query(query)
            if valid:
                labels = {
                    uid
                    for uid in eligible_uids
                    if indexer.normalize_timestamp(documents[uid].get("last_seen"))
                    <= time_range["to_ts"]
                }
                scoped = RequestedMatches.load(
                    indexer,
                    criteria,
                    time_range["from_ts"],
                    time_range["to_ts"],
                    candidates=eligible_uids,
                    keep_proofs=True,
                )
                if scoped.shared:
                    matched = self._get_matching_uids(
                        indexer, criteria, scoped_uids=labels
                    )
                    rows = scoped.apply(
                        {ip: set(uids) & matched for ip, uids in ip_uids.items()}
                    )
                    labels = {uid for uids in rows.values() for uid in uids}
                    times = scoped.timestamps(
                        self._build_timestamp_array(indexer, rows)
                    )
                    names = scoped.hostnames(dict(hostnames_by_uid))
                    for ip in ips:
                        bounds = times.get(ip, {})
                        timestamps_by_ip[ip] = {
                            key: bounds.get(key) for key in ("min_seen", "max_seen")
                        }
                        requested_hostnames_by_ip[ip] = sorted(
                            {
                                name
                                for uid in rows.get(ip, ())
                                for name in names.get(uid, ())
                            }
                        )
                response["matching_ports_by_ip"] = self._matching_ports_by_ip(
                    indexer, criteria, ip_uids, labels, scoped.proofs
                )
        return jsonify(response)

    @expose("/expand_ips", methods=["POST"])
    @has_access
    @prioritized_search
    def expand_ips(self):
        """Resolve every matching UID for the already displayed IPs."""
        payload = request.get_json(silent=True) or {}
        raw_ips = payload.get("ips")
        query = str(payload.get("query") or "").strip()
        if not isinstance(raw_ips, list) or not query:
            return jsonify({"error": "ips and query are required"}), 400

        ips = []
        seen_ips = set()
        for raw_ip in raw_ips:
            ip = str(raw_ip or "").strip()
            if ip and ip not in seen_ips and is_valid_ip(ip):
                seen_ips.add(ip)
                ips.append(ip)
            if len(ips) >= self.IP_EXPANSION_BATCH_LIMIT:
                break
        if not ips:
            return jsonify({"results": {}, "timestamps": {}, "tags_by_ip": {}})

        time_range, time_status, time_error = self._resolve_time_range(
            payload.get("from_ts"), payload.get("to_ts"), query=query
        )
        criteria_groups, query_status, query_error, _limit = self.parse_search_query(
            query
        )
        if not time_status or not query_status:
            return jsonify({"error": time_error or query_error or "Invalid query"}), 400

        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        ip_uids = {ip: set(indexer.r.smembers(f"ip:{ip}")) for ip in ips}
        candidate_uids = sorted({uid for values in ip_uids.values() for uid in values})
        doc_pipeline = indexer.r.pipeline(transaction=False)
        for uid in candidate_uids:
            doc_pipeline.hgetall(f"doc:{uid}")
        documents = dict(zip(candidate_uids, doc_pipeline.execute()))
        eligible = set()
        timestamps_by_uid = {}
        for uid, document in documents.items():
            first_seen, last_seen = indexer.normalize_seen_range(
                document.get("first_seen"), document.get("last_seen")
            )
            timestamps_by_uid[uid] = {"first_seen": first_seen, "last_seen": last_seen}
            if (
                first_seen is not None
                and last_seen is not None
                and last_seen >= time_range["from_ts"]
                and first_seen <= time_range["to_ts"]
            ):
                eligible.add(uid)

        matching = self._get_matching_uids(
            indexer, criteria_groups, scoped_uids=eligible
        )
        scoped = RequestedMatches.load(
            indexer,
            criteria_groups,
            time_range["from_ts"],
            time_range["to_ts"],
            overlap=True,
            candidates=eligible,
        )
        matching = set(matching) - scoped.shared
        for rows in scoped.rows.values():
            matching.update(rows)
            timestamps_by_uid.update(rows)
        results = {}
        timestamps = {}
        uid_timestamps = {}
        tags_by_ip = {}
        tag_uids = sorted(matching)
        tag_pipeline = indexer.r.pipeline(transaction=False)
        for uid in tag_uids:
            tag_pipeline.smembers(f"tags:{uid}")
        tags_by_uid = dict(zip(tag_uids, tag_pipeline.execute()))
        for ip in ips:
            matched_uids = sorted(ip_uids[ip].intersection(matching))
            results[ip] = matched_uids
            uid_timestamps[ip] = {uid: timestamps_by_uid[uid] for uid in matched_uids}
            timestamps[ip] = {
                "min_seen": min(
                    (timestamps_by_uid[uid]["first_seen"] for uid in matched_uids),
                    default=None,
                ),
                "max_seen": max(
                    (timestamps_by_uid[uid]["last_seen"] for uid in matched_uids),
                    default=None,
                ),
            }
            tags = []
            for uid in matched_uids:
                tags.extend(tags_by_uid.get(uid) or [])
            tags_by_ip[ip] = sorted(normalize_tags(tags), key=str.lower)
        return jsonify(
            {
                "results": results,
                "timestamps": timestamps,
                "uid_timestamps": uid_timestamps,
                "tags_by_ip": tags_by_ip,
            }
        )

    @expose("/export")
    @has_access
    def export(self):
        """
        Export plain-text list of IPs for a search query.
        """
        query = request.args.get("q", "")
        if not query:
            return make_response("Missing 'q' parameter", 400)

        results = self.execute_search(
            query, request.args.get("from_ts"), request.args.get("to_ts")
        )
        if not results["status"]:
            msg = results.get("msg_error") or "Invalid query"
            return make_response(msg, 400)

        ips = sorted(results["results"].keys())
        payload = "\n".join(ips)
        if ips:
            payload += "\n"
        response = make_response(payload)
        response.headers["Content-Type"] = "text/plain; charset=utf-8"
        response.headers["Content-Disposition"] = "attachment; filename=ip_list.txt"
        return response

    @expose("/export_full_start", methods=["POST"])
    @has_access
    def export_full_start(self):
        """
        Start an asynchronous export of the current filtered data set.
        """
        payload = request.get_json(silent=True) or {}
        query = payload.get("q", "").strip()
        if not query:
            return jsonify({"error": "Missing query"}), 400

        time_range, time_status, time_error = self._resolve_time_range(
            payload.get("from_ts"), payload.get("to_ts"), query=query
        )
        if not time_status:
            return jsonify({"error": time_error or "Invalid time range"}), 400

        job_id = str(uuid.uuid4())
        owner_user_id = getattr(current_user, "id", None)
        owner_username = getattr(current_user, "username", "")
        with EXPORT_JOB_STATES_LOCK:
            EXPORT_JOB_STATES[job_id] = {
                "job_id": job_id,
                "export_type": "full_json",
                "owner_user_id": owner_user_id,
                "owner_username": owner_username,
                "status": "queued",
                "query": query,
                "from_ts": time_range["from_ts"],
                "to_ts": time_range["to_ts"],
                "created_ts": time.time(),
                "processed_uids": 0,
                "total_uids": 0,
                "progress_percent": 0.0,
                "file_path": None,
                "error": "",
                "warnings": [],
                "warning_count": 0,
                "finished_at": None,
            }

        worker = threading.Thread(
            target=self._run_full_export_job,
            args=(job_id,),
            daemon=True,
        )
        worker.start()
        return jsonify({"job_id": job_id})

    @expose("/export_ips_start", methods=["POST"])
    @has_access
    def export_ips_start(self):
        """
        Start an asynchronous export of the current filtered IP list.
        """
        payload = request.get_json(silent=True) or {}
        query = payload.get("q", "").strip()
        if not query:
            return jsonify({"error": "Missing query"}), 400

        time_range, time_status, time_error = self._resolve_time_range(
            payload.get("from_ts"), payload.get("to_ts"), query=query
        )
        if not time_status:
            return jsonify({"error": time_error or "Invalid time range"}), 400

        job_id = str(uuid.uuid4())
        owner_user_id = getattr(current_user, "id", None)
        owner_username = getattr(current_user, "username", "")
        with EXPORT_JOB_STATES_LOCK:
            EXPORT_JOB_STATES[job_id] = {
                "job_id": job_id,
                "export_type": "ip_list",
                "owner_user_id": owner_user_id,
                "owner_username": owner_username,
                "status": "queued",
                "query": query,
                "from_ts": time_range["from_ts"],
                "to_ts": time_range["to_ts"],
                "created_ts": time.time(),
                "processed_uids": 0,
                "total_uids": 0,
                "progress_percent": 0.0,
                "file_path": None,
                "error": "",
                "warnings": [],
                "warning_count": 0,
                "finished_at": None,
            }

        worker = threading.Thread(
            target=self._run_ip_export_job,
            args=(job_id,),
            daemon=True,
        )
        worker.start()
        return jsonify({"job_id": job_id})

    @expose("/export_resolved_start", methods=["POST"])
    @has_access
    def export_resolved_start(self):
        """Create an owner-bound CSV export without queueing unbounded DNS work."""
        try:
            validate_csrf(request.headers.get("X-CSRFToken"))
        except ValidationError:
            return jsonify(error="Invalid CSRF token"), 400
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("q"), str):
            return jsonify(error="Missing query"), 400
        query = payload["q"].strip()
        _, valid, error, _limit = self.parse_search_query(query)
        if not valid:
            return jsonify(error=error or "Invalid query"), 400
        time_range, valid, error = self._resolve_time_range(
            payload.get("from_ts"), payload.get("to_ts"), query=query
        )
        if not valid:
            return jsonify(error=error or "Invalid time range"), 400
        owner = getattr(current_user, "id", None)
        if owner is None:
            return jsonify(error="Forbidden"), 403
        if not RESOLVED_EXPORT_SLOTS.acquire(blocking=False):
            return jsonify(error="Resolved exports busy; retry later"), 503
        job_id = str(uuid.uuid4())
        with EXPORT_JOB_STATES_LOCK:
            if any(
                state.get("export_type") == "resolved_csv"
                and state.get("owner_user_id") == owner
                and state.get("status") in {"queued", "running"}
                for state in EXPORT_JOB_STATES.values()
            ):
                RESOLVED_EXPORT_SLOTS.release()
                return (
                    jsonify(
                        error="A resolved export is already running for your account"
                    ),
                    409,
                )
            EXPORT_JOB_STATES[job_id] = {
                "job_id": job_id,
                "export_type": "resolved_csv",
                "owner_user_id": owner,
                "status": "queued",
                "query": query,
                **time_range,
                "created_ts": time.time(),
                "processed_uids": 0,
                "total_uids": 0,
                "progress_percent": 0.0,
                "file_path": None,
                "error": "",
                "warnings": [],
                "warning_count": 0,
                "finished_at": None,
            }
        try:
            threading.Thread(
                target=self._run_resolved_export_job, args=(job_id,), daemon=True
            ).start()
        except RuntimeError:
            RESOLVED_EXPORT_SLOTS.release()
            self._set_job_state(
                job_id, status="error", error="Unable to start resolved export"
            )
            return jsonify(error="Unable to start resolved export"), 503
        return jsonify(job_id=job_id)

    @expose("/export_resolved_status")
    @has_access
    def export_resolved_status(self):
        """Only the creating user may inspect CSV progress or warnings."""
        state = self._get_owned_job(request.args.get("job_id", ""))
        if state is None:
            return jsonify(error="Unknown export job"), 404
        if state is False:
            return jsonify(error="Forbidden"), 403
        if state.get("export_type") != "resolved_csv":
            return jsonify(error="Wrong export type"), 409
        response = jsonify(self._serialize_job_state(state))
        response.headers["Cache-Control"] = "no-store"
        return response

    @expose("/export_resolved_download")
    @has_access
    def export_resolved_download(self):
        """Download the completed CSV, enforcing ownership and export type."""
        state = self._get_owned_job(request.args.get("job_id", ""))
        if state is None:
            return make_response("Unknown export job", 404)
        if state is False:
            return make_response("Forbidden", 403)
        if state.get("export_type") != "resolved_csv":
            return make_response("Wrong export type", 409)
        if state["status"] != "done" or not state.get("file_path"):
            return make_response("Export not ready", 409)
        if not os.path.isfile(state["file_path"]):
            return make_response("Export file missing", 410)
        response = send_file(
            state["file_path"],
            as_attachment=True,
            download_name="resolved_ips.csv",
            mimetype="text/csv",
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @expose("/export_full_status")
    @has_access
    def export_full_status(self):
        """
        Return asynchronous export job state for the current user.
        """
        job_id = request.args.get("job_id", "")
        job_state = self._get_owned_job(job_id)
        if job_state is None:
            return jsonify({"error": "Unknown export job"}), 404
        if job_state is False:
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(self._serialize_job_state(job_state))

    @expose("/export_ips_status")
    @has_access
    def export_ips_status(self):
        """
        Return asynchronous IP export job state for the current user.
        """
        job_id = request.args.get("job_id", "")
        job_state = self._get_owned_job(job_id)
        if job_state is None:
            return jsonify({"error": "Unknown export job"}), 404
        if job_state is False:
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(self._serialize_job_state(job_state))

    @expose("/export_full_download")
    @has_access
    def export_full_download(self):
        """
        Download the completed asynchronous export file.
        """
        job_id = request.args.get("job_id", "")
        job_state = self._get_owned_job(job_id)
        if job_state is None:
            return make_response("Unknown export job", 404)
        if job_state is False:
            return make_response("Forbidden", 403)
        if job_state.get("export_type") != "full_json":
            return make_response("Wrong export type", 409)
        if job_state["status"] != "done" or not job_state.get("file_path"):
            return make_response("Export not ready", 409)
        if not os.path.exists(job_state["file_path"]):
            return make_response("Export file missing", 410)

        return send_file(
            job_state["file_path"],
            as_attachment=True,
            download_name=f"plum_export_{job_id}.json",
            mimetype="application/json",
        )

    @expose("/export_ips_download")
    @has_access
    def export_ips_download(self):
        """
        Download the completed asynchronous IP export file.
        """
        job_id = request.args.get("job_id", "")
        job_state = self._get_owned_job(job_id)
        if job_state is None:
            return make_response("Unknown export job", 404)
        if job_state is False:
            return make_response("Forbidden", 403)
        if job_state.get("export_type") != "ip_list":
            return make_response("Wrong export type", 409)
        if job_state["status"] != "done" or not job_state.get("file_path"):
            return make_response("Export not ready", 409)
        if not os.path.exists(job_state["file_path"]):
            return make_response("Export file missing", 410)

        return send_file(
            job_state["file_path"],
            as_attachment=True,
            download_name="ip_list.txt",
            mimetype="text/plain",
        )

    @expose("/search")
    @has_access
    def search(self):
        """
        This fuction display the search page
        """
        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        count_objects = indexer.objects_count()
        tag_catalogue_error = False
        try:
            tag_catalogue = self._collect_tag_catalogue()
        except (RedisError, ValueError):
            tag_catalogue = []
            tag_catalogue_error = True
        return self.render_template(
            "search_kvrocks.html",
            total_scan_count=count_objects.get("uid_count", 0),
            tag_catalogue=tag_catalogue,
            tag_catalogue_error=tag_catalogue_error,
            search_keywords=self._search_suggestion_keywords(result_limits=True),
        )


app.jinja_env.globals["get_search_suggestion_keywords"] = (
    KVSearchView._search_suggestion_keywords
)


class IPDetailView(BaseView):
    """
    Display the cumulative details for one IP without time filtering.
    """

    route_base = "/ip"
    default_view = "detail"

    @expose("/", methods=["GET", "POST"])
    @has_access
    def index(self):
        """Offer an authenticated WHOIS lookup for a user-entered IP/CIDR."""
        if request.method == "POST":
            try:
                validate_csrf(request.form.get("csrf_token"))
            except ValidationError:
                return jsonify(error="Invalid CSRF token"), 400
            value = request.form.get("ip", "").strip()
            if len(value) > 64:
                return jsonify(error="Enter a valid IP address or CIDR"), 400
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                return jsonify(error="Enter a valid IP address or CIDR"), 400
            try:
                cached = network_whois(network.with_prefixlen)
                result = cached["value"]
            except WhoisLookupError as error:
                logger.warning("WHOIS lookup failed for %s: %s", network, error)
                return jsonify(error="WHOIS lookup failed; try again later"), 502
            return jsonify(
                query=network.with_prefixlen,
                result=result,
                cache=cache_metadata(cached),
            )
        return self.render_template("ip_whois_lookup.html", title="IP WHOIS")

    @expose("/whois", methods=["GET"])
    @has_access
    def whois_lookup(self):
        """Return WHOIS data for the IP supplied by the IP detail page."""
        value = request.args.get("ip", "").strip()
        if len(value) > 64:
            return jsonify(error="Enter a valid IP address or CIDR"), 400
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return jsonify(error="Enter a valid IP address or CIDR"), 400
        try:
            cached = network_whois(network.with_prefixlen)
            result = cached["value"]
        except WhoisLookupError as error:
            logger.warning("WHOIS lookup failed for %s: %s", network, error)
            return jsonify(error="WHOIS lookup failed; try again later"), 502
        return jsonify(
            query=network.with_prefixlen, result=result, cache=cache_metadata(cached)
        )

    @staticmethod
    def _safe_timestamp_to_iso(timestamp):
        """
        Convert epoch-like values to UTC ISO when possible.
        """
        if timestamp in (None, ""):
            return None
        try:
            return KVSearchView.timestamp_to_iso(int(timestamp))
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    @staticmethod
    def _safe_timestamp_to_display(timestamp):
        """
        Convert epoch-like values to DD/MM/YY when possible.
        """
        if timestamp in (None, ""):
            return None
        try:
            return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime(
                "%d/%m/%y"
            )
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    @staticmethod
    def _port_group_sort_key(group):
        """
        Sort ports by protocol then numeric port when available.
        """
        portid = str(group.get("portid") or "")
        if portid.isdigit():
            return (group.get("protocol") or "", 0, int(portid), portid)
        return (group.get("protocol") or "", 1, portid)

    @staticmethod
    def _extract_hostname_details(hostnames):
        """
        Split Nmap hostname entries into PTR and generic resolved names.
        """
        ptr_records = []
        resolved_hosts = []
        seen_ptr = set()
        seen_hosts = set()

        for entry in hostnames or []:
            if isinstance(entry, dict):
                name = (entry.get("name") or entry.get("hostname") or "").strip()
                record_type = str(entry.get("type") or "").upper()
            else:
                name = str(entry).strip()
                record_type = ""

            if not name:
                continue

            if record_type == "PTR":
                if name not in seen_ptr:
                    ptr_records.append(name)
                    seen_ptr.add(name)
                continue

            if name not in seen_hosts:
                resolved_hosts.append(name)
                seen_hosts.add(name)

        return ptr_records, resolved_hosts

    @staticmethod
    def _strip_geolookup_meta(payload):
        """
        Remove CIRCL geolookup metadata from the response payload.
        """
        entries = payload if isinstance(payload, list) else [payload]
        cleaned = []
        for entry in entries:
            if isinstance(entry, dict):
                cleaned.append(
                    {key: value for key, value in entry.items() if key != "meta"}
                )
            else:
                cleaned.append(entry)
        return cleaned

    @expose("/pdns/<string:ip>")
    @has_access
    def passive_dns(self, ip):
        """
        Same-origin proxy for CIRCL Passive DNS.
        """
        if not is_valid_ip(ip):
            return jsonify({"error": "Invalid IP"}), 400

        passive_user = db.app.config.get("PASSIVE_USER", "")
        passive_pwd = db.app.config.get("PASSIVE_PWD", "")
        if not passive_dns_enabled(db.app.config, passive_user, passive_pwd):
            return jsonify(
                {
                    "disabled": True,
                    "message": "Passive DNS disabled",
                }
            )
        if not passive_user or not passive_pwd:
            return (
                jsonify(
                    error="Passive DNS credentials are not configured",
                    code="authentication",
                ),
                503,
            )

        try:
            cached = cached_passive_dns(ip, passive_user, passive_pwd)
        except PassiveDNSError as error:
            return jsonify(error=str(error), code=error.code), 502
        except LookupError:
            return jsonify(error="Passive DNS lookup failed", code="upstream"), 502

        records = cached["value"]
        payload = add_resolve_tokens(
            records, str(ipaddress.ip_address(ip)), app.secret_key
        )
        result = jsonify(payload)
        result.headers["Cache-Control"] = "no-store"
        result.headers["X-Lookup-Cache"] = "hit" if cached["cached"] else "miss"
        result.headers["X-Lookup-Fetched-At"] = str(cached["fetched_at"])
        result.headers["X-Lookup-Expires-At"] = str(cached["expires_at"])
        return result

    @expose("/pdns/resolve/<string:ip>", methods=["POST"])
    @has_access
    def resolve_passive_dns(self, ip):
        """Verify one signed PDNS hostname without modifying observation history."""
        if not passive_dns_enabled(
            db.app.config,
            db.app.config.get("PASSIVE_USER"),
            db.app.config.get("PASSIVE_PWD"),
        ):
            return jsonify(disabled=True, message="Passive DNS disabled"), 503
        try:
            address = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            return jsonify(error="Live A verification requires an IPv4 address"), 400
        try:
            validate_csrf(request.headers.get("X-CSRFToken"))
        except ValidationError:
            return jsonify(error="Invalid CSRF token; reload this page"), 400
        # Bound streamed bodies too, even when Content-Length is absent.
        raw_payload = request.stream.read(4097)
        if max(len(raw_payload), request.content_length or 0) > 4096:
            return jsonify(error="Resolution request too large"), 413
        try:
            payload = json.loads(raw_payload) if request.is_json else None
        except (ValueError, UnicodeError):
            payload = None
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON resolution request"), 400
        try:
            hostname = verify_resolve_token(
                payload.get("token"), address, app.secret_key
            )
        except ValueError as error:
            return jsonify(error=str(error)), 400
        result = resolve_a(hostname, address)
        response = jsonify(result)
        response.headers["Cache-Control"] = "no-store"
        if result["status"] == "busy":
            response.status_code = 429
        return response

    @expose("/geolookup/<string:ip>")
    @has_access
    def geolookup(self, ip):
        """
        Same-origin proxy for CIRCL geolookup to avoid browser CORS issues.
        """
        if not is_valid_ip(ip):
            return jsonify({"error": "Invalid IP"}), 400

        try:
            cached = ip_information(ip)
        except (requests.RequestException, ValueError, LookupBusy):
            return jsonify({"error": "Lookup failed"}), 502
        result = jsonify(self._strip_geolookup_meta(cached["value"]))
        result.headers["Cache-Control"] = "no-store"
        result.headers["X-Lookup-Cache"] = "hit" if cached["cached"] else "miss"
        result.headers["X-Lookup-Fetched-At"] = str(cached["fetched_at"])
        result.headers["X-Lookup-Expires-At"] = str(cached["expires_at"])
        return result

    @staticmethod
    def observation_scope(indexer, ip, selected_hostname=""):
        """Share IP-only/requested-hostname selection with the JSON read API."""
        timestamps = indexer.get_timestamp_for_ip(ip)
        uids = [uid for uid in timestamps if uid not in ("min_seen", "max_seen")]
        hostnames = indexer.get_requested_hostnames_for_uids(uids)
        choices = {name for names in hostnames.values() for name in names}
        selected = [
            uid
            for uid in uids
            if (
                selected_hostname in hostnames.get(uid, [])
                if selected_hostname
                else not hostnames.get(uid)
            )
        ]
        histories = requested_history.read_histories(indexer.r, uids)
        selected = set(selected)
        for uid, history in histories.items():
            dates = requested_history.project(history, selected_hostname)
            if dates:
                selected.add(uid)
                timestamps[uid] = dates
            else:
                selected.discard(uid)
        selected = list(selected)
        selected.sort(key=lambda uid: (-(timestamps[uid].get("last_seen") or -1), uid))
        return timestamps, choices, selected

    @expose("/<string:ip>/ptr")
    @has_access
    @permission_name("detail")
    @prioritized_search
    def latest_ptr(self, ip):
        """Return PTR history and classify one deterministic latest name."""
        if not is_valid_ip(ip):
            return jsonify(error="Invalid IP"), 400
        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        records = read_ptr_history(indexer.r, ip)
        if records:
            latest = records[0]
            return jsonify(
                ptr=latest["name"],
                last_seen=latest["last_seen"],
                latest=[
                    entry["name"]
                    for entry in records
                    if entry["last_seen"] == latest["last_seen"]
                ],
                records=records,
                labels=ptr_classifier.classify(latest["name"]).values(),
            )
        return jsonify(ptr=None, labels=[])

    @expose("/<string:ip>/observation/<string:uid>")
    @has_access
    @permission_name("detail")
    @prioritized_search
    def observation_details(self, ip, uid):
        """Read one source only within the IP and requested-name scope."""
        hostname = (request.args.get("hostname") or "").strip().lower()
        if not is_valid_ip(ip) or not is_valid_uuid(uid) or len(hostname) > 253:
            abort(404)
        config = current_app.config
        indexer = KVrocksIndexer(config["KVROCKS_HOST"], config["KVROCKS_PORT"])
        pipe = indexer.r.pipeline(transaction=False)
        pipe.get(f"uid:{uid}")
        pipe.smembers(f"fqdn_requesteds:{uid}")
        pipe.get(f"requested_history:{uid}")
        indexed_ip, names, stored = pipe.execute()
        in_scope = hostname in names if hostname else not names
        if stored:
            in_scope = (
                requested_history.project(json.loads(stored), hostname) is not None
            )
        if indexed_ip != ip or not in_scope:
            abort(404)
        document, _warning, warning = KVSearchView.load_meili_document(
            client.index("plum"), uid
        )
        if warning:
            return make_response("Unable to load observation details.", 404)
        body = requested_history.scoped_body(document.get("body") or {}, hostname)
        ports = body.get("ports") or []
        if not ports:
            abort(404)
        ptr_records, resolved_hosts = self._extract_hostname_details(
            body.get("hostnames") or []
        )
        return self.render_template(
            "ip_observation_details.html",
            observation={
                "port": ports[0],
                "ptr_records": ptr_records,
                "resolved_hosts": resolved_hosts,
            },
        )

    @expose("/<string:ip>")
    @has_access
    @prioritized_search
    def detail(self, ip):
        """
        Render only the selected requested-hostname group for one IP.
        """
        if not is_valid_ip(ip):
            return make_response("Invalid IP", 400)

        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        selected_hostname = (request.args.get("hostname") or "").strip().lower()
        ip_timestamps, requested_hostnames, sorted_uids = self.observation_scope(
            indexer, ip, selected_hostname
        )
        if selected_hostname and selected_hostname not in requested_hostnames:
            return make_response("Unknown requested hostname for this IP", 404)

        index = client.index("plum")
        port_groups = {}
        unmapped_documents = []
        warnings = []
        ip_tags = set()
        summaries = {}
        tags_by_uid = {}
        for offset in range(0, len(sorted_uids), BATCH_SIZE):
            batch = sorted_uids[offset : offset + BATCH_SIZE]
            summaries.update(read_scan_ports(indexer.r, batch))
            pipe = indexer.r.pipeline(transaction=False)
            for uid in batch:
                pipe.smembers(f"tags:{uid}")
            tags_by_uid.update(zip(batch, pipe.execute()))
        masscan_uids = indexer.get_engine_uids("masscan", scoped_uids=summaries)
        for uid in sorted_uids:
            summary = summaries.get(uid)
            uid_timestamps = ip_timestamps.get(uid, {})
            uid_tags = set()
            for tag in tags_by_uid[uid]:
                tag_values = normalize_tags([tag])
                for tag_value in tag_values:
                    uid_tags.add(tag_value)
            uid_tags = sorted(uid_tags, key=str.lower)
            ip_tags.update(uid_tags)
            first_seen = self._safe_timestamp_to_display(
                uid_timestamps.get("first_seen")
            )
            last_seen = self._safe_timestamp_to_display(uid_timestamps.get("last_seen"))
            if summary is None:
                document, _warning, warning_message = KVSearchView.load_meili_document(
                    index, uid
                )
            else:
                uid_tags = sorted(normalize_tags(summary["tags"]), key=str.lower)
                document = {
                    "body": {
                        "hostnames": (
                            [{"type": "user", "name": selected_hostname}]
                            if selected_hostname
                            else []
                        ),
                        "ports": [
                            {
                                "protocol": summary["protocol"],
                                "portid": str(summary["port"]),
                                "state": {"reason_ttl": summary["ttl"]},
                                "service": {"name": summary["service"]},
                            }
                        ],
                    }
                }
                warning_message = None
            if warning_message:
                warnings.append(warning_message)
                logger.warning(warning_message)
                unmapped_documents.append(
                    {
                        "uid": uid,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "tags": uid_tags,
                        "warning": warning_message,
                    }
                )
                continue

            body = requested_history.scoped_body(
                document.get("body") or {}, selected_hostname
            )
            user_hostnames = []
            for hostname_entry in body.get("hostnames") or []:
                if not isinstance(hostname_entry, dict):
                    continue
                if str(hostname_entry.get("type") or "").lower() != "user":
                    continue
                hostname = str(hostname_entry.get("name") or "").strip()
                if hostname:
                    user_hostnames.append(hostname.lower())
            ports = body.get("ports") or []
            if not ports:
                unmapped_documents.append(
                    {
                        "uid": uid,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "tags": uid_tags,
                        "warning": "Document has no port details.",
                    }
                )
                continue

            scan_start = self._safe_timestamp_to_display(body.get("starttime"))
            scan_end = self._safe_timestamp_to_display(body.get("endtime"))
            ptr_records, resolved_hosts = self._extract_hostname_details(
                body.get("hostnames") or []
            )
            for port in ports:
                protocol = str(port.get("protocol") or "unknown").lower()
                portid = str(port.get("portid") or "?")
                port_state = port.get("state") or {}
                reason_ttl = (
                    port_state.get("reason_ttl")
                    if isinstance(port_state, dict)
                    else None
                )
                group_key = f"{protocol}:{portid}"
                service_name = ((port.get("service") or {}).get("name")) or None
                group = port_groups.setdefault(
                    group_key,
                    {
                        "protocol": protocol,
                        "portid": portid,
                        "service_names": set(),
                        "observations": [],
                    },
                )
                if service_name:
                    group["service_names"].add(service_name)
                group["observations"].append(
                    {
                        "uid": uid,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                        "tab_label": last_seen or first_seen or uid,
                        "first_seen_epoch": uid_timestamps.get("first_seen"),
                        "last_seen_epoch": uid_timestamps.get("last_seen"),
                        "timestamp_sort": uid_timestamps.get("last_seen")
                        or uid_timestamps.get("first_seen")
                        or 0,
                        "scan_start": scan_start,
                        "scan_end": scan_end,
                        "reason_ttl": reason_ttl,
                        "engine": (
                            ("masscan" if uid in masscan_uids else "nmap")
                            if summary is not None
                            else report_engine(document)
                        ),
                        "ptr_records": ptr_records,
                        "resolved_hosts": resolved_hosts,
                        "user_hostnames": sorted(set(user_hostnames), key=str.lower),
                        "tags": uid_tags,
                        "port": port,
                        "web_scheme": port_web_scheme(port, uid_tags),
                        "details_url": (
                            url_for(
                                "IPDetailView.observation_details",
                                ip=ip,
                                uid=uid,
                                hostname=selected_hostname or None,
                            )
                            if summary is not None
                            else None
                        ),
                    }
                )
        port_cards = []
        for group in port_groups.values():
            group["service_names"] = sorted(group["service_names"])
            group["observations"].sort(
                key=lambda item: ((item.get("timestamp_sort") or 0), item["uid"])
            )
            group["observation_count"] = len(group["observations"])
            port_cards.append(group)
        port_cards.sort(key=self._port_group_sort_key)

        first_dates = [
            ip_timestamps[uid].get("first_seen")
            for uid in sorted_uids
            if ip_timestamps[uid].get("first_seen") is not None
        ]
        last_dates = [
            ip_timestamps[uid].get("last_seen")
            for uid in sorted_uids
            if ip_timestamps[uid].get("last_seen") is not None
        ]
        fragment = request.args.get("fragment") == "1"
        html = self.render_template(
            "ip_detail.html",
            fragment=fragment,
            selected_hostname=selected_hostname,
            ip=ip,
            total_documents=len(sorted_uids),
            total_ports=len(port_cards),
            first_seen=self._safe_timestamp_to_display(min(first_dates, default=None)),
            last_seen=self._safe_timestamp_to_display(max(last_dates, default=None)),
            port_cards=port_cards,
            unmapped_documents=unmapped_documents,
            requested_hostnames=sorted(requested_hostnames, key=str.lower),
            ip_tags=sorted(ip_tags, key=str.lower),
            warnings=warnings,
        )
        if fragment:
            response = jsonify(hostname=selected_hostname, html=html)
            response.headers["Cache-Control"] = "no-store"
            return response
        return html


class BulkImportForm(FlaskForm):
    """
    Flask Form for Bulk import
    """

    bulk = TextAreaField("Message Body")
    submit = SubmitField(label="Import")


class TargetsView(ModelView):
    """
    This class implements the GUI for targets
    """

    datamodel = SQLAInterface(Targets)
    add_template = "add_targetsview.html"
    edit_template = "edit_targetsview.html"
    list_template = "list_targetsview.html"
    list_columns = ["id", "value", "description", "last_scan", "active", "working"]
    search_columns = ["value", "description", "active", "working", "scanprofiles"]
    label_columns = {
        "id": "ID",
        "created_at": "Inserted at (UTC)",
        "target_type": "Target type",
        "network_asn_display": "ASN",
        "network_as_name": "AS name",
        "network_country_alpha3": "Country alpha-3",
        "network_country_numeric": "Country numeric code",
        "network_latitude": "Latitude (country average)",
        "network_longitude": "Longitude (country average)",
        "network_updated_at": "Network last refreshed (UTC)",
        "value": "CIDR/Host",
        "scanprofiles": "Scan profiles",
        "duration_html": "Scan Cycle",
    }
    search_form_extra_fields = {
        "scanprofiles": RemoteRelatedMultipleField(
            "Scan profiles",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="scanprofiles",
            endpoint="TargetsView.scanprofiles_remote",
        )
    }
    add_form_extra_fields = {
        "scanprofiles": RemoteRelatedMultipleField(
            "Scan profiles",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="scanprofiles",
            endpoint="TargetsView.scanprofiles_remote",
        )
    }
    edit_form_extra_fields = {
        "scanprofiles": RemoteRelatedMultipleField(
            "Scan profiles",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="scanprofiles",
            endpoint="TargetsView.scanprofiles_remote",
        )
    }
    add_columns = ["value", "description", "active", "scanprofiles"]
    edit_columns = ["value", "description", "active", "working", "scanprofiles"]
    show_columns = [
        "value",
        "created_at",
        "target_type",
        "description",
        "active",
        "working",
        "scanprofiles",
        "last_scan",
        "duration_html",
    ]
    search_exclude_columns = ["jobs"]
    base_order = ("last_scan", "desc")  # Latest finished on top.
    show_template = "show_targetsview.html"  # Custom Show view with results

    @staticmethod
    def _remote_limit():
        try:
            return min(int(request.args.get("limit", 30)), 100)
        except (TypeError, ValueError):
            return 30

    @staticmethod
    def _remote_ids():
        raw_ids = []
        if request.args.get("ids"):
            raw_ids.extend(request.args.get("ids", "").split(","))
        raw_ids.extend(request.args.getlist("ids"))

        ids = []
        for raw_id in raw_ids:
            raw_id = str(raw_id).strip()
            if raw_id.isdigit():
                ids.append(int(raw_id))
        return list(dict.fromkeys(ids))

    @staticmethod
    def _json_results(items):
        return jsonify([{"id": item.id, "text": str(item)} for item in items])

    @expose("/show/<pk>")
    @has_access
    def show(self, pk):
        """Render immediately; the browser fetches external information separately."""
        return super().show(pk)

    @expose("/network_info/<int:pk>", methods=["GET"])
    @has_access
    @permission_name("show")
    def network_info(self, pk):
        """Use show permissions and row filters for an asynchronous source lookup."""
        item = self.datamodel.get(pk, self._base_filters)
        if item is None:
            abort(404)
        value = item.value
        db.session.rollback()
        if target_type(value) == "FQDN":
            return jsonify(disabled=True)
        try:
            cached = ip_information(value)
            info = parse_network_information(cached["value"])
        except (requests.RequestException, ValueError, LookupBusy):
            return jsonify(error="IP and AS lookup failed; try again later."), 502
        response = jsonify(info=info, cache=cache_metadata(cached))
        response.headers["Cache-Control"] = "no-store"
        return response

    @expose("/scanprofiles_remote", methods=["GET"])
    @has_access
    def scanprofiles_remote(self):
        """
        AJAX endpoint for scan profile lookup on target forms and filters.
        """
        query = request.args.get("q", "").strip()
        limit = self._remote_limit()
        selected_ids = self._remote_ids()

        if selected_ids:
            items = (
                db.session.query(ScanProfiles)
                .filter(ScanProfiles.id.in_(selected_ids))
                .order_by(ScanProfiles.name.asc())
                .all()
            )
            return self._json_results(items)

        if len(query) < 1:
            return jsonify([])

        items = (
            db.session.query(ScanProfiles)
            .filter(ScanProfiles.name.ilike(f"%{query}%"))
            .order_by(ScanProfiles.name.asc())
            .limit(limit)
            .all()
        )
        return self._json_results(items)

    @action(
        "mulresolvehwois",
        "Refresh Network informations",
        "Refresh Network informations ?",
        "fa-rocket",
        single=False,
    )
    def mulrreslovewhois(self, items):
        """Force selected targets through the shared structured lookup."""
        if not self.appbuilder.sm.has_access(
            "mulresolvehwois", self.class_permission_name
        ):
            abort(403)
        self._validate_network_refresh_request()
        selected = items if isinstance(items, list) else [items]
        target_ids = [item.id for item in selected]
        db.session.rollback()
        self._refresh_network_ids(target_ids)
        self.update_redirect()
        return redirect(self.get_redirect())

    @staticmethod
    def _validate_network_refresh_request():
        """Require a form POST token for every mutation path."""
        if request.method != "POST":
            abort(405)
        try:
            validate_csrf(request.form.get("csrf_token"))
        except ValidationError:
            abort(400, description="Invalid CSRF token")

    @staticmethod
    def _refresh_network_ids(target_ids):
        """Report per-target outcomes without exposing backend error details."""
        for target_id in target_ids:
            try:
                outcome = refresh_target_network(target_id, force=True)
            except Exception:  # pylint: disable=broad-exception-caught
                logger.exception("Network refresh failed for target %s", target_id)
                outcome = "failed"
            flash(
                f"Target {target_id}: network refresh {outcome}",
                "success" if outcome == "updated" else "warning",
            )

    @expose("/refresh_network/<int:pk>", methods=["POST"])
    @has_access
    def refresh_network(self, pk):
        """Force an immediate refresh from target details, with FAB permission."""
        self._validate_network_refresh_request()
        item = self.datamodel.get(pk, self._base_filters)
        if item is None:
            abort(404)
        db.session.rollback()
        self._refresh_network_ids([pk])
        return redirect(url_for("TargetsView.show", pk=pk))

    @expose("/whois/<int:pk>", methods=["GET"])
    @has_access
    def whois(self, pk):
        """Return WHOIS text for a stored IP/CIDR or FQDN target."""
        item = self.datamodel.get(pk, self._base_filters)
        if item is None:
            abort(404)
        try:
            if item.target_type == "FQDN":
                query, result = lookup_domain_whois(item.value)
            else:
                cached = network_whois(item.value)
                return jsonify(
                    query=item.value,
                    result=cached["value"],
                    cache=cache_metadata(cached),
                )
        except WhoisLookupError as error:
            logger.warning("WHOIS lookup failed for target %s: %s", pk, error)
            return jsonify(error="WHOIS lookup failed; try again later"), 502
        return jsonify(query=query, result=result)

    @action(
        "muldelete", "Delete Job", "Delete all Really?", "fa-trash-can", single=False
    )
    def muldelete(self, items):
        """
        Implement Multiple Delete for Targets
        """
        self.datamodel.delete_all(items)
        self.update_redirect()
        return redirect(self.get_redirect())

    @staticmethod
    def find_covering_target(value, exclude_id=None):
        """
        Return an existing target that already covers `value`.

        Avoid scanning all targets: preselect by IPv4 string prefixes and exact
        generated supernet strings, then validate with ipaddress.
        """
        normalized = is_valid_ip_or_cidr(value)
        if not normalized:
            return None

        new_network = ipaddress.ip_network(normalized, strict=False)
        candidate_values = {str(new_network)}

        try:
            candidate_values.update(
                str(new_network.supernet(new_prefix=prefix))
                for prefix in range(0, new_network.prefixlen)
            )
        except ValueError:
            pass

        filters = [Targets.value.in_(candidate_values)]
        if new_network.version == 4:
            octets = str(new_network.network_address).split(".")
            filters.append(Targets.value.like(f"{octets[0]}.{octets[1]}.%"))
            filters.append(Targets.value.like(f"{octets[0]}.%"))

        query = db.session.query(Targets).filter(or_(*filters))
        if exclude_id is not None:
            query = query.filter(Targets.id != exclude_id)

        candidates = query.all()
        for target in candidates:
            try:
                existing_network = ipaddress.ip_network(target.value, strict=False)
            except ValueError:
                continue
            if (
                existing_network.version == new_network.version
                and new_network.subnet_of(existing_network)
            ):
                return target

        return None

    @staticmethod
    def _target_coverage_error(item):
        covering_target = TargetsView.find_covering_target(
            item.value, exclude_id=getattr(item, "id", None)
        )
        if covering_target is None:
            return None
        return f"Target {item.value} already covered by {covering_target.value}"

    def pre_add(self, item):
        error = self._target_coverage_error(item)
        if error:
            raise Exception(error)

    def pre_update(self, item):
        error = self._target_coverage_error(item)
        if error:
            raise Exception(error)

    @staticmethod
    def do_bulk_import(ips):
        """
        Import a list of bulk Ip's into the targets
        """
        log = ""
        ips = ips.split("\r")
        for ip in ips:
            ip_clean = ip.strip("\n ,;'\"")  # remove surrounding "Spc ,; and all quotes
            if ip_clean == "":
                pass
            if is_valid_fqdn(ip_clean, app.config.get("TLDADD", ())):
                # If we got an FQDN too.
                new_target = Targets()
                new_target.description = "Bulk Import"
                new_target.value = ip_clean
                db.session.add(new_target)
                try:
                    db.session.commit()
                    log += f"{ip_clean} FQDN Processed\n"
                except IntegrityError:
                    # We Update bot info, IP / Last Seen at each beacon.
                    db.session.rollback()
                    log += f"{ip_clean} Not Processed, Target already in the database\n"
            elif is_valid_ip(ip_clean) or is_valid_cidr(ip_clean):
                normalized = is_valid_ip_or_cidr(ip_clean)
                covering_target = TargetsView.find_covering_target(normalized)
                if covering_target is not None:
                    log += (
                        f"{ip_clean} Not Processed, Target already covered by "
                        f"{covering_target.value}\n"
                    )
                    continue

                new_target = Targets()
                new_target.description = "Bulk Import"
                new_target.value = normalized  # Set the First Ip in CIDR
                db.session.add(new_target)
                try:
                    db.session.commit()
                    log += f"{ip_clean} Processed\n"
                except IntegrityError:
                    # We Update bot info, IP / Last Seen at each beacon.
                    db.session.rollback()
                    log += f"{ip_clean} Not Processed, Target already in the database\n"
            else:
                log += f"{ip_clean} Invalid IP/CIDR/FQDN or private IP\n"
        return log

    @expose("/bulk_import", methods=["GET", "POST"])
    @has_access
    def bulk_import(self):
        """Bulk Import Form"""
        form = BulkImportForm()
        form.bulk.label = ""
        # If post
        if form.validate_on_submit():
            bulk_data = form.bulk.data
            form.bulk.label = "Targets Imported"
            log = self.do_bulk_import(bulk_data)  # Do the insert Job
            log = log + "\nEnd of import"
            form.bulk.data = log
            del form.submit

        results = []
        return self.render_template("bulk_targetsview.html", form=form, results=results)


def _format_bot_tool_versions(inventory):
    """Display paths and version banners as escaped text."""
    lines = []
    for tool, label in (
        ("nmap", "Nmap"),
        ("masscan", "Masscan"),
        ("openssl", "OpenSSL"),
    ):
        details = (inventory or {}).get(tool)
        if not details:
            continue
        line = Markup("{} <code>{}</code>").format(label, details["path"])
        if details.get("version"):
            line += Markup(" — {}").format(details["version"])
        lines.append(line)
    return Markup("<br>").join(lines) if lines else "Unavailable"


class BotsView(ModelView):
    """
    This class implements the GUI for bots view
    """

    datamodel = SQLAInterface(Bots)
    list_template = "list_botsview.html"
    list_columns = [
        "uid",
        "agent_version",
        "reported_tools_html",
        "ip",
        "country",
        "active",
        "last_seen",
    ]
    label_columns = {"reported_tools_html": "Tools", "tool_versions": "Tool versions"}
    formatters_columns = {"tool_versions": _format_bot_tool_versions}
    add_exclude_columns = ["tool_versions"]
    search_exclude_columns = ["tool_versions"]
    edit_columns = ["active"]


class JobsView(ModelView):
    """
    This class implements JOBs view
    """

    datamodel = SQLAInterface(Jobs)
    show_columns = [
        "uid",
        "scanprofile_label_html",
        "scan_tool",
        "scan_family",
        "detect_protocol",
        "job_html",
        "banner_status_html",
        "scan_ports_html",
        "scan_nses_html",
        "bot_id",
        "job_creation",
        "job_start",
        "job_end",
        "targets_html",
        "active",
        "finished",
        "exported",
        "duration_html",
        "priority",
    ]
    list_columns = [
        "job_creation",
        "scanprofile_label_html",
        "scan_tool",
        "scan_family",
        "job_start",
        "job_end",
        "job_summary_html",
        "banner_status_html",
        "targets_count_html",
        "active",
        "finished",
    ]
    edit_columns = ["targets", "active", "finished", "exported", "priority"]
    edit_form_extra_fields = {
        "priority": build_priority_field(),
    }
    base_order = ("job_creation", "desc")  # Latest finished on top.

    show_template = "show_jobview.html"  # Custom Show view with results
    list_template = "list_jobview.html"  # Custom Show view with results
    search_exclude_columns = ["targets"]
    label_columns = {
        "scanprofile_label_html": "Scan Profile",
        "scanprofile_cycle": "Scan Cycle",
        "job_html": "Scan Jobs",
        "job_summary_html": "Scan Jobs",
        "scan_ports_html": "Ports",
        "scan_nses_html": "NSE Scripts",
        "targets_html": "Targets",
        "targets_count_html": "Targets",
        "duration_html": "Duration",
        "scan_tool": "Scan tool",
        "scan_family": "Address family",
        "detect_protocol": "Detect protocol",
        "banner_status_html": "Banner detection",
    }

    @staticmethod
    def _reset_filtered_work(job_ids):
        """Detach deleted jobs and requeue work only in the current cycle."""
        if not job_ids:
            return
        work_rows = (
            db.session.query(FilteredScanTargets)
            .filter(FilteredScanTargets.job_id.in_(job_ids))
            .all()
        )
        linked_ids = {work.id for work in work_rows}
        jobs = db.session.query(Jobs).filter(Jobs.id.in_(job_ids)).all()
        for job in jobs:
            # A filter revision can detach completed work from its old job.
            # Deleting that job must still make its exact target/family/ports
            # runnable again instead of leaving a completed orphan behind.
            if job.scanprofile_cycle_id is None or not job.job:
                continue
            target_values = [
                value.strip() for value in job.job.split(",") if value.strip()
            ]
            if not target_values:
                continue
            detached = (
                db.session.query(FilteredScanTargets)
                .filter(
                    FilteredScanTargets.cycle_id == job.scanprofile_cycle_id,
                    FilteredScanTargets.target_value.in_(target_values),
                    FilteredScanTargets.scan_family == job.scan_family,
                    FilteredScanTargets.status == "completed",
                    FilteredScanTargets.job_id.is_(None),
                )
                .all()
            )
            work_rows.extend(
                work for work in detached if work.id not in linked_ids
            )
            linked_ids.update(work.id for work in detached)

        cycle_ids = {work.cycle_id for work in work_rows}
        profile_ids = {
            work.cycle.scanprofile_id for work in work_rows if work.cycle is not None
        }
        for job in jobs:
            cycle = job.scanprofile_cycle
            if cycle is not None and cycle.filter_revision is not None:
                cycle_ids.add(cycle.id)
                profile_ids.add(cycle.scanprofile_id)
        retry_cycles = {}
        for profile_id in sorted(profile_ids):
            cycle = (
                db.session.query(ScanProfileCycles)
                .filter(
                    ScanProfileCycles.scanprofile_id == profile_id,
                    ScanProfileCycles.status.in_(("running", "finished")),
                )
                .order_by(
                    (ScanProfileCycles.status == "running").desc(),
                    ScanProfileCycles.started_at.desc(),
                    ScanProfileCycles.id.desc(),
                )
                .first()
            )
            if cycle is None or cycle.id not in cycle_ids:
                continue
            profile = cycle.scanprofile
            if (
                profile is not None
                and profile.scan_enabled
                and not profile.apply_to_all
                and profile.search_query
                and cycle.preparation_status != "cancelled"
            ):
                retry_cycles[cycle.id] = cycle

        for work in work_rows:
            work.job = None
            if work.cycle_id in retry_cycles:
                work.status = "pending"
                work.completed_ports = None
        for cycle in retry_cycles.values():
            # Run the saved search again to get the current matching ports.
            cycle.preparation_status = "pending"
            cycle.status = "running"
            cycle.finished_at = None
            cycle.scanprofile.current_cycle_id = cycle.id

    def pre_delete(self, item):
        """Detach filtered work before FAB deletes a job referenced by that work."""
        target_ids = [target.id for target in item.targets]
        g.jobs_delete_context = getattr(g, "jobs_delete_context", {})
        g.jobs_delete_context[item.id] = (item.scanprofile_id, target_ids)
        self._reset_filtered_work([item.id])
        return self

    def post_delete(self, item):
        """Release target state after a single FAB/API job deletion."""
        context = getattr(g, "jobs_delete_context", {}).pop(item.id, None)
        if context:
            profile_id, target_ids = context
            if profile_id is not None:
                release_orphaned_scan_states_for_profile(profile_id, target_ids)
                reconcile_scanprofile_cycle(profile_id)
                db.session.commit()

    @action(
        "mulraisepriority",
        "Priority Boost",
        "Raise Priority?",
        "fa-rocket",
        single=False,
    )
    def mulraiseprioriy(self, items):
        """
        Implement Raise priority of job to 4.
        """
        if isinstance(items, list):
            # Raise N record
            for item in items:
                item.priority = 4
        else:
            # Raise Un tag
            items.priority = 4
        db.session.commit()
        self.update_redirect()
        return redirect(self.get_redirect())

    @action(
        "muldelete", "Delete Jobs", "Delete all Really?", "fa-trash-can", single=False
    )
    def muldelete(self, items):
        """
        Delete jobs and return any filtered-scan work to its pending queue.
        """
        selected_items = items if isinstance(items, list) else [items]
        selected_items = [item for item in selected_items if item is not None]
        if not selected_items:
            self.update_redirect()
            return redirect(self.get_redirect())

        affected_profiles = {}
        for item in selected_items:
            if item.scanprofile_id is None:
                continue
            affected_profiles.setdefault(item.scanprofile_id, set()).update(
                target.id for target in item.targets
            )
        self._reset_filtered_work([item.id for item in selected_items])
        deleted = self.datamodel.delete_all(selected_items)
        if not deleted:
            flash(*self.datamodel.message)
            self.update_redirect()
            return redirect(self.get_redirect())
        for profile_id, target_ids in affected_profiles.items():
            release_orphaned_scan_states_for_profile(profile_id, target_ids)
            reconcile_scanprofile_cycle(profile_id)
        if affected_profiles:
            db.session.commit()
        self.update_redirect()
        return redirect(self.get_redirect())

    def pre_update(self, item):
        normalize_priority(item)
        return self

    @expose("/file_get/<uid>")
    @has_access
    def file_get(self, uid):
        """Serve the report for a visible job, including a stored empty marker."""
        if not is_valid_uuid(uid):
            abort(404)
        pk = db.session.query(Jobs.id).filter(Jobs.uid == uid).scalar()
        job = self.datamodel.get(pk, self._base_filters) if pk is not None else None
        if job is None:
            abort(404)

        filename = f"{uid}.json"
        source = (
            io.BytesIO(b"[]")
            if job.report_empty
            else os.path.join(db.app.config["JSON_FOLDER"], uid[0], filename)
        )
        try:
            response = send_file(
                source, mimetype="application/json", download_name=filename
            )
        except FileNotFoundError:
            abort(404)
        response.headers["Cache-Control"] = "private, no-store"
        return response


class ApiKeysView(ModelView):
    """
    This class implements BOT tokens API's GUI
    """

    datamodel = SQLAInterface(ApiKeys)
    add_template = "add_apikeyview.html"  # Custom Add view with KeyGenerator
    list_columns = ["id", "description"]
    show_columns = ["keyidx", "description"]
    add_columns = ["key", "description"]
    edit_columns = ["description"]
    label_columns = {
        "keyidx": "Key Identifier",
    }

    def pre_add(self, item):
        # Hash the KeyID and Keep the Index
        # 16 Char for ID :: 64 for password.
        item.keyidx = item.key[0:16]
        item.key = generate_password_hash(
            password=item.key,
            method=db.app.config.get("FAB_PASSWORD_HASH_METHOD", "scrypt"),
            salt_length=db.app.config.get("FAB_PASSWORD_HASH_SALT_LENGTH", 16),
        )
        return self


class NsesView(ModelView):
    """
    This class implements GUI for
    """

    datamodel = SQLAInterface(Nses)
    add_template = "add_nsesview.html"  # Custom Show view with results
    add_columns = ["filebody"]
    edit_columns = ["name", "hash", "replacement_file", "scanprofiles"]
    edit_form_extra_fields = {
        "replacement_file": FileField(
            "Replace NSE File",
            validators=[
                Optional(),
                FileAllowed(["nse"], "Only .nse files are allowed"),
            ],
        )
    }
    label_columns = {
        "filebody": "NSE File",
        "name": "Filename",
        "hash": "SHA256",
        "replacement_file": "Replace NSE File",
    }

    def _validate_nse_upload(self, upload):
        if not upload or not getattr(upload, "filename", ""):
            raise ValueError("An .nse file is required")

        filename = os.path.basename(upload.filename)
        if not filename.lower().endswith(".nse"):
            raise ValueError("Only .nse files are allowed")
        return upload, filename

    def _resolve_existing_nse(self, filename, sha256sum, current_id=None):
        match_by_hash = (
            db.session.query(Nses).filter(Nses.hash == sha256sum).one_or_none()
        )
        match_by_name = (
            db.session.query(Nses).filter(Nses.name == filename).one_or_none()
        )

        if current_id is not None:
            if match_by_hash is not None and match_by_hash.id == current_id:
                match_by_hash = None
            if match_by_name is not None and match_by_name.id == current_id:
                match_by_name = None

        if (
            match_by_hash is not None
            and match_by_name is not None
            and match_by_hash.id != match_by_name.id
        ):
            raise ValueError(
                "Upload conflict: this filename and this file hash match two different NSE entries"
            )

        return match_by_hash or match_by_name

    def _replace_nse_file(self, item, upload):
        upload, filename = self._validate_nse_upload(upload)
        file_bytes = upload.read()
        upload.stream.seek(0)
        sha256sum = hashlib.sha256(file_bytes).hexdigest()
        conflicting_item = self._resolve_existing_nse(
            filename, sha256sum, current_id=item.id
        )

        if conflicting_item is not None:
            raise ValueError(
                "Upload conflict: this filename or this file hash already belongs to another NSE entry"
            )

        file_manager = FileManager()
        if item.filebody:
            file_manager.delete_file(item.filebody)

        stored_name = file_manager.generate_name(item, upload)
        item.filebody = file_manager.save_file(upload, stored_name)
        item.name = filename
        item.hash = sha256sum

    def pre_update(self, item):
        replacement_file = getattr(item, "replacement_file", None)
        if replacement_file and getattr(replacement_file, "filename", ""):
            self._replace_nse_file(item, replacement_file)
        return self

    @expose("/add", methods=["GET", "POST"])
    @has_access
    def add(self):
        self.update_redirect()
        form = self.add_form.refresh()

        if request.method == "POST":
            if form.validate():
                self.process_form(form, True)
                try:
                    upload, filename = self._validate_nse_upload(form.filebody.data)
                    file_bytes = upload.read()
                    upload.stream.seek(0)
                    sha256sum = hashlib.sha256(file_bytes).hexdigest()
                    item = self._resolve_existing_nse(filename, sha256sum)
                    is_new = item is None
                    if is_new:
                        item = self.datamodel.obj()

                    item.name = filename
                    item.hash = sha256sum
                    form.populate_obj(item)

                    if is_new:
                        self.pre_add(item)
                        success = self.datamodel.add(item)
                    else:
                        self.pre_update(item)
                        success = self.datamodel.edit(item)
                        if success:
                            self.datamodel.message = ("NSE updated", "success")
                except Exception as e:
                    flash(str(e), "danger")
                else:
                    flash(*self.datamodel.message)
                    if success:
                        return redirect(url_for(f"{self.__class__.__name__}.list"))

        widgets = self._get_add_widget(form=form)
        return self.render_template(
            self.add_template, title=self.add_title, widgets=widgets
        )


class CollectedHeadersView(ModelView):
    """
    CRUD interface for HTTP headers indexed from http-headers NSE output.
    """

    datamodel = SQLAInterface(CollectedHeaders)
    list_columns = ["header_name", "collect_value"]
    show_columns = ["header_name", "collect_value"]
    add_columns = ["header_name", "collect_value"]
    edit_columns = ["header_name", "collect_value"]
    search_columns = ["header_name", "collect_value"]
    base_order = ("header_name", "asc")
    label_columns = {
        "header_name": "Header Name",
        "collect_value": "Collect Value",
    }

    @staticmethod
    def _normalize_item(item):
        item.header_name = str(item.header_name or "").strip().lower()
        if not is_valid_http_header_name(item.header_name):
            raise ValueError("Header name must be a valid HTTP field name")

    def pre_add(self, item):
        self._normalize_item(item)
        return self

    def pre_update(self, item):
        self._normalize_item(item)
        return self


class TagRulesListWidget(ListWidget):
    """Tag-rule list with reindex in the per-row CRUD action group."""

    template = "tagrules_list_widget.html"


class TagRulesView(ModelView):
    """
    CRUD interface for search-backed tagging rules.
    """

    datamodel = SQLAInterface(TagRules)
    list_template = "list_tagrulesview.html"
    show_template = "show_tagrulesview.html"
    list_widget = TagRulesListWidget
    list_columns = [
        "active_html",
        "tags_html",
        "name_html",
        "updated_at_html",
    ]
    show_columns = [
        "active",
        "uuid",
        "name",
        "description",
        "query",
        "tags_html",
        "created_at_html",
        "updated_at_html",
    ]
    add_columns = ["name", "active", "description", "query", "tags"]
    edit_columns = ["name", "active", "description", "query", "tags"]
    search_columns = ["name", "description", "query", "tags"]
    base_order = ("updated_at", "desc")
    label_columns = {
        "id": "ID",
        "uuid": "UUID",
        "name": "Rule Name",
        "name_html": "Rule Name",
        "active": "Active",
        "active_html": "⏻",
        "description": "Description",
        "query": "Search",
        "tags": "Tags",
        "tags_html": "Tags",
        "created_at": "Created",
        "created_at_html": "Created",
        "updated_at": "Updated",
        "updated_at_html": "Updated",
    }

    def _normalize_tag_rule_item(self, item):
        if not item.uuid:
            item.uuid = str(uuid.uuid4())
        item.name = str(item.name or "").strip()
        if not item.name:
            raise ValueError("Rule name is required")
        normalized_rule = normalize_tag_rule_fields(
            item.description,
            item.query,
            item.tags,
        )
        compile_tag_rule_definition(
            item.name,
            normalized_rule["description"],
            normalized_rule["query"],
            normalized_rule["tags"],
        )
        item.description = normalized_rule["description"]
        item.query = normalized_rule["query"]
        item.tags = normalized_rule["tags_text"]
        return item

    def pre_add(self, item):
        return self._normalize_tag_rule_item(item)

    def pre_update(self, item):
        return self._normalize_tag_rule_item(item)

    def post_add(self, item):
        _ = item
        self._after_rule_change()

    def post_update(self, item):
        _ = item
        self._after_rule_change()

    def post_delete(self, item):
        _ = item
        self._after_rule_change()

    def _after_rule_change(self):
        """Submit the committed rules after any required header configuration."""
        self._flash_header_reconciliation(ensure_rule_required_headers(db.session))
        notify_rule_change()

    @staticmethod
    def _flash_header_reconciliation(summary):
        """Explain dynamic header collection changes and conservative cleanup."""
        enabled = summary.get("enabled_presence", []) + summary.get(
            "enabled_values", []
        )
        if enabled:
            flash(
                "Enabled header collection for active tag rules: "
                + ", ".join(sorted(set(enabled)))
                + ". Existing captures will be updated automatically.",
                "warning",
            )
        if summary.get("ambiguous"):
            flash(
                "Human validation required for non-exact header references: "
                + ", ".join(summary["ambiguous"]),
                "warning",
            )
        if summary.get("cleanup_candidates"):
            flash(
                "Unused header collection candidates (not removed automatically): "
                + ", ".join(summary["cleanup_candidates"]),
                "warning",
            )

    @expose("/reindex_current")
    @has_access
    def reindex_current(self):
        """Read scheduler-owned state without starting or recovering work."""
        indexer = KVrocksIndexer(
            app.config["KVROCKS_HOST"],
            app.config["KVROCKS_PORT"],
            socket_timeout=5,
        )
        try:
            status = reconciliation_status(indexer.raw)
            status["pacing"] = pacing_status(indexer.raw)
            backfill = scan_port_backfill_status(indexer.raw)
            if backfill and status["phase"] != "retrying":
                status.update(backfill, message="")
        except RedisError as error:
            if not transient_error(error):
                raise
            logger.debug("Detection update status backend unavailable", exc_info=True)
            return jsonify(phase="status_unavailable"), 503, {"Retry-After": "5"}
        return jsonify(status)

    @action(
        "muldelete",
        "Delete Tag Rules",
        "Delete selected tag rules?",
        "fa-trash-can",
        single=False,
    )
    def muldelete(self, items):
        """
        Delete selected tag rules from the list checkbox action.
        """
        self.datamodel.delete_all(items)
        self._after_rule_change()
        self.update_redirect()
        return redirect(self.get_redirect())

    def _iter_export_yaml(self):
        """Yield export filename and YAML body for every tag rule."""
        version = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        rules = db.session.query(TagRules).order_by(TagRules.name).all()
        for rule in rules:
            # Names are user-facing metadata and may duplicate; UUID is identity.
            filename = f"{rule.uuid}.yaml"
            doc = {
                "name": rule.name,
                "description": rule.description,
                "uuid": rule.uuid,
                "query": rule.query,
                "tags": rule.tags_list(),
                "version": version,
            }
            yield filename, yaml.dump(doc, default_flow_style=False, sort_keys=False)

    @expose("/export_all")
    @has_access
    def export_all(self):
        """Export all tag rules as individual YAML files in the /tags directory."""
        tags_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "tags",
            "tags",
        )
        os.makedirs(tags_dir, exist_ok=True)
        exported = 0
        for filename, yaml_body in self._iter_export_yaml():
            filepath = os.path.join(tags_dir, filename)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(yaml_body)
            exported += 1
        flash(f"Exported {exported} rule(s) to {tags_dir}", "info")
        return redirect(url_for("TagRulesView.list"))

    @expose("/export_zip")
    @has_access
    def export_zip(self):
        """Download all tag rules as a ZIP archive of YAML files."""
        version = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for filename, yaml_body in self._iter_export_yaml():
                zip_file.writestr(filename, yaml_body)
        archive.seek(0)
        return send_file(
            archive,
            mimetype="application/zip",
            as_attachment=True,
            download_name=f"tagrules_{version}.zip",
        )


def validate_report_query_field(_form, field):
    """Attach offline query errors to the existing report form field."""
    try:
        field.data = validate_report_query(field.data, KVSearchView())
    except ValueError as error:
        raise ValidationError(str(error)) from error


class ReportsView(ModelView):
    """
    CRUD and manual execution interface for scheduled reports.
    """

    datamodel = SQLAInterface(Reports)
    list_columns = [
        "id",
        "active",
        "name",
        "schedule_html",
        "emails_html",
        "last_run_at",
        "next_run_at",
        "actions_html",
    ]
    show_columns = [
        "active",
        "name",
        "description",
        "query",
        "emails",
        "emails_html",
        "schedule_type",
        "schedule_day",
        "schedule_hour",
        "last_run_at",
        "next_run_at",
        "created_at",
        "updated_at",
        "actions_html",
    ]
    add_columns = [
        "name",
        "active",
        "description",
        "query",
        "emails",
        "schedule_type",
        "schedule_day",
        "schedule_hour",
    ]
    edit_columns = add_columns
    add_form_extra_fields = {
        "active": BooleanField("Report active", default=False),
        "query": TextAreaField(
            "Search query", validators=[validate_report_query_field]
        ),
        "schedule_type": SelectField(
            "Schedule type",
            choices=[("monthly", "Monthly"), ("weekly", "Weekly")],
            default="monthly",
        ),
    }
    edit_form_extra_fields = {
        "active": BooleanField("Report active"),
        "query": TextAreaField(
            "Search query", validators=[validate_report_query_field]
        ),
        "schedule_type": SelectField(
            "Schedule type",
            choices=[("monthly", "Monthly"), ("weekly", "Weekly")],
        ),
    }
    search_columns = ["name", "description", "query", "emails", "active"]
    base_order = ("updated_at", "desc")
    label_columns = {
        "id": "ID",
        "active": "Report active",
        "name": "Report Name",
        "description": "Description",
        "query": "Search query",
        "emails": "Reporting emails",
        "emails_html": "Reporting emails",
        "schedule_type": "Schedule type",
        "schedule_day": "Day (monthly: 1-28; weekly: 1=Monday, 7=Sunday)",
        "schedule_hour": "Hour UTC",
        "schedule_html": "Schedule",
        "last_run_at": "Last report",
        "next_run_at": "Next automatic report",
        "created_at": "Created",
        "updated_at": "Updated",
        "actions_html": "Actions",
    }

    def _normalize_report_item(self, item):
        query = validate_report_query(item.query, KVSearchView())
        normalize_report_fields(item)
        item.query = query
        item.active = bool(item.active)
        item.next_run_at = compute_next_report_run(item)
        return item

    def pre_add(self, item):
        return self._normalize_report_item(item)

    def pre_update(self, item):
        return self._normalize_report_item(item)

    @staticmethod
    def _preview_status_payload(state):
        return {
            "status": state.get("status", "missing"),
            "step": state.get("step", "generation"),
            "pdns_done": int(state.get("pdns_done") or 0),
            "pdns_total": int(state.get("pdns_total") or 0),
            "result_url": state.get("result_url"),
            "error": state.get("error", ""),
        }

    @staticmethod
    def _preview_state_allowed(state):
        return state and str(state.get("owner_id")) == str(current_user.get_id())

    def _run_preview_job(self, job_id, report_id, owner_id):
        """
        Generate a preview in a background thread and expose coarse progress.
        """

        def progress_callback(step, **kwargs):
            updates = {"step": step, "status": "running"}
            updates.update(kwargs)
            set_report_preview_state(job_id, **updates)

        with app.app_context():
            try:
                report = (
                    db.session.query(Reports)
                    .filter(Reports.id == report_id)
                    .one_or_none()
                )
                if report is None:
                    raise ValueError("Report not found")

                markdown, from_dt, to_dt, _results = self._build_report(
                    report,
                    progress_callback=progress_callback,
                )
                set_report_preview_state(
                    job_id,
                    status="done",
                    step="complete",
                    report_id=report_id,
                    owner_id=owner_id,
                    markdown=markdown,
                    from_dt=from_dt,
                    to_dt=to_dt,
                    result_url=f"/reportsview/preview_result/{job_id}",
                    error="",
                )
            except Exception as error:  # pylint: disable=broad-except
                logger.exception("Report preview job %s failed", job_id)
                set_report_preview_state(
                    job_id,
                    status="error",
                    step="error",
                    report_id=report_id,
                    owner_id=owner_id,
                    error=str(error),
                )
            finally:
                db.session.remove()

    @staticmethod
    @pinned_read
    def _build_report(report, run_at=None, progress_callback=None):
        def update_progress(step, **kwargs):
            if progress_callback:
                progress_callback(step, **kwargs)

        run_at = ensure_utc_naive(run_at)
        update_progress("generation")
        from_dt, to_dt = compute_report_interval(report, run_at=run_at)
        results = KVSearchView().execute_search(
            report.query,
            datetime_to_epoch(from_dt),
            datetime_to_epoch(to_dt),
        )
        if not results.get("status"):
            raise ValueError(results.get("msg_error") or "Invalid report query")

        indexer = KVrocksIndexer(
            db.app.config["KVROCKS_HOST"], db.app.config["KVROCKS_PORT"]
        )
        per_ip_ports, port_counter = collect_report_ports(
            indexer,
            results.get("results") or {},
        )
        per_ip_tags = collect_report_tags(
            indexer,
            results.get("results") or {},
        )
        per_ip_requested_fqdns = collect_report_requested_fqdns(
            indexer,
            results.get("results") or {},
            results.get("requested_hostnames"),
        )
        meili_index = client.index("plum")
        try:
            ptr_last_seen_months = int(
                db.app.config.get("REPORT_PTR_LAST_SEEN_MONTHS", 6) or 6
            )
        except (TypeError, ValueError):
            ptr_last_seen_months = 6
        ptr_last_seen_months = max(1, ptr_last_seen_months)
        ptr_cutoff_ts = datetime_to_epoch(
            compute_report_ptr_cutoff(to_dt, months=ptr_last_seen_months)
        )
        per_ip_ptr_fqdns = collect_report_ptr_fqdns(
            lambda uid: KVSearchView.load_meili_document(meili_index, uid)[0],
            results.get("results") or {},
            timestamps=results.get("timestamps") or {},
            min_last_seen_ts=ptr_cutoff_ts,
        )
        new_open_ports = {}
        previous_from_dt, previous_to_dt = compute_previous_report_interval(
            report,
            from_dt,
            to_dt,
        )
        update_progress("comparison")
        if previous_from_dt and previous_to_dt:
            previous_results = KVSearchView().execute_search(
                report.query,
                datetime_to_epoch(previous_from_dt),
                datetime_to_epoch(previous_to_dt),
            )
            if not previous_results.get("status"):
                raise ValueError(
                    previous_results.get("msg_error") or "Invalid previous report query"
                )
            previous_per_ip_ports, _previous_port_counter = collect_report_ports(
                indexer,
                previous_results.get("results") or {},
            )
            new_open_ports = compute_new_open_ports(
                per_ip_ports,
                previous_per_ip_ports,
            )
        result_ips = list((results.get("results") or {}).keys())
        per_ip_existing_fqdns = {}
        for ip in result_ips:
            per_ip_existing_fqdns[ip] = (
                per_ip_ptr_fqdns.get(ip, []) if per_ip_ptr_fqdns else []
            ) + (per_ip_requested_fqdns.get(ip, []) if per_ip_requested_fqdns else [])
        update_progress("pdns", pdns_done=0, pdns_total=len(result_ips))
        pdns_warnings = []
        per_ip_pdns_fqdns = collect_report_passive_dns_fqdns(
            db.app.config,
            result_ips,
            per_ip_existing_fqdns,
            progress_callback=lambda done, total: update_progress(
                "pdns",
                pdns_done=done,
                pdns_total=total,
            ),
            warning_callback=pdns_warnings.append,
        )
        update_progress("complete")
        markdown = build_report_markdown(
            report,
            results,
            per_ip_ports,
            port_counter,
            from_dt,
            to_dt,
            per_ip_tags=per_ip_tags,
            per_ip_requested_fqdns=per_ip_requested_fqdns,
            per_ip_ptr_fqdns=per_ip_ptr_fqdns,
            per_ip_pdns_fqdns=per_ip_pdns_fqdns,
            new_open_ports=new_open_ports,
            pdns_warnings=pdns_warnings,
        )
        return markdown, from_dt, to_dt, results

    @expose("/preview_loading/<int:pk>")
    @has_access
    def preview_loading(self, pk):
        """
        Show the modal before starting a potentially slow report preview.
        """
        report = db.session.query(Reports).filter(Reports.id == pk).one_or_none()
        if report is None:
            return make_response("Report not found", 404)

        return self.render_template(
            "report_preview_loading.html",
            report=report,
            title=f"Preview {report.name}",
        )

    @expose("/preview_start/<int:pk>", methods=["POST"])
    @has_access
    def preview_start(self, pk):
        """
        Start async preview generation.
        """
        cleanup_report_preview_states()
        report = db.session.query(Reports).filter(Reports.id == pk).one_or_none()
        if report is None:
            return jsonify({"error": "Report not found"}), 404

        job_id = uuid.uuid4().hex
        owner_id = str(current_user.get_id())
        set_report_preview_state(
            job_id,
            status="queued",
            step="generation",
            report_id=pk,
            owner_id=owner_id,
            created_at=time.time(),
            pdns_done=0,
            pdns_total=0,
            error="",
        )
        thread = threading.Thread(
            target=self._run_preview_job,
            args=(job_id, pk, owner_id),
            daemon=True,
        )
        thread.start()
        return jsonify({"job_id": job_id})

    @expose("/preview_status/<string:job_id>")
    @has_access
    def preview_status(self, job_id):
        """
        Return async preview progress.
        """
        state = get_report_preview_state(job_id)
        if state is None:
            return jsonify({"error": "Preview job not found"}), 404
        if not self._preview_state_allowed(state):
            return jsonify({"error": "Forbidden"}), 403
        return jsonify(self._preview_status_payload(state))

    @expose("/preview_result/<string:job_id>")
    @has_access
    def preview_result(self, job_id):
        """
        Render a completed async preview.
        """
        state = get_report_preview_state(job_id)
        if state is None:
            return make_response("Preview job not found", 404)
        if not self._preview_state_allowed(state):
            return make_response("Forbidden", 403)
        if state.get("status") != "done":
            return redirect(url_for("ReportsView.show", pk=state.get("report_id")))

        report = (
            db.session.query(Reports)
            .filter(Reports.id == state.get("report_id"))
            .one_or_none()
        )
        if report is None:
            return make_response("Report not found", 404)

        return self.render_template(
            "report_preview.html",
            report=report,
            report_html=Markup(render_report_markdown_html(state.get("markdown", ""))),
            from_dt=state.get("from_dt"),
            to_dt=state.get("to_dt"),
            pdf_url=url_for("ReportsView.preview_pdf", job_id=job_id),
        )

    @expose("/preview_pdf/<string:job_id>")
    @has_access
    def preview_pdf(self, job_id):
        """Download a completed report preview as a PDF."""
        state = get_report_preview_state(job_id)
        if state is None:
            return make_response("Preview job not found", 404)
        if not self._preview_state_allowed(state):
            return make_response("Forbidden", 403)
        if state.get("status") != "done":
            return make_response("Report preview is not complete", 409)

        report = (
            db.session.query(Reports)
            .filter(Reports.id == state.get("report_id"))
            .one_or_none()
        )
        if report is None:
            return make_response("Report not found", 404)

        filename = re.sub(r"[^A-Za-z0-9._-]+", "_", str(report.name)).strip("._")
        response = make_response(
            generate_report_pdf(report.name, state.get("markdown", ""))
        )
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{filename or "report"}.pdf"'
        )
        return response

    @expose("/preview/<int:pk>")
    @has_access
    def preview(self, pk):
        """
        Render the report Markdown without sending it.
        """
        report = db.session.query(Reports).filter(Reports.id == pk).one_or_none()
        if report is None:
            return make_response("Report not found", 404)

        try:
            markdown, from_dt, to_dt, _results = self._build_report(report)
        except ValueError as error:
            flash(str(error), "danger")
            return redirect(url_for("ReportsView.show", pk=pk))

        return self.render_template(
            "report_preview.html",
            report=report,
            report_html=Markup(render_report_markdown_html(markdown)),
            from_dt=from_dt,
            to_dt=to_dt,
        )

    @expose("/run/<int:pk>")
    @has_access
    def run(self, pk):
        """
        Manually send a report, regardless of automatic scheduling state.
        """
        report = db.session.query(Reports).filter(Reports.id == pk).one_or_none()
        if report is None:
            return make_response("Report not found", 404)

        run_at = utcnow_iso()
        try:
            markdown, _from_dt, to_dt, _results = self._build_report(report)
            send_report_markdown(db.app.config, report, markdown)
            report.last_run_at = ensure_utc_naive(to_dt)
            report.next_run_at = compute_next_report_run(report, now=to_dt)
            db.session.commit()
            flash("Report sent", "success")
        except Exception as error:  # pylint: disable=broad-except
            db.session.rollback()
            flash(f"Report failed: {error}", "danger")
            logger.exception("Manual report %s failed at %s", pk, run_at)

        return redirect(url_for("ReportsView.show", pk=pk))


class SearchFilterUnavailable(RuntimeError):
    """Search verification could not complete."""


def _normalize_profile_port(query):
    """Translate a standalone 'port 443' to the stored field:value syntax."""
    parts = []
    changed = False
    for token in tokenize_query(query):
        if parts and parts[-1].lower() == "port" and re.fullmatch(r"[0-9]+", token.raw):
            parts[-1] = f"port:{int(token.raw)}"
            changed = True
        else:
            parts.append(token.raw)
    return " ".join(parts) if changed else query


@pinned_read
def validate_profile_search_query(query, require_candidate=True, *, preview=False):
    """Validate a historical search draft and require at least one observation."""
    if query is None:
        return None
    if not isinstance(query, str):
        raise ValueError("Search query must be a string.")
    query = query.strip()
    if not query:
        return None
    if len(query) > 2048:
        raise ValueError("Search query must be at most 2048 characters.")
    search = KVSearchView()
    query, criteria, options = compile_filtered_query(
        _normalize_profile_port(query), search, normalize=True
    )
    # pylint: disable=protected-access
    days, _, _ = search._extract_since_days(query)
    if days is not None and days > 90:
        raise ValueError("since: must be between 1 and 90 days.")
    if not require_candidate:
        return query
    window, _, _ = search._resolve_since_time_range(days or 30)

    config = current_app.config
    indexer = KVrocksIndexer(
        config["KVROCKS_HOST"], config["KVROCKS_PORT"], socket_timeout=4
    )
    try:
        if preview:
            candidates = filtered_candidates(
                indexer,
                client.index("plum"),
                criteria,
                window["from_ts"],
                window["to_ts"],
                config,
                timeout=3,
                options=options,
            )
            pairs = set()
            try:
                for _target, _kind, address, ports in candidates:
                    for port in sorted(ports):
                        pairs.add((address, port))
                        if len(pairs) >= 5:
                            return sorted(pairs)
            except TimeoutError:
                if not pairs:
                    raise
            return sorted(pairs)
        candidate = first_scan_candidate(
            indexer,
            client.index("plum"),
            criteria,
            window["from_ts"],
            window["to_ts"],
            config,
            options=options,
        )
    except (MeilisearchApiError, RedisError, TimeoutError, OSError) as error:
        logger.warning("Scan profile search validation unavailable", exc_info=True)
        raise SearchFilterUnavailable(
            "Search filter validation is unavailable. Try again."
        ) from error
    if candidate is None:
        raise ValueError("This filter returned no scan candidates.")
    return query


def validate_profile_search_query_field(form, field):
    """Keep an invalid draft in the form with its validation error."""
    if form.apply_to_all.data:
        return
    if not str(field.data or "").strip():
        raise ValidationError(
            "Enter a Search query or enable Apply to all scans."
        )
    try:
        field.data = validate_profile_search_query(
            field.data, require_candidate=bool(form.scan_enabled.data)
        )
    except (ValueError, SearchFilterUnavailable) as error:
        raise ValidationError(str(error)) from error


class ScanprofilesView(ModelView):
    """
    This class implements GUI for
    """

    datamodel = SQLAInterface(ScanProfiles)
    add_template = "add_scanprofilesview.html"
    edit_template = "edit_scanprofilesview.html"
    list_template = "list_scanprofilesview.html"
    show_template = "show_scanprofilesview.html"
    list_columns = [
        "name",
        "scan_tool",
        "scan_frequency_display",
        "priority",
        "ports",
        "list_nses",
        "list_nmap_additional_params",
        "apply_to_all",
        "scan_enabled",
        "current_cycle_summary_html",
    ]
    search_columns = [
        "name",
        "scan_cycle_minutes",
        "priority",
        "apply_to_all",
    ]
    add_columns = [
        "scan_enabled",
        "name",
        "scan_cycle_minutes",
        "priority",
        "ports",
        "apply_to_all",
        "search_query",
        "scan_tool",
        "nses",
        "nmap_additional_params",
        "detect_protocol",
    ]
    edit_columns = add_columns.copy()
    show_columns = [
        "name",
        "scan_tool",
        "detect_protocol",
        "scan_frequency_display",
        "priority",
        "priority_retag_pending",
        "ports",
        "nses",
        "nmap_additional_params",
        "apply_to_all",
        "search_query",
        "scan_enabled",
    ]
    add_form_extra_fields = {
        "scan_cycle_minutes": ScanFrequencyField(
            "Scan Frequency",
            default=720,
            description="Enter minutes (90) or days (15d). Stored in minutes.",
            render_kw={"class": "form-control", "placeholder": "720 or 15d"},
        ),
        "search_query": StringField(
            "Search query (draft)",
            description=(
                "Default window 30 days, maximum 90. Use target:fqdn, target:ip, "
                "target:ipv4 or target:ipv6. limit:N caps distinct targets."
            ),
            validators=[validate_profile_search_query_field],
            render_kw={"class": "form-control", "maxlength": 2048},
        ),
        "scan_enabled": BooleanField(
            "Scan enabled",
            default=True,
            description="Disable to suspend job creation and dispatch for this profile, for both target and search-based scans.",
        ),
        "scan_tool": SelectField(
            "Scan tool",
            choices=[("nmap", "Nmap"), ("masscan", "Masscan")],
            default="nmap",
            description="Scanner used for jobs created from this profile.",
        ),
        "detect_protocol": BooleanField("Detect protocol", default=False),
        "priority": build_priority_field(),
        "ports": RemoteRelatedMultipleField(
            "Ports",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="ports",
            endpoint="ScanprofilesView.ports_remote",
        ),
        "nses": RemoteRelatedMultipleField(
            "Nse Scripts",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="nses",
            endpoint="ScanprofilesView.nses_remote",
        ),
    }
    edit_form_extra_fields = {
        "scan_cycle_minutes": add_form_extra_fields["scan_cycle_minutes"],
        "search_query": add_form_extra_fields["search_query"],
        "scan_enabled": add_form_extra_fields["scan_enabled"],
        "scan_tool": add_form_extra_fields["scan_tool"],
        "detect_protocol": add_form_extra_fields["detect_protocol"],
        "priority": build_priority_field(),
        "ports": RemoteRelatedMultipleField(
            "Ports",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="ports",
            endpoint="ScanprofilesView.ports_remote",
        ),
        "nses": RemoteRelatedMultipleField(
            "Nse Scripts",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="nses",
            endpoint="ScanprofilesView.nses_remote",
        ),
    }
    label_columns = {
        "search_query": "Search query (draft)",
        "scan_frequency_display": "Scan Frequency",
        "scan_enabled": "Scan enabled",
        "scan_tool": "Scan tool",
        "detect_protocol": "Detect protocol",
        "nses": "Nse Scripts",
        "nmap_additional_params": "nmap additional params",
        "list_nses": "Nse Scripts",
        "list_nmap_additional_params": "nmap additional params",
        "apply_to_all": "Apply to all scans",
        "scan_cycle_minutes": "Scan Frequency (min)",
        "priority_retag_pending": "Priority retag pending",
        "current_cycle_summary_html": "Scan Cycles",
        "cycle_summary_html": "Scan Cycles",
    }

    @expose("/filter_preview")
    @prioritized_search
    def filter_preview(self):
        """Read a small preview with the existing profile add/edit permissions."""
        if not any(
            appbuilder.sm.has_access(permission, self.class_permission_name)
            for permission in ("can_add", "can_edit")
        ):
            abort(403)
        try:
            pairs = validate_profile_search_query(
                request.args.get("q", ""), preview=True
            )
        except ValueError as error:
            return jsonify(error=str(error)), 400
        except SearchFilterUnavailable:
            return (
                jsonify(error="Search filter validation is unavailable. Try again."),
                503,
            )
        return jsonify(candidates=pairs or [])

    @expose("/target_evaluation/<int:pk>")
    @has_access
    @permission_name("show")
    def target_evaluation(self, pk):
        """Return progress for the current visible profile's filtered cycle."""
        if self.datamodel.get(pk, self._base_filters) is None:
            abort(404)
        cycle = (
            db.session.query(
                ScanProfileCycles.id,
                ScanProfileCycles.filter_revision,
                ScanProfileCycles.preparation_status,
            )
            .filter_by(scanprofile_id=pk, status="running")
            .order_by(ScanProfileCycles.id.desc())
            .first()
        )
        db.session.rollback()
        if not cycle or cycle.preparation_status not in {
            "pending",
            "extracting",
            "retry",
        }:
            return jsonify(evaluating=False)
        config = current_app.config
        indexer = KVrocksIndexer(config["KVROCKS_HOST"], config["KVROCKS_PORT"])
        try:
            progress = filter_progress(indexer.raw, cycle.id, cycle.filter_revision)
        except RedisError:
            return jsonify(evaluating=True), 503
        return jsonify(evaluating=True, **progress)

    def process_form(self, form, is_created):
        # The browser omits disabled controls. Leave their stored values intact.
        if form.apply_to_all.data:
            del form["search_query"]
        if form.scan_tool.data == "masscan":
            del form["nses"]
            del form["nmap_additional_params"]
        else:
            del form["detect_protocol"]
        return super().process_form(form, is_created)

    def pre_add(self, item):
        normalize_priority(item)
        if not item.apply_to_all and not str(item.search_query or "").strip():
            raise ValueError(
                "Enter a Search query or enable Apply to all scans."
            )
        if item.scan_enabled:
            ScanProfiles.validate_banner_support(
                db.session, item.scan_tool, item.detect_protocol
            )
        if len(item.ports) == 0 and not (item.search_query and not item.apply_to_all):
            raise ValueError("At least one port is mandatory")
        if not item.scan_cycle_minutes or item.scan_cycle_minutes <= 0:
            raise ValueError("Scan frequency must be greater than 0 minute")
        if item.search_query and not item.apply_to_all:
            item.filter_revision = 1
        return self

    def pre_update(self, item):
        normalize_priority(item)
        if not item.apply_to_all and not str(item.search_query or "").strip():
            raise ValueError(
                "Enter a Search query or enable Apply to all scans."
            )
        if item.scan_enabled:
            ScanProfiles.validate_banner_support(
                db.session, item.scan_tool, item.detect_protocol
            )
        # Flask-AppBuilder updates the model instance before pre_update is
        # called, so old/new priority comparison is not reliable here. Marking
        # pending on every profile edit is cheap: the scheduler only updates
        # queued jobs whose priority actually differs from the current profile.
        item.priority_retag_pending = True
        if item.search_query and not item.apply_to_all:
            item.filter_revision = int(item.filter_revision or 0) + 1
        if len(item.ports) == 0 and not (item.search_query and not item.apply_to_all):
            raise ValueError("At least one port is mandatory")
        if not item.scan_cycle_minutes or item.scan_cycle_minutes <= 0:
            raise ValueError("Scan frequency must be greater than 0 minute")
        return self

    @staticmethod
    def _remote_limit():
        try:
            return min(int(request.args.get("limit", 30)), 100)
        except (TypeError, ValueError):
            return 30

    @staticmethod
    def _remote_ids():
        raw_ids = []
        if request.args.get("ids"):
            raw_ids.extend(request.args.get("ids", "").split(","))
        raw_ids.extend(request.args.getlist("ids"))

        ids = []
        for raw_id in raw_ids:
            raw_id = str(raw_id).strip()
            if raw_id.isdigit():
                ids.append(int(raw_id))
        return list(dict.fromkeys(ids))

    @staticmethod
    def _json_results(items):
        return jsonify([{"id": item.id, "text": str(item)} for item in items])

    @expose("/ports_remote", methods=["GET"])
    @has_access
    def ports_remote(self):
        """
        AJAX endpoint for port lookup on scan profile forms.
        """
        query = request.args.get("q", "").strip()
        limit = self._remote_limit()
        selected_ids = self._remote_ids()

        if selected_ids:
            items = (
                db.session.query(Ports)
                .filter(Ports.id.in_(selected_ids))
                .order_by(Ports.value.asc())
                .all()
            )
            return self._json_results(items)

        if len(query) < 1:
            return jsonify([])

        filters = [
            Ports.name.ilike(f"%{query}%"),
            Ports.proto_to_port.ilike(f"%{query}%"),
            (Protos.value + ":" + cast(Ports.value, String)).ilike(f"%{query}%"),
        ]
        if query.isdigit():
            filters.append(Ports.value == int(query))

        items = (
            db.session.query(Ports)
            .join(Ports.proto)
            .filter(or_(*filters))
            .order_by(Ports.value.asc())
            .limit(limit)
            .all()
        )
        return self._json_results(items)

    @expose("/nses_remote", methods=["GET"])
    @has_access
    def nses_remote(self):
        """
        AJAX endpoint for NSE lookup on scan profile forms.
        """
        query = request.args.get("q", "").strip()
        limit = self._remote_limit()
        selected_ids = self._remote_ids()

        if selected_ids:
            items = (
                db.session.query(Nses)
                .filter(Nses.id.in_(selected_ids))
                .order_by(Nses.name.asc())
                .all()
            )
            return self._json_results(items)

        if len(query) < 1:
            return jsonify([])

        items = (
            db.session.query(Nses)
            .filter(or_(Nses.name.ilike(f"%{query}%"), Nses.hash.ilike(f"%{query}%")))
            .order_by(Nses.name.asc())
            .limit(limit)
            .all()
        )
        return self._json_results(items)

    @expose("/targets_remote", methods=["GET"])
    @has_access
    def targets_remote(self):
        """
        AJAX endpoint for target lookup on scan profile forms.
        """
        query = request.args.get("q", "").strip()
        limit = self._remote_limit()
        selected_ids = self._remote_ids()

        if selected_ids:
            items = (
                db.session.query(Targets)
                .filter(Targets.id.in_(selected_ids))
                .order_by(Targets.value.asc())
                .all()
            )
            return self._json_results(items)

        if len(query) < 1:
            return jsonify([])

        items = (
            db.session.query(Targets)
            .filter(
                or_(
                    Targets.value.ilike(f"%{query}%"),
                    Targets.description.ilike(f"%{query}%"),
                )
            )
            .order_by(Targets.value.asc())
            .limit(limit)
            .all()
        )
        return self._json_results(items)


class TargetScanStatesView(ModelView):
    """
    Status view for Target/Profile scan state.
    """

    datamodel = SQLAInterface(TargetScanStates)
    list_title = "List Job Metrics"
    list_template = "list_targetscanstatesview.html"
    base_permissions = ["can_list", "can_show"]
    list_columns = ["target", "scanprofile", "working", "last_scan", "duration_html"]
    search_columns = ["target", "scanprofile", "working"]
    show_columns = [
        "target",
        "scanprofile",
        "working",
        "last_scan",
        "last_previous_scan",
        "duration_html",
    ]
    edit_columns = []
    add_columns = []
    base_order = ("last_scan", "desc")
    search_form_extra_fields = {
        "target": RemoteRelatedField(
            "Target",
            validators=[Optional()],
            datamodel=datamodel,
            col_name="target",
            endpoint="TargetScanStatesView.targets_remote",
        )
    }
    label_columns = {
        "target": "Target",
        "scanprofile": "Scan Profile",
        "last_scan": "Last Scan",
        "last_previous_scan": "Previous Scan",
        "duration_html": "Scan Cycle",
    }

    @staticmethod
    def _remote_limit():
        try:
            return min(int(request.args.get("limit", 30)), 100)
        except (TypeError, ValueError):
            return 30

    @staticmethod
    def _remote_ids():
        raw_ids = []
        if request.args.get("ids"):
            raw_ids.extend(request.args.get("ids", "").split(","))
        raw_ids.extend(request.args.getlist("ids"))

        ids = []
        for raw_id in raw_ids:
            raw_id = str(raw_id).strip()
            if raw_id.isdigit():
                ids.append(int(raw_id))
        return list(dict.fromkeys(ids))

    @staticmethod
    def _json_results(items):
        return jsonify([{"id": item.id, "text": str(item)} for item in items])

    @expose("/targets_remote", methods=["GET"])
    @has_access
    def targets_remote(self):
        """
        AJAX endpoint for target lookup on target scan state filters.
        """
        query = request.args.get("q", "").strip()
        limit = self._remote_limit()
        selected_ids = self._remote_ids()

        if selected_ids:
            items = (
                db.session.query(Targets)
                .filter(Targets.id.in_(selected_ids))
                .order_by(Targets.value.asc())
                .all()
            )
            return self._json_results(items)

        if len(query) < 1:
            return jsonify([])

        items = (
            db.session.query(Targets)
            .filter(
                or_(
                    Targets.value.ilike(f"%{query}%"),
                    Targets.description.ilike(f"%{query}%"),
                )
            )
            .order_by(Targets.value.asc())
            .limit(limit)
            .all()
        )
        return self._json_results(items)


class ProtosView(ModelView):
    """
    This class implements GUI for
    """

    datamodel = SQLAInterface(Protos)
    list_title = "List Protocols"
    label_columns = {
        "value": "Protocol",
        "name": "Description",
    }
    list_columns = ["value", "name"]

    def pre_add(self, item):
        # Upper case protocol values
        item.value = item.value.upper()
        return self


def validate_port_pair(form, field):
    """Attach duplicate errors to the port number on both add and edit forms."""
    if form.proto.data is not None and field.data is not None:
        try:
            Ports.check_available(
                db.session, form.proto.data, field.data, getattr(form, "_id", None)
            )
        except ValueError as error:
            raise ValidationError(str(error)) from error


class PortsView(ModelView):
    """
    This class implements GUI for
    """

    datamodel = SQLAInterface(Ports)
    label_columns = {
        "value": "Port",
        "name": "Description",
        "scanprofiles": "Scan Profiles",
        "proto": "Protocol",
    }
    list_columns = ["value", "proto", "name"]
    edit_columns = ["value", "proto", "name", "scanprofiles"]
    add_columns = ["value", "proto", "name", "scanprofiles"]
    validators_columns = {"value": [validate_port_pair]}
    base_order = ("value", "asc")  # Latest finished on top.


class StatsView(BaseView):
    """
    Small operational statistics page.
    """

    default_view = "index"

    @expose("/")
    @has_access
    def index(self):
        """Load only the metrics for the selected statistics tab."""
        stats_tab = request.args.get("tab")
        stats_tab = (
            stats_tab
            if stats_tab in ("overview", "ingestion", "detections")
            else "scanning"
        )
        period = request.args.get("period", "hour")
        tool = request.args.get("tool", "all")
        period = period if period in PERIODS else "hour"
        tool = tool if tool in ("all", "nmap", "masscan") else "all"
        page = {
            "title": "Stats",
            "stats_tab": stats_tab,
            "period": period,
            "tool": tool,
        }
        if stats_tab == "detections":
            return self.render_template(
                "stats.html",
                detections=read_snapshot(state_directory()),
                refresh_time=app.config.get("STATS_REFRESH_TIME", "02:00"),
                **page,
            )
        if stats_tab == "scanning":
            return self.render_template(
                "stats.html",
                activity=activity_series(db.session, utcnow_naive(), period, tool),
                **page,
            )
        if stats_tab == "ingestion":
            return self.render_template(
                "stats.html",
                ingestion=ingestion_series(db.session, utcnow_naive(), period),
                **page,
            )
        return self.render_template(
            "stats.html",
            stats=read_snapshot(state_directory(), OVERVIEW_FILE),
            refresh_time=app.config.get("STATS_REFRESH_TIME", "02:00"),
            **page,
        )


appbuilder.add_view(
    KVSearchView, "Search Scans", icon="fa-magnifying-glass", category="Analytics"
)
appbuilder.add_view(
    MeiliSearchView, "Token Search", icon="fa-magnifying-glass", category="Analytics"
)
appbuilder.add_separator(category="Analytics")
appbuilder.add_view_no_menu(IPDetailView)
appbuilder.add_view(
    ApiKeysView, name="", category=None
)  # See Security.py for additional conf.
appbuilder.add_view(TargetsView, "Targets", icon="fa-bullseye", category="Config")
appbuilder.add_link(
    "Bulk Import",
    href="/targetsview/bulk_import",
    category="Config",
    icon="fa-cart-arrow-down",
)
appbuilder.add_separator(category="Config")
appbuilder.add_view(
    ScanprofilesView, "Scan Profiles", icon="fa-fingerprint", category="Config"
)
appbuilder.add_view(
    NsesView, "Nse Scripts", icon="fa-regular fa-file-lines", category="Config"
)
appbuilder.add_view(
    CollectedHeadersView,
    "Header Collection",
    icon="fa-list-check",
    category="Config",
)
appbuilder.add_view(TagRulesView, "Tag Rules", icon="fa-tags", category="Config")
appbuilder.add_view(ReportsView, "Reports", icon="fa-file-text-o", category="Analytics")
appbuilder.add_view(ProtosView, "Protocols", icon="fa-network-wired", category="Config")
appbuilder.add_view(PortsView, "Ports", icon="fa-folder-open-o", category="Config")
appbuilder.add_view(JobsView, "Job Status", icon="fa-chart-bar", category="Status")
appbuilder.add_view(
    TargetScanStatesView, "Jobs Metrics", icon="fa-chart-bar", category="Status"
)
appbuilder.add_view(BotsView, "Bot Status", icon="fa-robot", category="Status")
appbuilder.add_view(
    StatsView, "Stats", icon="fa-arrow-up-right-dots", category="Status"
)
db.create_all()
ensure_default_collected_headers(db.session)
ensure_rule_required_headers(db.session)
