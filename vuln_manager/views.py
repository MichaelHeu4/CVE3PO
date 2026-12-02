from django.core.paginator import Paginator
from django.views.decorators.http import require_POST
from django.shortcuts import render, redirect, get_object_or_404
from django.urls import reverse
from django.db import close_old_connections, transaction
from django.db.models import (
    Count,
    Q,
    Max,
    Min,
    Case,
    When,
    Value,
    IntegerField,
    Avg,
    Exists,
    OuterRef,
    Subquery,
    F,
    ExpressionWrapper,
    DurationField,
)
from django.db.models.functions import TruncDate
from pathlib import Path
from .models import (
    CRITICALITY_WEIGHTS,
    Host,
    HostSoftwareRelationship,
    Port,
    Vulnerability,
    VulnerabilityAuditEvent,
    Scan,
    Software,
    Extension,
    SystemSettings,
    CisaKevEntry, EpssEntry, FeedRun, CTIFeed, AITriageJob, WazuhContextSnapshot, WazuhInventorySync,
)
from .parser import nmap
from .parser import nuclei
from .parser import openvas
from .parser import osvscanner
from .parser import semgrep
from .parser import cyclonedx
from .utils import ai_triage
from .utils.audit import log_vulnerability_event
from .utils.vuln_dedup import create_or_update_vulnerability
from .utils.retention import stamp_fixed_at, bulk_delete_fixed_vulnerabilities
from .utils.osv_auto import enrich_software_with_feeds
from .utils.enrichment import get_cve_enrichment, apply_cve_enrichment
from .utils.listing import apply_sort
from .extensions import wrike as wrike_ext
from .extensions import shodan as shodan_ext
from .extensions import netbox as netbox_ext
from .utils import scheduler as scheduler_util
from .utils.wazuh_context import map_software, snapshot_port_rows, wazuh_api_config
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.contrib.auth import authenticate, login, logout
from django.contrib import messages
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.mail import EmailMessage
from django.utils.http import url_has_allowed_host_and_scheme
import io
from django.http import (
    FileResponse,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseNotFound,
    JsonResponse,
)
from django.utils.timezone import now
import datetime
from datetime import timedelta
import logging
import math
import re

from xhtml2pdf import pisa
from django.template.loader import render_to_string
import json
import threading

logger = logging.getLogger(__name__)

AGENT_PUBLIC_FILES = {
    "install.sh": "install.sh",
    "agent.env.example": "agent.env.example",
    "cve3po-agent-linux-amd64": "cve3po-agent-linux-amd64",
    "cve3po-agent-linux-amd64.sha256": "cve3po-agent-linux-amd64.sha256",
    "cve3po-agent-windows-amd64.exe": "cve3po-agent-windows-amd64.exe",
    "cve3po-agent-windows-amd64.exe.sha256": "cve3po-agent-windows-amd64.exe.sha256",
}

# Wazuh integration scripts that can be downloaded from the module config.
WAZUH_SCRIPT_FILES = {
    "custom-vuln": "custom-vuln",
    "custom-vuln.py": "custom-vuln.py",
}


def get_system_settings():
    settings_obj, _ = SystemSettings.objects.get_or_create(
        pk=1, defaults={"disable_register": settings.DISABLE_REGISTER}
    )
    return settings_obj


def get_wrike_config():
    settings_obj = get_system_settings()
    wrike_extension, _ = Extension.objects.get_or_create(name_id="wrike")
    return wrike_extension, settings_obj


def get_ai_triage_config():
    settings_obj = get_system_settings()
    ai_extension, _ = Extension.objects.get_or_create(name_id="ai_triage")
    return ai_extension, settings_obj


def _severity_order_case():
    return Case(
        When(severity__iexact="critical", then=Value(5)),
        When(severity__iexact="high", then=Value(4)),
        When(severity__iexact="medium", then=Value(3)),
        When(severity__iexact="low", then=Value(2)),
        When(severity__iexact="info", then=Value(1)),
        default=Value(0),
        output_field=IntegerField(),
    )


def _normalized_severity(request, param="severity"):
    severity = (request.GET.get(param) or "").lower()
    allowed = {choice[0] for choice in Vulnerability.SEVERITY_CHOICES}
    return severity if severity in allowed else ""


def login_view(request):
    next_url = request.GET.get("next", "dashboard")
    error_message = None
    login_identifier = ""
    if not url_has_allowed_host_and_scheme(
        url=next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        next_url = "dashboard"
    if request.user.is_authenticated:
        return redirect(next_url)
    if request.method == "POST":
        login_identifier = (
            request.POST.get("identifier") or request.POST.get("email") or ""
        ).strip()
        password = request.POST.get("password") or ""

        if not login_identifier or not password:
            error_message = "Please provide username/email and password."
            return render(
                request,
                "vuln_manager/login.html",
                {
                    "login_error": error_message,
                    "login_identifier": login_identifier,
                },
            )

        user = authenticate(
            request, username=login_identifier, password=password)
        if user is None and "@" in login_identifier:
            user_by_email = User.objects.filter(
                email__iexact=login_identifier).first()
            if user_by_email:
                user = authenticate(
                    request, username=user_by_email.username, password=password
                )
        if user is not None:
            login(request, user)
            return redirect(next_url)
        error_message = "Invalid credentials. Please check username/email and password."
    return render(
        request,
        "vuln_manager/login.html",
        {
            "login_error": error_message,
            "login_identifier": login_identifier,
        },
    )


def register_view(request):
    system_settings = get_system_settings()
    if system_settings.disable_register:
        logger.warning("Registration attempt while registration is disabled")
        return redirect("login")
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        email = (request.POST.get("email") or "").strip()
        password = request.POST.get("password") or ""

        def _fail(message):
            return render(
                request,
                "vuln_manager/register.html",
                {"register_error": message, "register_email": email},
            )

        if not email or not password:
            return _fail("Please provide an email and a password.")
        if User.objects.filter(username__iexact=email).exists():
            return _fail("An account with this email already exists.")
        try:
            validate_password(password)
        except ValidationError as exc:
            return _fail(" ".join(exc.messages))

        user = User.objects.create_user(
            username=email, email=email, password=password
        )
        login(request, user)
        return redirect("dashboard")
    return render(request, "vuln_manager/register.html")


@login_required
def logout_view(request):
    logout(request)
    return redirect("login")


def recalculate_host_criticality(host):
    # NetBox-owned criticality must not be raised by software propagation.
    if netbox_ext.manages_host(host):
        return
    max_weight = CRITICALITY_WEIGHTS.get(host.criticality, 0)
    for sw in host.software_inventory.all():
        sw_weight = CRITICALITY_WEIGHTS.get(sw.criticality, 0)
        if sw_weight > max_weight:
            max_weight = sw_weight
            host.criticality = sw.criticality
    host.save()


def _get_sla_thresholds():
    settings_obj = get_system_settings()
    try:
        critical_days = int(settings_obj.sla_critical_days)
    except (TypeError, ValueError):
        critical_days = 7
    try:
        high_days = int(settings_obj.sla_high_days)
    except (TypeError, ValueError):
        high_days = 30
    return max(1, critical_days), max(1, high_days)


def _build_dashboard_report_context():
    from .dashboard_views import ACTIVE, dashboard_counts, exposed_host_data, ordered_findings
    from django.utils import timezone

    today = timezone.localdate()
    active = Vulnerability.objects.filter(status__in=ACTIVE)
    findings = list(ordered_findings(active))
    for finding in findings:
        hosts = {host.pk: host for host in finding.software.hosts.all()} if finding.software else {}
        if finding.host_id:
            hosts[finding.host_id] = finding.host
        finding.dashboard_hosts = sorted(hosts.values(), key=lambda host: (str(host).lower(), host.pk))
    hosts, host_counts = exposed_host_data(active, today)
    attention_hosts = [host for host in hosts if host.needs_attention]
    attention_hosts.sort(key=lambda host: (not bool(host.act_count), not bool(host.attend_count), -host.critical_count, -host.high_count, (host.hostname or host.ip_address).lower(), host.pk))
    return {
        "report_date": timezone.localtime(),
        "today": today,
        "counts": dashboard_counts(active, today),
        "host_counts": host_counts,
        "findings": findings,
        "attention_hosts": attention_hosts,
    }


def _render_dashboard_pdf_buffer():
    context = _build_dashboard_report_context()
    html = render_to_string("vuln_manager/report_pdf.html", context)
    buffer = io.BytesIO()
    pisa_status = pisa.CreatePDF(html, dest=buffer)
    if pisa_status.err:
        return None
    buffer.seek(0)
    return buffer


def _is_agent_module_active():
    return Extension.objects.filter(name_id="agent_api", is_active=True).exists()


@login_required
def agent_install_guide(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    if not _is_agent_module_active():
        return HttpResponseNotFound()

    base_url = request.build_absolute_uri("/").rstrip("/")
    install_script_url = f"{base_url}/agent/latest/install.sh"
    binary_url = f"{base_url}/agent/latest/cve3po-agent-linux-amd64"
    sha256_url = f"{base_url}/agent/latest/cve3po-agent-linux-amd64.sha256"
    api_url = f"{base_url}/api/inventory/update/"
    agent_hosts = (
        HostSoftwareRelationship.objects.filter(source="agent")
        .values(
            "host_id",
            "host__ip_address",
            "host__hostname",
            "host__operating_system",
            "host__last_scanned",
        )
        .annotate(agent_packages=Count("software_id", distinct=True))
        .order_by("host__ip_address")
    )
    return render(
        request,
        "vuln_manager/agent_install.html",
        {
            "install_script_url": install_script_url,
            "binary_url": binary_url,
            "sha256_url": sha256_url,
            "windows_binary_url": f"{base_url}/agent/latest/cve3po-agent-windows-amd64.exe",
            "windows_sha256_url": f"{base_url}/agent/latest/cve3po-agent-windows-amd64.exe.sha256",
            "agent_config_url": f"{base_url}/agent/latest/agent.env.example",
            "api_url": api_url,
            "agent_hosts": agent_hosts,
        },
    )


def agent_latest_file(request, filename):
    if not _is_agent_module_active():
        return HttpResponseNotFound()

    relative_name = AGENT_PUBLIC_FILES.get(filename)
    if not relative_name:
        return HttpResponseNotFound()

    base_dir = Path(settings.BASE_DIR) / "software-agent"
    file_path = (base_dir / relative_name).resolve()
    try:
        file_path.relative_to(base_dir.resolve())
    except ValueError:
        return HttpResponseNotFound()

    if not file_path.exists() or not file_path.is_file():
        return HttpResponseNotFound()

    return FileResponse(
        open(file_path, "rb"), as_attachment=True, filename=file_path.name
    )


@login_required
def wazuh_script_download(request, filename):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")

    relative_name = WAZUH_SCRIPT_FILES.get(filename)
    if not relative_name:
        return HttpResponseNotFound()

    base_dir = Path(settings.BASE_DIR) / "vuln_manager" / "extensions" / "scripts"
    file_path = (base_dir / relative_name).resolve()
    try:
        file_path.relative_to(base_dir.resolve())
    except ValueError:
        return HttpResponseNotFound()

    if not file_path.exists() or not file_path.is_file():
        return HttpResponseNotFound()

    return FileResponse(
        open(file_path, "rb"),
        as_attachment=True,
        filename=file_path.name,
        content_type="application/octet-stream",
    )


@login_required
def export_dashboard_pdf(request):
    buffer = _render_dashboard_pdf_buffer()
    if buffer is None:
        return HttpResponse("Fehler bei der PDF-Erstellung", status=500)
    return FileResponse(
        buffer,
        as_attachment=True,
        filename=f"cve3po_report_{now().strftime('%Y%m%d')}.pdf",
    )


@login_required
def dashboard(request):
    host_count = Host.objects.count()
    latest_port_ids = Port.objects.values("host").annotate(
        latest_scan_id=Max("scan_id")
    )
    port_count = Port.objects.filter(
        scan_id__in=[
            item["latest_scan_id"] for item in latest_port_ids if item["latest_scan_id"]
        ]
    ).count()

    # One aggregate over the whole table replaces ~9 separate COUNT queries
    # (each previously a full scan of the vulnerabilities table).
    status_counts = Vulnerability.objects.aggregate(
        total=Count("id"),
        fixed=Count("id", filter=Q(status="fixed")),
        risk_accepted=Count("id", filter=Q(status="risk_accepted")),
        false_positive=Count("id", filter=Q(status="false_positive")),
        open_status=Count("id", filter=Q(status="open")),
        in_progress=Count("id", filter=Q(status="in_progress")),
        # Severity split of fixed vulns feeds the security score's remediation
        # component; folded into this existing aggregate so it costs no extra
        # query (severity values are stored lowercase, so an exact match uses
        # the (status, severity) index).
        fixed_critical=Count("id", filter=Q(status="fixed", severity="critical")),
        fixed_high=Count("id", filter=Q(status="fixed", severity="high")),
        fixed_medium=Count("id", filter=Q(status="fixed", severity="medium")),
        fixed_low=Count("id", filter=Q(status="fixed", severity="low")),
    )
    resolved_count = status_counts["fixed"]
    ignored_count = status_counts["risk_accepted"]
    total_non_fp = status_counts["total"] - status_counts["false_positive"]
    remediation_rate = (
        round((resolved_count / total_non_fp) * 100, 1) if total_non_fp else 0
    )

    # Open vulnerabilities (excluding fixed/false_positive). Fetch the small
    # open set once and derive the severity split, ages and every SLA metric in
    # Python, instead of issuing a separate full-table scan for each of them.
    all_open_vulns = Vulnerability.objects.exclude(
        status__in=["fixed", "false_positive"]
    )
    sla_critical_days, sla_high_days = _get_sla_thresholds()
    now_dt = now()
    crit_breach_before = now_dt - timedelta(days=sla_critical_days)
    high_breach_before = now_dt - timedelta(days=sla_high_days)
    crit_appr_from = now_dt - timedelta(days=sla_critical_days)
    crit_appr_before = now_dt - timedelta(days=max(0, sla_critical_days - 3))
    high_appr_from = now_dt - timedelta(days=sla_high_days)
    high_appr_before = now_dt - timedelta(days=max(0, sla_high_days - 7))
    crit_compliant_before = now_dt - timedelta(days=max(0, sla_critical_days - 3))
    high_compliant_before = now_dt - timedelta(days=max(0, sla_high_days - 7))

    severity_map = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    open_ages = []
    open_total_rows = 0
    sla_breach_count = 0
    sla_approaching_count = 0
    sla_compliant_count = 0
    for sev, first_seen in all_open_vulns.values_list("severity", "first_seen"):
        open_total_rows += 1
        s = (sev or "").lower()
        if s in severity_map:
            severity_map[s] += 1
        if first_seen:
            open_ages.append(max((now_dt - first_seen).days, 0))

        is_crit = s == "critical"
        is_high = s == "high"
        if first_seen and (
            (is_crit and first_seen < crit_breach_before)
            or (is_high and first_seen < high_breach_before)
        ):
            sla_breach_count += 1
        if first_seen and (
            (is_crit and crit_appr_from <= first_seen < crit_appr_before)
            or (is_high and high_appr_from <= first_seen < high_appr_before)
        ):
            sla_approaching_count += 1
        breached_for_compliance = first_seen and (
            (is_crit and first_seen < crit_compliant_before)
            or (is_high and first_seen < high_compliant_before)
        )
        if not breached_for_compliance:
            sla_compliant_count += 1

    vuln_count = open_total_rows - severity_map["info"]
    avg_open_age_days = round(
        sum(open_ages) / len(open_ages), 1) if open_ages else 0
    oldest_open_days = max(open_ages) if open_ages else 0

    reopened_30d = VulnerabilityAuditEvent.objects.filter(
        action="reopened", created_at__gte=now_dt - timedelta(days=30)
    ).count()

    # Impacted assets: hosts carrying an open vuln directly or via installed
    # software. Two id-set queries over the small open set, instead of an
    # OR-joined DISTINCT count across the entire hosts table.
    impacted_host_ids = set(
        all_open_vulns.filter(host__isnull=False).values_list(
            "host_id", flat=True
        )
    )
    impacted_host_ids.update(
        all_open_vulns.filter(software__hosts__isnull=False).values_list(
            "software__hosts", flat=True
        )
    )
    impacted_assets_count = len(impacted_host_ids)
    exposure_rate = (
        round((impacted_assets_count / host_count)
              * 100, 1) if host_count else 0
    )

    # Host Cluster Metrics (criticality x exposure) — one aggregate each
    # instead of 4 + 4 separate COUNT queries.
    HIGH_CRIT = ["Critical", "High"]
    LOW_CRIT = ["Medium", "Low"]
    host_clusters = Host.objects.aggregate(
        c1=Count("id", filter=Q(criticality__in=HIGH_CRIT, is_exposed=True)),
        c2=Count("id", filter=Q(criticality__in=LOW_CRIT, is_exposed=True)),
        c3=Count("id", filter=Q(criticality__in=HIGH_CRIT, is_exposed=False)),
        c4=Count("id", filter=Q(criticality__in=LOW_CRIT, is_exposed=False)),
    )
    cluster_1_count = host_clusters["c1"]
    cluster_2_count = host_clusters["c2"]
    cluster_3_count = host_clusters["c3"]
    cluster_4_count = host_clusters["c4"]

    vuln_clusters = all_open_vulns.aggregate(
        c1=Count("id", filter=Q(host__criticality__in=HIGH_CRIT, host__is_exposed=True)),
        c2=Count("id", filter=Q(host__criticality__in=LOW_CRIT, host__is_exposed=True)),
        c3=Count("id", filter=Q(host__criticality__in=HIGH_CRIT, host__is_exposed=False)),
        c4=Count("id", filter=Q(host__criticality__in=LOW_CRIT, host__is_exposed=False)),
    )
    cluster_1_vuln_count = vuln_clusters["c1"]
    cluster_2_vuln_count = vuln_clusters["c2"]
    cluster_3_vuln_count = vuln_clusters["c3"]
    cluster_4_vuln_count = vuln_clusters["c4"]

    # Active (non-fixed / non-FP) crit/high/medium vulns linked to a host either
    # directly (host FK) OR via installed software, deduped per (host, vuln).
    # Gathered once here and reused twice below: by the security score's exposure
    # component and by the Top Risky Assets ranking.
    risk_weights = {"critical": 10, "high": 5, "medium": 2}
    active_sev_vulns = Vulnerability.objects.exclude(
        status__in=["fixed", "false_positive"]
    ).filter(severity__in=risk_weights.keys())

    severity_by_vuln = {}
    host_vuln_pairs = set()
    for row in active_sev_vulns.values("id", "severity", "host_id"):
        severity_by_vuln[row["id"]] = row["severity"]
        if row["host_id"]:
            host_vuln_pairs.add((row["host_id"], row["id"]))
    for row in active_sev_vulns.filter(software__hosts__isnull=False).values(
        "id", "software__hosts"
    ):
        host_vuln_pairs.add((row["software__hosts"], row["id"]))

    # Security Score (0–100): a composite of three sub-scores so that both the
    # remediation effort and the current open risk shape the result, and the
    # score degrades smoothly instead of collapsing to 0 under a large backlog
    # (the previous formula was an unbounded penalty that clamped to 0 as soon
    # as the open count grew, ignoring everything already fixed).
    #
    #   R – remediation effectiveness: severity-weighted share of vulns already
    #       fixed vs. still open. Credits patching work.
    #   S – SLA compliance: share of open critical/high still within SLA.
    #   E – open critical/high exposure per host, on an exponential decay curve
    #       so heavy backlogs bend the score down without a hard cliff. Each
    #       open crit/high is weighted by the host it sits on, so risk on
    #       internet-exposed / business-critical hosts counts more.
    #
    # Weights, host-context factors and the decay constant are calibrated
    # against the live data set; tune them here.
    SCORE_W_REMEDIATION = 0.4
    SCORE_W_SLA = 0.3
    SCORE_W_EXPOSURE = 0.3
    SEV_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1}
    # Host-context multipliers for the exposure sub-score: an open crit/high on
    # an internet-exposed and/or business-critical host weighs more than the
    # same finding on an internal, low-value host.
    EXPOSURE_FACTOR = {True: 2.0, False: 1.0}
    HOST_CRIT_FACTOR = {"Critical": 2.0, "High": 1.5, "Medium": 1.0, "Low": 0.75}
    NEUTRAL_HOST_FACTOR = 1.0  # unknown criticality / vuln with no host
    # Context-weighted crit/high risk density (per host) at which the exposure
    # sub-score falls to ~37% (1/e). Higher = more lenient. Calibrated so the
    # current backlog lands in the honest "needs attention" band.
    EXPOSURE_DECAY_K = 61

    fixed_by_severity = {
        "critical": status_counts["fixed_critical"],
        "high": status_counts["fixed_high"],
        "medium": status_counts["fixed_medium"],
        "low": status_counts["fixed_low"],
    }
    weighted_open = sum(severity_map[sev] * w for sev, w in SEV_WEIGHTS.items())
    weighted_fixed = sum(
        (fixed_by_severity[sev] or 0) * w for sev, w in SEV_WEIGHTS.items()
    )

    # R: severity-weighted remediation ratio.
    if weighted_fixed + weighted_open > 0:
        remediation_subscore = (
            100 * weighted_fixed / (weighted_fixed + weighted_open)
        )
    else:
        remediation_subscore = 100

    # S: share of open critical/high still within SLA (sla_breach_count already
    # counts only breached crit/high, so it is a subset of open_crit_high).
    open_crit_high = severity_map["critical"] + severity_map["high"]
    if open_crit_high > 0:
        sla_subscore = 100 * (
            1 - min(sla_breach_count, open_crit_high) / open_crit_high
        )
    else:
        sla_subscore = 100

    # E: context-weighted open critical/high exposure per host on an
    # exponential decay curve. Each open crit/high contributes its severity
    # weight scaled by the risk of the host it sits on (exposure x criticality),
    # taking the worst-case host for a vuln attached to several, and a neutral
    # factor for a vuln with no host. Reuses severity_by_vuln / host_vuln_pairs
    # (already gathered above for the risky-asset ranking) so it needs no query
    # of its own beyond the small host-context lookup (one row per host).
    if host_count > 0:
        host_ctx_factor = {
            hid: EXPOSURE_FACTOR[bool(exposed)]
            * HOST_CRIT_FACTOR.get(crit, NEUTRAL_HOST_FACTOR)
            for hid, crit, exposed in Host.objects.values_list(
                "id", "criticality", "is_exposed"
            )
        }
        ch_best_factor = {}
        for host_id, vuln_id in host_vuln_pairs:
            if severity_by_vuln[vuln_id] not in ("critical", "high"):
                continue
            factor = host_ctx_factor.get(host_id, NEUTRAL_HOST_FACTOR)
            ch_best_factor[vuln_id] = max(
                ch_best_factor.get(vuln_id, 0.0), factor
            )
        effective_ch_risk = sum(
            SEV_WEIGHTS[sev] * ch_best_factor.get(vid, NEUTRAL_HOST_FACTOR)
            for vid, sev in severity_by_vuln.items()
            if sev in ("critical", "high")
        )
        exposure_density = effective_ch_risk / host_count
        exposure_subscore = 100 * math.exp(-exposure_density / EXPOSURE_DECAY_K)
    else:
        exposure_subscore = 100

    score = (
        SCORE_W_REMEDIATION * remediation_subscore
        + SCORE_W_SLA * sla_subscore
        + SCORE_W_EXPOSURE * exposure_subscore
    )

    # Breakdown for the score's info tooltip on the dashboard.
    score_breakdown = {
        "remediation": {
            "value": round(remediation_subscore),
            "weight": round(SCORE_W_REMEDIATION * 100),
        },
        "sla": {
            "value": round(sla_subscore),
            "weight": round(SCORE_W_SLA * 100),
        },
        "exposure": {
            "value": round(exposure_subscore),
            "weight": round(SCORE_W_EXPOSURE * 100),
        },
    }

    # Vulnerability Trend (Last 14 days): "Active" vs "Fixed", cumulative by
    # scan upload date. Two grouped queries + a running total in Python replace
    # the previous 28 per-day COUNT queries (each a full join to scans with a
    # non-indexable DATE() on uploaded_at).
    today = datetime.date.today()
    trend_days = [today - datetime.timedelta(days=i) for i in range(13, -1, -1)]
    trend_labels = [day.strftime("%d.%m") for day in trend_days]

    def _cumulative_by_upload_date(queryset):
        per_date = [
            (row["day"], row["c"])
            for row in queryset.annotate(day=TruncDate("scan__uploaded_at"))
            .values("day")
            .annotate(c=Count("id"))
            if row["day"] is not None
        ]
        per_date.sort()
        series = []
        running = 0
        idx = 0
        for day in trend_days:
            while idx < len(per_date) and per_date[idx][0] <= day:
                running += per_date[idx][1]
                idx += 1
            series.append(running)
        return series

    trend_open = _cumulative_by_upload_date(
        Vulnerability.objects.exclude(status__in=["fixed", "false_positive"])
    )
    trend_fixed = _cumulative_by_upload_date(
        Vulnerability.objects.filter(status="fixed")
    )

    # Top Risky Assets (weighted), from the (host, vuln) pairs gathered above.
    host_risk = {}
    for host_id, vuln_id in host_vuln_pairs:
        host_risk[host_id] = (
            host_risk.get(host_id, 0) + risk_weights[severity_by_vuln[vuln_id]]
        )

    top_host_ids = sorted(host_risk, key=host_risk.get, reverse=True)[:5]
    hosts_by_id = {h.id: h for h in Host.objects.filter(id__in=top_host_ids)}
    top_hosts = []
    for host_id in top_host_ids:
        host = hosts_by_id.get(host_id)
        if host:
            host.risk_score = host_risk[host_id]
            top_hosts.append(host)

    recent_vulns = all_open_vulns.select_related("host").order_by("-id")[:5]
    top_software = (
        Software.objects.annotate(
            active_vulns=Count(
                "vulnerabilities",
                filter=~Q(vulnerabilities__status__in=[
                          "fixed", "false_positive"]),
            )
        )
        .filter(active_vulns__gt=0)
        .order_by("-active_vulns", "name")[:5]
    )

    top_ports = (
        Port.objects.filter(
            scan_id__in=[
                item["latest_scan_id"]
                for item in latest_port_ids
                if item["latest_scan_id"]
            ]
        )
        .values("port_number", "service_name")
        .annotate(count=Count("id"))
        .order_by("-count")[:5]
    )

    software_count = Software.objects.count()

    avg_proc_time_ms = (
        Vulnerability.objects.filter(ai_proc_time__gt=0).aggregate(Avg("ai_proc_time"))[
            "ai_proc_time__avg"
        ]
        or 0
    )
    ai_context = {
        "proc_time": round(avg_proc_time_ms / 1000, 2),
    }
    status_map = {
        "open": status_counts["open_status"],
        "in_progress": status_counts["in_progress"],
        "fixed": resolved_count,
        "risk_accepted": ignored_count,
        "false_positive": status_counts["false_positive"],
    }

    context = {
        "host_count": host_count,
        "port_count": port_count,
        "vuln_count": vuln_count,
        "severity_map": severity_map,
        "score": round(score),
        "score_breakdown": score_breakdown,
        "trend_labels": json.dumps(trend_labels),
        "trend_open": json.dumps(trend_open),
        "trend_fixed": json.dumps(trend_fixed),
        "top_hosts": top_hosts,
        "top_software": top_software,
        "recent_vulns": recent_vulns,
        "top_ports": top_ports,
        "software_count": software_count,
        "ai": ai_context,
        "resolved_count": resolved_count,
        "ignored_count": ignored_count,
        "impacted_assets_count": impacted_assets_count,
        "exposure_rate": exposure_rate,
        "remediation_rate": remediation_rate,
        "avg_open_age_days": avg_open_age_days,
        "oldest_open_days": oldest_open_days,
        "sla_breach_count": sla_breach_count,
        "sla_critical_days": sla_critical_days,
        "sla_high_days": sla_high_days,
        "reopened_30d": reopened_30d,
        "status_map": status_map,
        "sla_approaching_count": sla_approaching_count,
        "sla_compliant_count": sla_compliant_count,
        "cluster_1_count": cluster_1_count,
        "cluster_2_count": cluster_2_count,
        "cluster_3_count": cluster_3_count,
        "cluster_4_count": cluster_4_count,
        "cluster_1_vuln_count": cluster_1_vuln_count,
        "cluster_2_vuln_count": cluster_2_vuln_count,
        "cluster_3_vuln_count": cluster_3_vuln_count,
        "cluster_4_vuln_count": cluster_4_vuln_count,
        "user": request.user,
    }
    return render(request, "vuln_manager/dashboard.html", context)


@login_required
def host_list(request):
    query = (request.GET.get("q") or "").strip()
    hosts_query = Host.objects.all()
    if query:
        hosts_query = hosts_query.filter(
            Q(ip_address__icontains=query)
            | Q(hostname__icontains=query)
            | Q(operating_system__icontains=query)
            | Q(criticality__icontains=query)
        )
    hosts_query, sort = apply_sort(
        request,
        hosts_query,
        allowed={
            "host": ["ip_address", "hostname"],
            "os": "operating_system",
            "criticality": "criticality",
            "last_seen": "last_scanned",
        },
        default_key="host",
        default_dir="asc",
    )

    # Pagination
    paginator = Paginator(hosts_query, 25)  # 25 per page
    page_number = request.GET.get("page")
    hosts = paginator.get_page(page_number)

    for host in hosts:
        latest_scan = host.ports.aggregate(latest=Max("scan_id"))["latest"]
        host.current_port_count = (
            host.ports.filter(
                scan_id=latest_scan).count() if latest_scan else 0
        )
        inherited_q = (
            Vulnerability.objects.filter(
                Q(host=host) | Q(software__hosts=host))
            .exclude(status__in=["fixed", "false_positive"])
            .distinct()
        )
        host.num_vulns = inherited_q.exclude(severity="info").count()
        host.num_info = inherited_q.filter(severity="info").count()
    return render(
        request,
        "vuln_manager/host_list.html",
        {"hosts": hosts, "query": query, "sort": sort},
    )


@login_required
def host_detail(request, pk):
    host = get_object_or_404(Host, pk=pk)
    latest_scan_id = host.ports.aggregate(latest=Max("scan_id"))["latest"]
    active_ports = host.ports.filter(
        scan_id=latest_scan_id).order_by("port_number")
    historic_ports = (
        host.ports.exclude(scan_id=latest_scan_id)
        .values("port_number", "service_name")
        .distinct()
    )
    active_port_nums = [p.port_number for p in active_ports]
    closed_ports = [
        p for p in historic_ports if p["port_number"] not in active_port_nums
    ]
    show_mode = request.GET.get("mode", "all")
    severity_filter = _normalized_severity(request)
    if show_mode == "direct":
        vulns_query = host.vulnerabilities.exclude(
            status__in=["fixed", "false_positive"]
        ).order_by("-severity")
    else:
        vulns_query = (
            Vulnerability.objects.filter(
                Q(host=host) | Q(software__hosts=host))
            .exclude(status__in=["fixed", "false_positive"])
            .distinct()
            .order_by("-severity")
        )
    if severity_filter:
        vulns_query = vulns_query.filter(severity=severity_filter)

    # Paginate Threats
    vuln_paginator = Paginator(vulns_query, 20)
    vuln_page_number = request.GET.get("vuln_page")
    vulns = vuln_paginator.get_page(vuln_page_number)
    host_timeline_raw = (
        host.vulnerabilities.exclude(status="false_positive")
        .values("scan__id", "scan__uploaded_at")
        .annotate(count=Count("id"))
        .order_by("scan__uploaded_at")
    )
    host_timeline_labels = [
        item["scan__uploaded_at"].strftime("%d.%m %H:%M") for item in host_timeline_raw
    ]
    host_timeline_values = [item["count"] for item in host_timeline_raw]

    # Software Inventory with Pagination
    sw_query = host.software_inventory.annotate(
        active_vulns=Count(
            "vulnerabilities",
            filter=(
                Q(vulnerabilities__host=host) | Q(
                    vulnerabilities__software__hosts=host)
            )
            & ~Q(vulnerabilities__status__in=["fixed", "false_positive"]),
        )
    )
    inventory_query = (request.GET.get("inv_q") or "").strip()
    if inventory_query:
        sw_query = sw_query.filter(
            Q(name__icontains=inventory_query)
            | Q(version__icontains=inventory_query)
            | Q(vendor__icontains=inventory_query)
        )
    sw_query = sw_query.order_by("name")

    sw_paginator = Paginator(sw_query, 20)
    sw_page_number = request.GET.get("sw_page")
    installed_software = sw_paginator.get_page(sw_page_number)

    active_tab = request.GET.get("tab", "threats")
    has_agent_data = HostSoftwareRelationship.objects.filter(
        host=host, source="agent"
    ).exists()
    shodan_available = Extension.objects.filter(
        name_id="shodan", is_active=True
    ).exclude(api_token__isnull=True).exclude(api_token="").exists()

    wazuh_snapshot = WazuhContextSnapshot.objects.filter(host=host).select_related("host").prefetch_related("host__software_inventory").first()
    wazuh_rows = snapshot_port_rows(wazuh_snapshot)

    return render(
        request,
        "vuln_manager/host_detail.html",
        {
            "host": host,
            "active_ports": active_ports,
            "closed_ports": closed_ports,
            "vulns": vulns,
            "timeline_labels": json.dumps(host_timeline_labels),
            "timeline_values": json.dumps(host_timeline_values),
            "installed_software": installed_software,
            "inventory_query": inventory_query,
            "show_mode": show_mode,
            "severity_filter": severity_filter,
            "severity_choices": Vulnerability.SEVERITY_CHOICES,
            "active_tab": active_tab,
            "has_agent_data": has_agent_data,
            "criticality_choices": Host.CRITICALITY_CHOICES,
            "criticality_locked": netbox_ext.manages_host(host),
            "shodan_available": shodan_available,
            "ai_triage_active": Extension.objects.filter(name_id="ai_triage", is_active=True).exists(),
            "host_software_count": host.software_inventory.count(),
            "wazuh_snapshot": wazuh_snapshot,
            "wazuh_listening": [row for row in wazuh_rows if row["category"] == "listening"],
            "wazuh_connections": [row for row in wazuh_rows if row["category"] == "connections"],
            "wazuh_udp_unknown": [row for row in wazuh_rows if row["category"] == "udp_unknown"],
            "wazuh_other": [row for row in wazuh_rows if row["category"] == "other"],
        },
    )


@login_required
def software_list(request):
    query = (request.GET.get("q") or "").strip()
    software_query = Software.objects.annotate(num_hosts=Count("hosts"))
    if query:
        software_query = software_query.filter(
            Q(name__icontains=query)
            | Q(version__icontains=query)
            | Q(vendor__icontains=query)
            | Q(criticality__icontains=query)
        )
    software_query, sort = apply_sort(
        request,
        software_query,
        allowed={
            "name": "name",
            "criticality": "criticality",
            "version": "version",
            "installs": "num_hosts",
        },
        default_key="name",
        default_dir="asc",
    )

    paginator = Paginator(software_query, 25)
    page_number = request.GET.get("page")
    software = paginator.get_page(page_number)

    return render(
        request,
        "vuln_manager/software_list.html",
        {"software": software, "query": query, "sort": sort},
    )


@login_required
def software_detail(request, pk):
    item = get_object_or_404(Software, pk=pk)
    hosts = item.hosts.all()
    severity_filter = _normalized_severity(request)
    vulns = (
        Vulnerability.objects.filter(software=item)
        .exclude(status="false_positive")
        .order_by("-severity")
    )
    if severity_filter:
        vulns = vulns.filter(severity=severity_filter)

    cluster_1 = []
    cluster_2 = []
    cluster_3 = []
    cluster_4 = []
    for host in hosts:
        is_crit = host.criticality in ["Critical", "High"]
        is_open = host.is_exposed
        if is_crit and is_open:
            cluster_1.append(host)
        elif not is_crit and is_open:
            cluster_2.append(host)
        elif is_crit and not is_open:
            cluster_3.append(host)
        else:
            cluster_4.append(host)

    wazuh_matches = []
    for host in hosts:
        snapshot = WazuhContextSnapshot.objects.filter(host=host).first()
        if snapshot:
            for match in map_software(host, snapshot.ports, snapshot.processes):
                if match.get("software_id") == item.pk:
                    wazuh_matches.append({"host": host, "snapshot": snapshot, "match": match})

    return render(
        request,
        "vuln_manager/software_detail.html",
        {
            "software": item,
            "wazuh_matches": wazuh_matches,
            "hosts": hosts,
            "cluster_1": cluster_1,
            "cluster_2": cluster_2,
            "cluster_3": cluster_3,
            "cluster_4": cluster_4,
            "vulns": vulns,
            "severity_filter": severity_filter,
            "severity_choices": Vulnerability.SEVERITY_CHOICES,
            "criticality_choices": Software.CRITICALITY_CHOICES,
            "osv_rescan_possible": bool(item.version),
            "ai_triage_active": Extension.objects.filter(name_id="ai_triage", is_active=True).exists(),
        },
    )


@login_required
@require_POST
def software_rescan_osv(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    sw = get_object_or_404(Software, pk=pk)
    if not sw.version:
        return HttpResponseForbidden("missing_version")

    worker = threading.Thread(
        target=enrich_software_with_feeds, args=(sw.id,), daemon=True
    )
    worker.start()
    return redirect("software_detail", pk=pk)


@login_required
def software_form(request, pk=None):
    sw = None
    if pk:
        sw = get_object_or_404(Software, pk=pk)

    if request.method == "POST":
        name = request.POST.get("name")
        version = request.POST.get("version")
        vendor = request.POST.get("vendor")
        port = request.POST.get("listening_port")
        criticality = request.POST.get("criticality")
        host_ids = request.POST.getlist("hosts")

        if sw:
            sw.name = name
            sw.version = version
            sw.vendor = vendor
            sw.listening_port = port if port else None
            sw.criticality = criticality if criticality else None
            sw.save()
        else:
            sw = Software.objects.create(
                name=name,
                version=version,
                vendor=vendor,
                listening_port=port if port else None,
                criticality=criticality if criticality else None,
            )

        if host_ids:
            sw.hosts.set(host_ids)
            for host in sw.hosts.all():
                recalculate_host_criticality(host)
        else:
            sw.hosts.clear()

        return redirect("software_list")

    hosts = Host.objects.all().order_by("ip_address")
    return render(
        request,
        "vuln_manager/software_form.html",
        {
            "hosts": hosts,
            "software": sw,
            "criticality_choices": Software.CRITICALITY_CHOICES,
        },
    )


@login_required
def update_software_criticality(request, pk):
    if request.method == "POST":
        sw = get_object_or_404(Software, pk=pk)
        criticality = request.POST.get("criticality")
        sw.criticality = criticality if criticality != "" else None
        sw.save()
        for host in sw.hosts.all():
            recalculate_host_criticality(host)
    return redirect("software_detail", pk=pk)


@login_required
def delete_software(request, pk):
    if request.method == "POST":
        sw = get_object_or_404(Software, pk=pk)
        sw.delete()
    return redirect("software_list")


@login_required
def remove_host_from_software(request, software_pk, host_pk):
    if request.method == "POST":
        sw = get_object_or_404(Software, pk=software_pk)
        host = get_object_or_404(Host, pk=host_pk)
        sw.hosts.remove(host)
        recalculate_host_criticality(host)
    return redirect("software_detail", pk=software_pk)


@login_required
def update_host_criticality(request, pk):
    if request.method == "POST":
        host = get_object_or_404(Host, pk=pk)
        if netbox_ext.manages_host(host):
            return HttpResponseForbidden("criticality_managed_by_netbox")
        criticality = request.POST.get("criticality")
        host.criticality = criticality if criticality != "" else None
        host.criticality_source = "manual"
        host.save()
        recalculate_host_criticality(host)
    return redirect("host_detail", pk=pk)


@login_required
def update_host_exposure(request, pk):
    if request.method == "POST":
        host = get_object_or_404(Host, pk=pk)
        host.is_exposed = request.POST.get("is_exposed") == "1"
        host.save(update_fields=["is_exposed"])
    return redirect("host_detail", pk=pk)


@login_required
def vuln_add(request):
    if request.method == "POST":
        ip_address = request.POST.get("ip_address")
        cve_id = request.POST.get("cve_id")
        severity = request.POST.get("severity")
        name = request.POST.get("name")
        description = request.POST.get("description")
        poc = request.POST.get("poc")
        software_id = request.POST.get("software")
        host_obj = None
        if ip_address:
            host_obj, _ = Host.objects.get_or_create(ip_address=ip_address)
        manual_scan = (
            Scan.objects.filter(scan_type="MANUAL").order_by(
                "-uploaded_at").first()
        )
        if not manual_scan:
            manual_scan = Scan.objects.create(scan_type="MANUAL")
        sw_obj = Software.objects.get(pk=software_id) if software_id else None
        vuln = create_or_update_vulnerability(
            host=host_obj,
            scan=manual_scan,
            software=sw_obj,
            cve_id=cve_id,
            severity=severity,
            name=name,
            description=description,
            nuclei_poc=poc,
            actor=f"user:{request.user.username}",
        )
        log_vulnerability_event(
            vuln, "updated", user=request.user, details={"source": "manual_entry"}
        )
        if host_obj:
            return redirect("host_detail", pk=host_obj.id)
        elif sw_obj:
            return redirect("software_detail", pk=sw_obj.id)
        return redirect("dashboard")
    return render(
        request,
        "vuln_manager/vuln_form.html",
        {
            "severity_choices": Vulnerability.SEVERITY_CHOICES,
            "software_list": Software.objects.all().order_by("name"),
        },
    )


@login_required
def delete_vulnerability(request, pk):
    if request.method == "POST":
        vuln = get_object_or_404(Vulnerability, pk=pk)
        host_id = vuln.host.id if vuln.host else None
        log_vulnerability_event(
            vuln,
            "deleted",
            user=request.user,
            details={"cve_id": vuln.cve_id, "name": vuln.name},
        )
        vuln.delete()
        if host_id:
            return redirect("host_detail", pk=host_id)
    return redirect("dashboard")


@login_required
@require_POST
def delete_fixed_vulnerabilities(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")

    bulk_delete_fixed_vulnerabilities(user=request.user, tag="fixed")
    return redirect("/vulnerabilities/?status=resolved")


@login_required
def host_form(request, pk=None):
    host_obj = None
    if pk:
        host_obj = get_object_or_404(Host, pk=pk)

    if request.method == "POST":
        ip_address = request.POST.get("ip_address")
        hostname = request.POST.get("hostname")
        operating_system = request.POST.get("operating_system")
        criticality = request.POST.get("criticality")
        is_exposed = request.POST.get("is_exposed") == "1"

        if not host_obj:
            host_obj = Host(ip_address=ip_address)
        else:
            host_obj.ip_address = ip_address

        host_obj.hostname = hostname
        host_obj.operating_system = operating_system
        # NetBox-owned criticality is read-only here; keep the synced value.
        if not netbox_ext.manages_host(host_obj):
            host_obj.criticality = criticality or None
            host_obj.criticality_source = "manual"
        host_obj.is_exposed = is_exposed
        host_obj.save()
        return redirect("host_list")

    context = {
        "host_obj": host_obj,
        "criticality_choices": Host.CRITICALITY_CHOICES,
        "criticality_locked": bool(host_obj and netbox_ext.manages_host(host_obj)),
    }
    return render(request, "vuln_manager/host_form.html", context)


@login_required
def port_list(request):
    query = (request.GET.get("q") or "").strip()
    latest_scan_ids = Port.objects.values(
        "host").annotate(latest=Max("scan_id"))
    active_port_ids = [item["latest"]
                       for item in latest_scan_ids if item["latest"]]
    ports_query = (
        Port.objects.filter(scan_id__in=active_port_ids)
        .select_related("host")
    )
    if query:
        ports_query = ports_query.filter(
            Q(port_number__icontains=query)
            | Q(service_name__icontains=query)
            | Q(host__ip_address__icontains=query)
            | Q(host__hostname__icontains=query)
        )

    # Group by (port, service): one block per exposed service, with its hosts.
    groups_map = {}
    for port in ports_query:
        key = (port.port_number, port.service_name)
        groups_map.setdefault(key, []).append(port.host)
    groups = []
    for (port_number, service_name), hosts in groups_map.items():
        groups.append({
            "port": port_number,
            "service": service_name,
            "hosts": sorted(hosts, key=lambda h: h.ip_address),
            "count": len(hosts),
        })
    groups.sort(key=lambda g: (g["port"], g["service"] or ""))

    paginator = Paginator(groups, 40)
    page_number = request.GET.get("page")
    port_groups = paginator.get_page(page_number)
    latest_wazuh = WazuhContextSnapshot.objects.filter(host_id=OuterRef("host_id")).order_by("-fetched_at", "-id").values("id")[:1]
    wazuh_rows = []
    for snapshot in WazuhContextSnapshot.objects.filter(id=Subquery(latest_wazuh)).select_related("host").prefetch_related("host__software_inventory"):
        for row in snapshot_port_rows(snapshot):
            searchable = [row["port"], row["address"], row["protocol"], row["state"], row["process"],
                          row["software_name"], row["host"].ip_address, row["host"].hostname]
            if not query or any(query.casefold() in str(value or "").casefold() for value in searchable):
                wazuh_rows.append(row)
    wazuh_rows.sort(key=lambda row: (row["host"].ip_address, str(row["port"] or ""), row["protocol"]))
    categories = [("listening", "Listening ports", "listen_page"), ("connections", "Connections", "connections_page"),
                  ("udp_unknown", "UDP sockets · state unavailable", "udp_page"), ("other", "Other / unclassified", "other_page")]
    wazuh_sections = [{"title": title, "page_param": param, "page": Paginator([r for r in wazuh_rows if r["category"] == category], 40).get_page(request.GET.get(param))}
                      for category, title, param in categories]
    return render(
        request,
        "vuln_manager/port_list.html",
        {"port_groups": port_groups, "wazuh_sections": wazuh_sections, "query": query},
    )


@login_required
def scan_list(request):
    query = (request.GET.get("q") or "").strip()
    base = Scan.objects.annotate(num_vulns=Count("vulnerabilities"))

    # Build the previous-same-type chain over the full chronological set so the
    # "compare diff" link stays correct regardless of display sort/pagination.
    prev_map = {}
    last_by_type = {}
    for s in base.order_by("uploaded_at").values("id", "scan_type"):
        prev_map[s["id"]] = last_by_type.get(s["scan_type"])
        last_by_type[s["scan_type"]] = s["id"]

    scans_query = base
    if query:
        scans_query = scans_query.filter(
            Q(scan_type__icontains=query) | Q(raw_file__icontains=query)
        )
    scans_query, sort = apply_sort(
        request,
        scans_query,
        allowed={
            "type": "scan_type",
            "date": "uploaded_at",
            "findings": "num_vulns",
        },
        default_key="date",
        default_dir="desc",
    )

    paginator = Paginator(scans_query, 50)
    page = paginator.get_page(request.GET.get("page"))
    # Resolve the previous-scan ids for the current page to real Scan objects in
    # a single query so the template/consumers get an object (with .pk), not a
    # bare id.
    prev_ids = {
        pid for pid in (prev_map.get(scan.id) for scan in page) if pid
    }
    prev_scans = Scan.objects.in_bulk(prev_ids)
    for scan in page:
        scan.previous_same_type = prev_scans.get(prev_map.get(scan.id))
    return render(
        request,
        "vuln_manager/scan_list.html",
        {"scans": page, "query": query, "sort": sort},
    )


@login_required
def scan_diff(request, pk):
    severity_order = _severity_order_case()

    current_scan = get_object_or_404(Scan, pk=pk)
    previous_scan = (
        Scan.objects.filter(
            scan_type=current_scan.scan_type, uploaded_at__lt=current_scan.uploaded_at
        )
        .order_by("-uploaded_at")
        .first()
    )
    next_scan = (
        Scan.objects.filter(
            scan_type=current_scan.scan_type, uploaded_at__gt=current_scan.uploaded_at
        )
        .order_by("uploaded_at")
        .first()
    )

    window_end = next_scan.uploaded_at if next_scan else now()

    new_findings = Vulnerability.objects.none()
    reopened_findings = Vulnerability.objects.none()
    fixed_findings = Vulnerability.objects.none()

    if previous_scan:
        current_detected = (
            Vulnerability.objects.filter(scan=current_scan)
            .exclude(status="false_positive")
            .annotate(sev_score=severity_order)
            .select_related("host", "software")
        )

        new_findings = current_detected.filter(
            first_seen__gt=previous_scan.uploaded_at
        ).order_by("-sev_score", "cve_id")

        reopened_findings = (
            current_detected.filter(
                audit_events__action="reopened",
                audit_events__created_at__gt=previous_scan.uploaded_at,
                audit_events__created_at__lte=window_end,
            )
            .distinct()
            .order_by("-sev_score", "cve_id")
        )

        fixed_findings = (
            Vulnerability.objects.filter(
                audit_events__action="status_changed",
                audit_events__details__to_status="fixed",
                audit_events__created_at__gt=previous_scan.uploaded_at,
                audit_events__created_at__lte=window_end,
            )
            .exclude(status="false_positive")
            .annotate(sev_score=severity_order)
            .select_related("host", "software")
            .distinct()
            .order_by("-sev_score", "cve_id")
        )

    context = {
        "current_scan": current_scan,
        "previous_scan": previous_scan,
        "next_scan": next_scan,
        "new_findings": new_findings,
        "reopened_findings": reopened_findings,
        "fixed_findings": fixed_findings,
        "summary": {
            "new_count": new_findings.count(),
            "reopened_count": reopened_findings.count(),
            "fixed_count": fixed_findings.count(),
        },
    }
    return render(request, "vuln_manager/scan_diff.html", context)


# Kanban board column config. Terminal states (fixed/risk_accepted/
# false_positive) are usually the largest and least relevant for daily work, so
# they are loaded lazily (0 cards until the user clicks "Load"). Only the two
# active columns are rendered eagerly. This keeps the initial DOM small instead
# of rendering a card per vulnerability and running the browser out of memory.
KANBAN_COLUMN_ORDER = ["open", "in_progress", "verification",
                       "fixed", "risk_accepted", "false_positive"]
KANBAN_EAGER_COLUMNS = {"open", "in_progress", "verification"}
KANBAN_PAGE_SIZE = 50


def _kanban_base_queryset(request):
    vulns = Vulnerability.objects.select_related("host", "software").annotate(
        sev_score=_severity_order_case()
    )
    severity_filter = _normalized_severity(request)
    if severity_filter:
        vulns = vulns.filter(severity=severity_filter)
    return vulns, severity_filter


@login_required
def kanban_board(request):
    vulns, severity_filter = _kanban_base_queryset(request)

    # One grouped query for every column's total instead of five COUNT queries.
    counts = {
        row["status"]: row["c"]
        for row in vulns.values("status").annotate(c=Count("id"))
    }

    columns = []
    for status_key in KANBAN_COLUMN_ORDER:
        total = counts.get(status_key, 0)
        eager = status_key in KANBAN_EAGER_COLUMNS
        cards = []
        if eager:
            cards = list(
                vulns.filter(status=status_key).order_by("-sev_score", "cve_id")[
                    :KANBAN_PAGE_SIZE
                ]
            )
        columns.append(
            {
                "key": status_key,
                "count": total,
                "cards": cards,
                "eager": eager,
                "has_more": total > len(cards),
                "next_page": 2 if eager else 1,
            }
        )

    return render(
        request,
        "vuln_manager/kanban_board.html",
        {
            "columns": columns,
            "severity_filter": severity_filter,
            "severity_choices": Vulnerability.SEVERITY_CHOICES,
            "page_size": KANBAN_PAGE_SIZE,
        },
    )


@login_required
def kanban_column(request, status_key):
    """Return one page of card HTML for a single board column (lazy load)."""
    if status_key not in KANBAN_COLUMN_ORDER:
        return HttpResponseNotFound()

    vulns, _ = _kanban_base_queryset(request)
    qs = vulns.filter(status=status_key).order_by("-sev_score", "cve_id")

    paginator = Paginator(qs, KANBAN_PAGE_SIZE)
    page_obj = paginator.get_page(request.GET.get("page"))

    html = render_to_string(
        "vuln_manager/partials/_kanban_cards.html",
        {"vulns": page_obj.object_list},
        request=request,
    )
    response = HttpResponse(html)
    response["X-Has-Next"] = "1" if page_obj.has_next() else "0"
    response["X-Next-Page"] = str(
        page_obj.next_page_number() if page_obj.has_next() else ""
    )
    return response


@login_required
def update_vuln_status(request, pk):
    if request.method == "POST":
        vuln = get_object_or_404(Vulnerability, pk=pk)
        content_type = request.content_type or ""
        is_json = content_type.startswith("application/json")
        new_status = request.POST.get("status")
        status_reason = (request.POST.get("status_reason") or "").strip()
        if not new_status and is_json:
            try:
                payload = json.loads(request.body or "{}")
                new_status = payload.get("status")
                status_reason = (payload.get("status_reason") or "").strip()
            except json.JSONDecodeError:
                new_status = None
        required_reason_statuses = {"risk_accepted", "false_positive"}
        if new_status in dict(Vulnerability.STATUS_CHOICES):
            if new_status in required_reason_statuses and not status_reason:
                if is_json:
                    return JsonResponse(
                        {
                            "status": "error",
                            "message": "status_reason_required",
                            "required_for": new_status,
                        },
                        status=400,
                    )
                return HttpResponse(
                    "status_reason_required",
                    status=400,
                    content_type="text/plain; charset=utf-8",
                )
            old_status = vuln.status
            if old_status == "verification" and new_status == "fixed":
                if not status_reason:
                    return JsonResponse({"status": "error", "message": "verification_evidence_required"}, status=400) if is_json else HttpResponse("verification_evidence_required", status=400)
                vuln.verification_notes = status_reason
            if new_status in required_reason_statuses:
                expires = request.POST.get("exception_expires", "") if not is_json else payload.get("exception_expires", "")
                if expires:
                    try:
                        parsed = datetime.date.fromisoformat(expires)
                        if parsed < now().date():
                            raise ValueError()
                    except ValueError:
                        return HttpResponse("invalid_exception_expiry", status=400)
                    vuln.exception_expires = parsed
                else:
                    vuln.exception_expires = None
                vuln.exception_reason = status_reason
                vuln.exception_reviewer = request.user
            vuln.status = new_status
            stamp_fixed_at(vuln)
            vuln.save()
            if old_status != new_status:
                details = {"from_status": old_status, "to_status": new_status}
                if status_reason:
                    details["status_reason"] = status_reason
                log_vulnerability_event(
                    vuln,
                    "status_changed",
                    user=request.user,
                    details=details,
                )
        if is_json:
            return JsonResponse({"status": "ok"}, status=200)
        referer = request.META.get("HTTP_REFERER")
        if referer and url_has_allowed_host_and_scheme(
            url=referer,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            return redirect(referer)
    return redirect("kanban_board")


@login_required
def vuln_list(request):
    query = (request.GET.get("q") or "").strip()
    severity = _normalized_severity(request)
    status_filter = request.GET.get("status", "active")
    active_vulns = Vulnerability.objects.exclude(status="false_positive")

    if status_filter == "resolved":
        vulns_query = active_vulns.filter(status="fixed")
    elif status_filter == "ignored":
        vulns_query = active_vulns.filter(status="risk_accepted")
    else:
        vulns_query = active_vulns.exclude(status="fixed")

    work_filter = request.GET.get("work", "")
    if work_filter == "mine":
        vulns_query = vulns_query.filter(assignee=request.user, status__in=["open", "in_progress", "verification"])
    elif work_filter == "overdue":
        vulns_query = vulns_query.filter(due_date__lt=now().date(), status__in=["open", "in_progress", "verification"])
    elif work_filter == "soon":
        vulns_query = vulns_query.filter(due_date__gte=now().date(), due_date__lte=now().date()+timedelta(days=7), status__in=["open", "in_progress", "verification"])
    elif work_filter == "exceptions":
        vulns_query = Vulnerability.objects.filter(status__in=["risk_accepted", "false_positive"], exception_expires__lte=now().date()+timedelta(days=30))
    if severity:
        vulns_query = vulns_query.filter(severity=severity.lower())

    if query:
        vulns_query = vulns_query.filter(
            Q(cve_id__icontains=query)
            | Q(name__icontains=query)
            | Q(description__icontains=query)
            | Q(host__ip_address__icontains=query)
            | Q(host__hostname__icontains=query)
            | Q(software__name__icontains=query)
            | Q(software__version__icontains=query)
        ).distinct()

    vulns_query = vulns_query.annotate(sev_score=_severity_order_case())
    vulns_query, sort = apply_sort(
        request,
        vulns_query,
        allowed={
            "cve": "cve_id",
            "severity": ["sev_score", "cve_id"],
            "name": "name",
            "target": ["host__ip_address", "software__name"],
            "status": "status",
        },
        default_key="severity",
        default_dir="desc",
    )

    # Pagination
    paginator = Paginator(vulns_query, 50)  # 50 per page for vulns
    page_number = request.GET.get("page")
    vulns = paginator.get_page(page_number)

    metrics = {
        "critical": active_vulns.filter(severity="critical").count(),
        "high": active_vulns.filter(severity="high").count(),
        "impacted_assets": Host.objects.filter(vulnerabilities__in=active_vulns)
        .distinct()
        .count(),
        "assets_total": Host.objects.distinct().count(),
        "software_total": Software.objects.distinct().count(),
        "impacted_software": Software.objects.filter(vulnerabilities__in=active_vulns)
        .distinct()
        .count(),
    }
    return render(
        request,
        "vuln_manager/vuln_list.html",
        {
            "vulns": vulns,
            "work_filter": work_filter,
            "severity": severity,
            "severity_choices": Vulnerability.SEVERITY_CHOICES,
            "status_filter": status_filter,
            "metrics": metrics,
            "query": query,
            "sort": sort,
        },
    )


@login_required
def vuln_detail(request, pk):
    vuln = get_object_or_404(
        Vulnerability.objects.select_related("host", "scan"), pk=pk
    )
    wrike_extension, settings_obj = get_wrike_config()
    wrike_ready = (
        wrike_extension.is_active
        and bool(wrike_extension.api_token)
        and bool(settings_obj.wrike_folder_id)
    )

    # All hosts touched by this finding: the directly linked host plus every
    # host the affected software is installed on (deduplicated). Grouped into
    # the same exposure x criticality clusters as the software detail page.
    affected = {}
    if vuln.host:
        affected[vuln.host.id] = vuln.host
    if vuln.software:
        for host in vuln.software.hosts.all():
            affected[host.id] = host
    affected_count = len(affected)
    cluster_1, cluster_2, cluster_3, cluster_4 = [], [], [], []
    for host in sorted(affected.values(), key=lambda h: h.ip_address):
        is_crit = host.criticality in ["Critical", "High"]
        is_open = host.is_exposed
        if is_crit and is_open:
            cluster_1.append(host)
        elif not is_crit and is_open:
            cluster_2.append(host)
        elif is_crit and not is_open:
            cluster_3.append(host)
        else:
            cluster_4.append(host)

    return render(
        request,
        "vuln_manager/vuln_detail.html",
        {
            "vuln": vuln,
            "users": User.objects.filter(is_active=True).order_by("username"),
            "kev": CisaKevEntry.objects.filter(cve_id__iexact=vuln.cve_id).first(),
            "epss": EpssEntry.objects.filter(cve_id__iexact=vuln.cve_id).first(),
            "related_findings": Vulnerability.objects.filter(cve_id__iexact=vuln.cve_id, host_id=vuln.host_id, software_id=vuln.software_id, port_id=vuln.port_id).exclude(pk=vuln.pk).select_related("scan") if (vuln.host_id or vuln.software_id) and vuln.cve_id.upper().startswith("CVE-") else [],
            "wrike_ready": wrike_ready,
            "affected_count": affected_count,
            "wazuh_snapshots": WazuhContextSnapshot.objects.filter(host_id__in=([vuln.host_id] if vuln.host_id else affected)).select_related("host", "fetched_by")[:10],
            "cluster_1": cluster_1,
            "cluster_2": cluster_2,
            "cluster_3": cluster_3,
            "cluster_4": cluster_4,
            "audit_events": VulnerabilityAuditEvent.objects.filter(
                vulnerability=vuln
            ).order_by("-created_at")[:20],
        },
    )


@login_required
def scan_import(request):
    sw_id = request.GET.get("software")
    pre_sw = get_object_or_404(Software, pk=sw_id) if sw_id else None
    if request.method == "POST":
        scan_type = request.POST.get("scan_type")
        raw_file = request.FILES.get("raw_file")
        software_id = request.POST.get("software_id")
        sw_obj = Software.objects.get(pk=software_id) if software_id else None
        if scan_type and raw_file:
            scan_obj = Scan.objects.create(
                scan_type=scan_type, raw_file=raw_file)
            file_path = scan_obj.raw_file.path
            run = FeedRun.objects.create(source=f"Import {scan_type}")
            try:
                if scan_type == "NMAP":
                    nmap.parse_nmap_xml(file_path, scan_obj)
                elif scan_type == "NUCLEI":
                    nuclei.parse_nuclei_jsonl(file_path, scan_obj)
                elif scan_type == "OPENVAS":
                    openvas.parse_openvas_xml(file_path, scan_obj)
                elif scan_type == "SEMGREP":
                    semgrep.parse_semgrep_json(
                        file_path, scan_obj, software_obj=sw_obj)
                elif scan_type == "OSV":
                    osvscanner.parse_osv_json(
                        file_path, scan_obj, software_obj=sw_obj)
                elif scan_type == "CYCLONEDX":
                    cyclonedx.parse_cyclonedx_json(
                        file_path, scan_obj, software_obj=sw_obj)
                run.status = "success"
                run.details = "Import completed; coverage depends on scanner scope."
            except Exception as exc:
                run.status = "failed"
                run.details = str(exc)[:500]
                raise
            finally:
                run.finished_at = now()
                run.save(update_fields=["status", "details", "finished_at"])
            if sw_obj:
                return redirect("software_detail", pk=sw_obj.id)
            return redirect("dashboard")
    context = {
        "pre_sw": pre_sw,
        "software_list": Software.objects.all().order_by("name"),
    }
    return render(request, "vuln_manager/scan_import.html", context)


@login_required
def delete_host(request, pk):
    if request.method == "POST":
        host = get_object_or_404(Host, pk=pk)
        host.delete()
        return redirect("host_list")
    return redirect("host_detail", pk=pk)


@login_required
def delete_scan(request, pk):
    if request.method == "POST":
        scan = get_object_or_404(Scan, pk=pk)
        with transaction.atomic():
            # Preserve correlated findings when their currently selected scan is removed.
            for vuln in scan.vulnerabilities.annotate(source_count=Count("observations")).filter(source_count__gt=1):
                alternative = vuln.observations.exclude(scan_id=scan.pk).filter(scan__isnull=False).select_related("scan").first()
                if not alternative:
                    return HttpResponse("This scan is the last retained scan for a multi-source finding", status=409)
                vuln.scan = alternative.scan
                vuln.save(update_fields=["scan"])
            scan.delete()
    return redirect("scan_list")


@login_required
def ai_triage_jobs(request):
    mark_interrupted_triage_jobs()
    jobs = AITriageJob.objects.filter(dismissed=False).select_related("started_by").order_by("-started_at", "-id")[:10]
    response = render(request, "vuln_manager/partials/_ai_triage_jobs.html", {"triage_jobs": jobs})
    response["Cache-Control"] = "no-store"
    return response


@login_required
def ai_dashboard_stats(request):
    stats = _ai_dashboard_stats()
    response = JsonResponse(stats)
    response["Cache-Control"] = "no-store"
    return response


def _active_triage_findings():
    return Vulnerability.objects.exclude(status__in=["fixed", "false_positive", "risk_accepted"])


def _ai_dashboard_stats():
    totals = _active_triage_findings().aggregate(
        total=Count("pk"),
        triaged=Count("pk", filter=~Q(ai_result="tbd")),
        action_required=Count("pk", filter=Q(ai_result="Act")),
        avg_proc_time=Avg("ai_proc_time", filter=Q(ai_proc_time__gt=0)),
    )
    return {"total": totals["total"], "triaged": totals["triaged"],
            "not_triaged": totals["total"] - totals["triaged"],
            "action_required": totals["action_required"],
            "avg_seconds": round((totals["avg_proc_time"] or 0) / 1000, 2)}


@login_required
def ki_dashboard(request):
    mark_interrupted_triage_jobs()
    selected_vuln_id = request.GET.get("selected_vuln")
    selected_vuln = None
    if selected_vuln_id:
        selected_vuln = get_object_or_404(Vulnerability, pk=selected_vuln_id)

    all_vulns_query = _active_triage_findings()
    stats = _ai_dashboard_stats()

    all_vulns_query = all_vulns_query.annotate(sev_score=_severity_order_case())
    all_vulns_query, sort = apply_sort(
        request,
        all_vulns_query,
        allowed={
            "severity": ["sev_score", "cve_id"],
            "cve": "cve_id",
            "asset": ["host__ip_address", "software__name"],
            "ai": "ai_result",
        },
        default_key="severity",
        default_dir="desc",
    )
    # Pagination
    paginator = Paginator(all_vulns_query, 25)  # 25 per page
    page_number = request.GET.get("page")
    all_vulns = paginator.get_page(page_number)

    ai_extension, settings_obj = get_ai_triage_config()
    provider = (settings_obj.ai_triage_provider or "openrouter").lower()
    if not ai_extension.is_active:
        model_label = "Disabled"
    elif provider == "azure":
        model_label = f"Azure AI · {settings_obj.ai_azure_model or 'N/A'}"
    else:
        model_label = f"OpenRouter · {settings_obj.ai_openrouter_model or 'N/A'}"
    ai = {"model": model_label, "proc_time": stats["avg_seconds"]}
    context = {
        "triage_jobs": AITriageJob.objects.filter(dismissed=False).select_related("started_by").order_by("-started_at", "-id")[:10],
        "triaged_vulns": stats["triaged"],
        "active_total": stats["total"],
        "not_triaged_vulns": stats["not_triaged"],
        "all_vulns": all_vulns,
        "action_required": stats["action_required"],
        "ai": ai,
        "ai_module_active": ai_extension.is_active,
        "selected_vuln": selected_vuln,
        "sort": sort,
    }
    return render(request, "vuln_manager/ki_dashboard.html", context)


@login_required
def extensions_view(request):
    # Metadata for active modules
    module_metadata = {
        "cti": {
            "name": "CTI Inbox",
            "description": "Imports configured public RSS/Atom feeds and suggests inventory matches.",
            "icon": "rss_feed",
            "color": "primary",
        },
        "agent_api": {
            "name": "CVE3PO Agent",
            "description": "Activates the CVE3PO Agent API and lets you use the CVE3PO Agent to retrieve the SBOM of Server",
            "icon": "api",
            "color": "tertiary",
        },
        "wazuh": {
            "name": "Wazuh Connector",
            "description": "Receives vulnerability alerts and imports Wazuh process and port observations for matched hosts.",
            "icon": "webhook",
            "color": "primary",
        },
        "wrike": {
            "name": "Wrike Ticketing",
            "description": "Creates Wrike tasks from vulnerabilities and syncs completion status.",
            "icon": "assignment",
            "color": "secondary",
        },
        "ai_triage": {
            "name": "AI Triage",
            "description": "Runs SSVC-based vulnerability triage with selectable AI backend.",
            "icon": "psychology",
            "color": "secondary",
        },
        "email_reporting": {
            "name": "Email Reporting",
            "description": "Sends PDF dashboard reports to configured recipients.",
            "icon": "mail",
            "color": "primary",
        },
        "auto_enrich": {
            "name": "Auto Enrichment",
            "description": "Periodically re-checks all inventoried software against OSV/NVD and refreshes CISA KEV + EPSS, so newly published CVEs are detected automatically.",
            "icon": "autorenew",
            "color": "tertiary",
        },
        "shodan": {
            "name": "Shodan",
            "description": "Pulls open ports/services for your hosts from Shodan. Any host found on Shodan is automatically flagged as Internet exposed.",
            "icon": "travel_explore",
            "color": "primary",
        },
        "netbox": {
            "name": "NetBox",
            "description": "Syncs server criticality from NetBox (custom field or tag on devices/VMs) onto matching hosts. NetBox is the source of truth: synced values are locked in CVE3PO.",
            "icon": "dns",
            "color": "primary",
        },
        "auto_delete_fixed": {
            "name": "Auto Delete Fixed",
            "description": "Automatically deletes vulnerabilities that have been fixed for longer than the configured retention period, keeping the database lean. Runs daily.",
            "icon": "auto_delete",
            "color": "tertiary",
        },
    }

    modules = []
    system_settings = get_system_settings()
    wazuh_url, wazuh_user, wazuh_password = wazuh_api_config()
    for mid, meta in module_metadata.items():
        ext, _ = Extension.objects.get_or_create(name_id=mid)
        modules.append(
            {
                "id": mid,
                "name": meta["name"],
                "description": meta["description"],
                "is_active": ext.is_active,
                "api_token": ext.api_token if request.user.is_staff else None,
                "feeds": list(CTIFeed.objects.order_by("name")) if mid == "cti" and request.user.is_staff else [],
                "wrike_folder_id": (
                    system_settings.wrike_folder_id if mid == "wrike" else None
                ),
                "email_report_recipients": (
                    system_settings.email_report_recipients
                    if mid == "email_reporting"
                    else None
                ),
                "ai_triage_provider": (
                    system_settings.ai_triage_provider if mid == "ai_triage" else None
                ),
                "ai_reasoning_effort": (
                    system_settings.ai_reasoning_effort if mid == "ai_triage" else None
                ),
                "ai_openrouter_model": (
                    system_settings.ai_openrouter_model if mid == "ai_triage" else None
                ),
                "ai_azure_endpoint": (
                    system_settings.ai_azure_endpoint if mid == "ai_triage" else None
                ),
                "ai_azure_model": (
                    system_settings.ai_azure_model if mid == "ai_triage" else None
                ),
                "ai_azure_api_version": (
                    system_settings.ai_azure_api_version if mid == "ai_triage" else None
                ),
                "ai_cve_system_prompt": (
                    system_settings.ai_cve_system_prompt or ai_triage.SYSTEM_PROMPT
                    if mid == "ai_triage" else None
                ),
                "ai_software_system_prompt": (
                    system_settings.ai_software_system_prompt or ai_triage.SYSTEM_PROMPT_SOFTWARE
                    if mid == "ai_triage" else None
                ),
                "auto_enrich_interval_hours": (
                    system_settings.auto_enrich_interval_hours if mid == "auto_enrich" else None
                ),
                "auto_enrich_last_run": (
                    system_settings.auto_enrich_last_run if mid == "auto_enrich" else None
                ),
                "auto_enrich_last_status": (
                    system_settings.auto_enrich_last_status if mid == "auto_enrich" else None
                ),
                "shodan_configured": (
                    bool(ext.api_token) if mid == "shodan" else None
                ),
                "wazuh_inventory_sync": WazuhInventorySync.objects.first() if mid == "wazuh" and request.user.is_staff else None,
                "wazuh_api": {"url": wazuh_url, "user": wazuh_user,
                              "password_set": bool(system_settings.wazuh_api_password),
                              "verify_ssl": system_settings.wazuh_verify_ssl,
                              "environment_configured": bool(wazuh_password and not any((system_settings.wazuh_api_url, system_settings.wazuh_api_user, system_settings.wazuh_api_password)))} if mid == "wazuh" and request.user.is_staff else None,
                "netbox": (
                    {
                        "url": system_settings.netbox_url,
                        "token_set": bool(system_settings.netbox_api_token),
                        "verify_ssl": system_settings.netbox_verify_ssl,
                        "source_type": system_settings.netbox_source_type,
                        "source_name": system_settings.netbox_source_name,
                        "value_mapping": system_settings.netbox_value_mapping,
                        "interval_hours": system_settings.netbox_sync_interval_hours,
                        "last_run": system_settings.netbox_last_run,
                        "last_status": system_settings.netbox_last_status,
                        "configured": netbox_ext.is_configured(system_settings),
                        "managed_hosts": Host.objects.filter(
                            criticality_source="netbox"
                        ).count(),
                    }
                    if mid == "netbox" and request.user.is_staff
                    else None
                ),
                "auto_delete_fixed_days": (
                    system_settings.auto_delete_fixed_days
                    if mid == "auto_delete_fixed" else None
                ),
                "auto_delete_fixed_last_run": (
                    system_settings.auto_delete_fixed_last_run
                    if mid == "auto_delete_fixed" else None
                ),
                "auto_delete_fixed_last_status": (
                    system_settings.auto_delete_fixed_last_status
                    if mid == "auto_delete_fixed" else None
                ),
                "icon": meta["icon"],
                "color": meta["color"],
            }
        )

    return render(request, "vuln_manager/extensions.html", {"modules": modules})


@login_required
@require_POST
def toggle_extension(request, name_id):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    ext = get_object_or_404(Extension, name_id=name_id)
    ext.is_active = not ext.is_active
    ext.save()
    return redirect("extensions")


@login_required
def user_admin(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    query = (request.GET.get("q") or "").strip()
    managed_users = User.objects.all()
    if query:
        managed_users = managed_users.filter(
            Q(username__icontains=query) | Q(email__icontains=query)
        )
    managed_users, sort = apply_sort(
        request,
        managed_users,
        allowed={
            "username": "username",
            "email": "email",
            "role": "is_staff",
            "last_login": "last_login",
        },
        default_key="username",
        default_dir="asc",
    )
    system_settings = get_system_settings()
    return render(
        request,
        "vuln_manager/user_admin.html",
        {
            "managed_users": managed_users,
            "query": query,
            "sort": sort,
            "registration_disabled": system_settings.disable_register,
            "sla_critical_days": system_settings.sla_critical_days,
            "sla_high_days": system_settings.sla_high_days,
            "inventory_retention_days": system_settings.inventory_retention_days,
            "reminders_enabled": system_settings.reminders_enabled,
            "escalation_recipients": system_settings.escalation_recipients,
            "escalation_after_days": system_settings.escalation_after_days,
        },
    )


@login_required
def audit_trail(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")

    query = (request.GET.get("q") or "").strip()
    action_filter = (request.GET.get("action") or "").strip()
    allowed_actions = {choice[0]
                       for choice in VulnerabilityAuditEvent.ACTION_CHOICES}
    if action_filter and action_filter not in allowed_actions:
        action_filter = ""

    events_query = VulnerabilityAuditEvent.objects.select_related(
        "vulnerability",
        "user",
        "vulnerability__host",
        "vulnerability__software",
    )

    if action_filter:
        events_query = events_query.filter(action=action_filter)

    if query:
        events_query = events_query.filter(
            Q(vulnerability__cve_id__icontains=query)
            | Q(vulnerability__name__icontains=query)
            | Q(user__username__icontains=query)
            | Q(actor__icontains=query)
            | Q(details__icontains=query)
        )

    events_query, sort = apply_sort(
        request,
        events_query,
        allowed={
            "time": "created_at",
            "action": "action",
            "finding": "vulnerability__cve_id",
            "actor": "actor",
        },
        default_key="time",
        default_dir="desc",
    )

    paginator = Paginator(events_query, 50)
    page_number = request.GET.get("page")
    events = paginator.get_page(page_number)

    return render(
        request,
        "vuln_manager/audit_trail.html",
        {
            "events": events,
            "query": query,
            "action_filter": action_filter,
            "action_choices": VulnerabilityAuditEvent.ACTION_CHOICES,
            "sort": sort,
        },
    )


@login_required
@require_POST
def set_user_staff(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    target_user = get_object_or_404(User, pk=pk)
    target_user.is_staff = request.POST.get("is_staff") == "1"
    target_user.save(update_fields=["is_staff"])
    return redirect("user_admin")


@login_required
@require_POST
def delete_user(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    target_user = get_object_or_404(User, pk=pk)
    if target_user.pk == request.user.pk:
        return HttpResponseForbidden("cannot_delete_current_user")
    if target_user.is_staff and User.objects.filter(is_staff=True).count() <= 1:
        return HttpResponseForbidden("cannot_delete_last_staff")
    if target_user.is_superuser and User.objects.filter(is_staff=True).count() <= 1:
        return HttpResponseForbidden("cannot_delete_last_superuser")
    target_user.delete()
    return redirect("user_admin")


@login_required
@require_POST
def save_inventory_retention(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    try:
        days = int(request.POST.get("inventory_retention_days", ""))
        if not 1 <= days <= 3650:
            raise ValueError()
    except ValueError:
        return HttpResponse("invalid_inventory_retention", status=400)
    settings_obj = get_system_settings()
    settings_obj.inventory_retention_days = days
    settings_obj.save(update_fields=["inventory_retention_days"])
    return redirect("user_admin")


@login_required
@require_POST
def save_sla_settings(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    try:
        critical_days = int(request.POST.get("sla_critical_days", "7"))
        high_days = int(request.POST.get("sla_high_days", "30"))
    except ValueError:
        return HttpResponseForbidden("invalid_sla_values")
    if critical_days < 1 or high_days < 1:
        return HttpResponseForbidden("invalid_sla_values")
    settings_obj = get_system_settings()
    settings_obj.sla_critical_days = critical_days
    settings_obj.sla_high_days = high_days
    settings_obj.save(update_fields=["sla_critical_days", "sla_high_days"])
    return redirect("user_admin")


@login_required
@require_POST
def save_wrike_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    wrike_api_token = (request.POST.get("wrike_api_token") or "").strip()
    folder_id = (request.POST.get("wrike_folder_id") or "").strip()
    wrike_extension, settings_obj = get_wrike_config()
    if wrike_api_token:
        wrike_extension.api_token = wrike_api_token
        wrike_extension.save(update_fields=["api_token"])
    settings_obj.wrike_folder_id = folder_id or None
    settings_obj.save(update_fields=["wrike_folder_id"])
    return redirect("extensions")


@login_required
@require_POST
def save_email_reporting_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    recipients = (request.POST.get("email_report_recipients") or "").strip()
    settings_obj = get_system_settings()
    settings_obj.email_report_recipients = recipients or None
    settings_obj.save(update_fields=["email_report_recipients"])
    return redirect("extensions")


@login_required
@require_POST
def save_ai_triage_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    provider = (request.POST.get("ai_triage_provider")
                or "openrouter").strip().lower()
    if provider not in {"openrouter", "azure"}:
        return HttpResponseForbidden("invalid_provider")
    openrouter_model = (
        request.POST.get("ai_openrouter_model") or "deepseek/deepseek-v4-flash"
    ).strip()
    azure_endpoint = (request.POST.get(
        "ai_azure_endpoint") or "").strip() or None
    azure_model = (request.POST.get("ai_azure_model") or "").strip() or None
    azure_api_version = (request.POST.get(
        "ai_azure_api_version") or "").strip()
    openrouter_key = (request.POST.get("ai_openrouter_api_key") or "").strip()
    azure_key = (request.POST.get("ai_azure_api_key") or "").strip()
    ai_cve_system_prompt = (request.POST.get("ai_cve_system_prompt") or "").strip() or None
    ai_software_system_prompt = (request.POST.get("ai_software_system_prompt") or "").strip() or None

    settings_obj = get_system_settings()
    reasoning_effort = request.POST.get("ai_reasoning_effort", settings_obj.ai_reasoning_effort).strip().lower()
    if reasoning_effort not in {"", "low", "medium", "high"}:
        return HttpResponseBadRequest("invalid_reasoning_effort")
    settings_obj.ai_triage_provider = provider
    settings_obj.ai_reasoning_effort = reasoning_effort
    settings_obj.ai_openrouter_model = openrouter_model
    settings_obj.ai_azure_endpoint = azure_endpoint
    settings_obj.ai_azure_model = azure_model
    settings_obj.ai_azure_api_version = azure_api_version
    settings_obj.ai_cve_system_prompt = ai_cve_system_prompt
    settings_obj.ai_software_system_prompt = ai_software_system_prompt
    if openrouter_key:
        settings_obj.ai_openrouter_api_key = openrouter_key
    if azure_key:
        settings_obj.ai_azure_api_key = azure_key
    settings_obj.save(
        update_fields=[
            "ai_triage_provider",
            "ai_reasoning_effort",
            "ai_openrouter_model",
            "ai_azure_endpoint",
            "ai_azure_model",
            "ai_azure_api_version",
            "ai_cve_system_prompt",
            "ai_software_system_prompt",
            "ai_openrouter_api_key",
            "ai_azure_api_key",
        ]
    )
    return redirect("extensions")


@login_required
@require_POST
def send_email_report_now(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    extension, _ = Extension.objects.get_or_create(name_id="email_reporting")
    if not extension.is_active:
        return HttpResponseForbidden("email_reporting_disabled")
    recipients_raw = get_system_settings().email_report_recipients or ""
    recipients = [
        email.strip() for email in re.split(r"[,;\n]", recipients_raw) if email.strip()
    ]
    if not recipients:
        return HttpResponseForbidden("email_reporting_not_configured")
    pdf_buffer = _render_dashboard_pdf_buffer()
    if pdf_buffer is None:
        return HttpResponseForbidden("report_generation_failed")
    subject = f"CVE3PO Report {now().strftime('%Y-%m-%d')}"
    body = "Attached is the latest CVE3PO dashboard report."
    email = EmailMessage(subject=subject, body=body, to=recipients)
    email.attach(
        f"cve3po_report_{now().strftime('%Y%m%d')}.pdf",
        pdf_buffer.getvalue(),
        "application/pdf",
    )
    email.send(fail_silently=False)
    return redirect("extensions")


@login_required
@require_POST
def save_auto_enrich_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    try:
        interval_hours = int(request.POST.get("auto_enrich_interval_hours", "24"))
    except ValueError:
        return HttpResponseForbidden("invalid_interval")
    if interval_hours < 1:
        return HttpResponseForbidden("invalid_interval")
    settings_obj = get_system_settings()
    settings_obj.auto_enrich_interval_hours = interval_hours
    settings_obj.save(update_fields=["auto_enrich_interval_hours"])
    return redirect("extensions")


@login_required
@require_POST
def run_enrichment_now(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    extension, _ = Extension.objects.get_or_create(name_id="auto_enrich")
    if not extension.is_active:
        return HttpResponseForbidden("auto_enrich_disabled")

    def _worker():
        close_old_connections()
        try:
            scheduler_util.run_full_enrichment_and_record(record_status=True)
        except Exception:
            logger.exception("Manual enrichment run failed")
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()
    return redirect("extensions")


@login_required
@require_POST
def save_auto_delete_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    try:
        days = int(request.POST.get("auto_delete_fixed_days", "90"))
    except ValueError:
        return HttpResponseForbidden("invalid_days")
    if days < 1:
        return HttpResponseForbidden("invalid_days")
    settings_obj = get_system_settings()
    settings_obj.auto_delete_fixed_days = days
    settings_obj.save(update_fields=["auto_delete_fixed_days"])
    return redirect("extensions")


@login_required
@require_POST
def run_fixed_cleanup_now(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    extension, _ = Extension.objects.get_or_create(name_id="auto_delete_fixed")
    if not extension.is_active:
        return HttpResponseForbidden("auto_delete_disabled")

    def _worker():
        close_old_connections()
        try:
            scheduler_util.run_fixed_cleanup_and_record(record_status=True)
        except Exception:
            logger.exception("Manual fixed-cleanup run failed")
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()
    return redirect("extensions")


@login_required
@require_POST
def save_shodan_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    api_token = (request.POST.get("shodan_api_token") or "").strip()
    shodan_extension, _ = Extension.objects.get_or_create(name_id="shodan")
    if api_token:
        shodan_extension.api_token = api_token
        shodan_extension.save(update_fields=["api_token"])
    return redirect("extensions")


@login_required
@require_POST
def shodan_scan_all(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    shodan_extension, _ = Extension.objects.get_or_create(name_id="shodan")
    if not shodan_extension.is_active or not shodan_extension.api_token:
        return HttpResponseForbidden("shodan_not_configured")

    def _worker():
        close_old_connections()
        try:
            shodan_ext.refresh_all_hosts()
        except Exception:
            logger.exception("Shodan bulk scan failed")
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()
    return redirect("extensions")


@login_required
@require_POST
def save_netbox_config(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    settings_obj = get_system_settings()

    url = (request.POST.get("netbox_url") or "").strip()
    if url and not url.lower().startswith(("http://", "https://")):
        return HttpResponseForbidden("invalid_url")
    source_type = request.POST.get("netbox_source_type") or "custom_field"
    if source_type not in ("custom_field", "tag"):
        return HttpResponseForbidden("invalid_source_type")
    source_name = (request.POST.get("netbox_source_name") or "").strip()
    if not source_name:
        return HttpResponseForbidden("invalid_source_name")
    try:
        interval = int(request.POST.get("netbox_sync_interval_hours", "6"))
    except ValueError:
        return HttpResponseForbidden("invalid_interval")
    if interval < 1:
        return HttpResponseForbidden("invalid_interval")

    settings_obj.netbox_url = url or None
    settings_obj.netbox_verify_ssl = request.POST.get("netbox_verify_ssl") == "1"
    settings_obj.netbox_source_type = source_type
    settings_obj.netbox_source_name = source_name[:100]
    settings_obj.netbox_value_mapping = (
        request.POST.get("netbox_value_mapping") or ""
    ).strip() or None
    settings_obj.netbox_sync_interval_hours = interval
    fields = [
        "netbox_url",
        "netbox_verify_ssl",
        "netbox_source_type",
        "netbox_source_name",
        "netbox_value_mapping",
        "netbox_sync_interval_hours",
    ]
    token = (request.POST.get("netbox_api_token") or "").strip()
    if token:
        settings_obj.netbox_api_token = token
        fields.append("netbox_api_token")
    settings_obj.save(update_fields=fields)
    return redirect("extensions")


@login_required
@require_POST
def netbox_test_connection(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    settings_obj = get_system_settings()
    try:
        version = netbox_ext.check_connection(settings_obj)
        status = f"connection ok: NetBox {version}"
    except netbox_ext.NetboxError as exc:
        status = f"connection failed: {exc}"
    settings_obj.netbox_last_status = status[:255]
    settings_obj.save(update_fields=["netbox_last_status"])
    return redirect("extensions")


@login_required
@require_POST
def netbox_sync_now(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    if not netbox_ext.is_active() or not netbox_ext.is_configured():
        return HttpResponseForbidden("netbox_not_configured")

    def _worker():
        close_old_connections()
        try:
            netbox_ext.sync_and_record()
        except Exception:
            logger.exception("Manual NetBox sync failed")
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()
    return redirect("extensions")


@login_required
@require_POST
def host_shodan_lookup(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    host = get_object_or_404(Host, pk=pk)
    shodan_extension, _ = Extension.objects.get_or_create(name_id="shodan")
    if not shodan_extension.is_active or not shodan_extension.api_token:
        return HttpResponseForbidden("shodan_not_configured")

    host_id = host.id

    def _worker():
        close_old_connections()
        try:
            shodan_ext.enrich_host_with_shodan(host_id)
        except Exception:
            logger.exception("Shodan lookup failed for host %s", host_id)
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()
    return redirect("host_detail", pk=pk)


@login_required
@require_POST
def create_wrike_ticket(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    vuln = get_object_or_404(Vulnerability, pk=pk)
    wrike_extension, settings_obj = get_wrike_config()
    if (
        not wrike_extension.is_active
        or not wrike_extension.api_token
        or not settings_obj.wrike_folder_id
    ):
        return HttpResponseForbidden("wrike_not_configured")
    if vuln.wrike_task_id:
        return redirect("vuln_detail", pk=pk)
    try:
        task_id, task_url = wrike_ext.create_task(
            vuln, wrike_extension.api_token, settings_obj.wrike_folder_id
        )
        vuln.wrike_task_id = task_id
        vuln.wrike_task_url = task_url
        vuln.save(update_fields=["wrike_task_id", "wrike_task_url"])
        log_vulnerability_event(
            vuln,
            "ticket_synced",
            user=request.user,
            details={"wrike_task_id": task_id, "direction": "cve3po_to_wrike"},
        )
    except Exception:
        logger.exception("Wrike task creation failed for vulnerability %s", pk)
        return HttpResponseForbidden("wrike_create_failed")
    return redirect("vuln_detail", pk=pk)


@login_required
@require_POST
def sync_wrike_ticket(request, pk):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    vuln = get_object_or_404(Vulnerability, pk=pk)
    wrike_extension, _ = get_wrike_config()
    if not wrike_extension.is_active or not wrike_extension.api_token:
        return HttpResponseForbidden("wrike_not_configured")
    if not vuln.wrike_task_id:
        return HttpResponseForbidden("wrike_ticket_missing")
    try:
        task = wrike_ext.get_task(
            wrike_extension.api_token, vuln.wrike_task_id)
        if task.get("completed"):
            if vuln.status != "fixed":
                old_status = vuln.status
                vuln.status = "fixed"
                stamp_fixed_at(vuln)
                vuln.save(update_fields=["status", "fixed_at"])
                log_vulnerability_event(
                    vuln,
                    "ticket_synced",
                    user=request.user,
                    details={
                        "from_status": old_status,
                        "to_status": "fixed",
                        "direction": "wrike_to_cve3po",
                    },
                )
        else:
            should_complete = vuln.status in {
                "fixed",
                "false_positive",
                "risk_accepted",
            }
            wrike_ext.mark_task_completed(
                wrike_extension.api_token, vuln.wrike_task_id, should_complete
            )
            log_vulnerability_event(
                vuln,
                "ticket_synced",
                user=request.user,
                details={
                    "wrike_completed": should_complete,
                    "direction": "cve3po_to_wrike",
                },
            )
    except Exception:
        logger.exception("Wrike sync failed for vulnerability %s", pk)
        return HttpResponseForbidden("wrike_sync_failed")
    return redirect("vuln_detail", pk=pk)


@login_required
@require_POST
def toggle_register(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    system_settings = get_system_settings()
    system_settings.disable_register = not system_settings.disable_register
    system_settings.save(update_fields=["disable_register"])
    return redirect("user_admin")


TRIAGE_HEARTBEAT_SECONDS = 10
TRIAGE_TIMEOUT_SECONDS = 120


def mark_interrupted_triage_jobs():
    cutoff = now() - timedelta(seconds=TRIAGE_TIMEOUT_SECONDS)
    AITriageJob.objects.filter(status="running").filter(
        Q(heartbeat_at__lt=cutoff) | Q(heartbeat_at__isnull=True, started_at__lt=cutoff)
    ).update(status="interrupted", finished_at=now(), current_item="")


def _triage_heartbeat(job_id, stopped):
    close_old_connections()
    try:
        while not stopped.wait(TRIAGE_HEARTBEAT_SECONDS):
            try:
                updated = AITriageJob.objects.filter(pk=job_id, status="running").update(heartbeat_at=now())
                if not updated:
                    break
            except Exception:
                logger.exception("Could not update heartbeat for AI triage job %s", job_id)
    finally:
        close_old_connections()


def _process_triage_job(job_id, items, model, callback):
    for item_id in items:
        if not AITriageJob.objects.filter(pk=job_id, status="running").exists():
            return
        obj = model.objects.filter(pk=item_id).first()
        label = str(obj)[:255] if obj else f"{model.__name__} #{item_id} (removed)"
        if not AITriageJob.objects.filter(pk=job_id, status="running").update(current_item=label):
            return
        try:
            if obj is None:
                raise LookupError("Item removed before triage")
            callback(obj)
            success = True
        except Exception:
            logger.exception("AI triage job %s failed for %s %s", job_id, model.__name__, item_id)
            success = False
        job = AITriageJob.objects.get(pk=job_id)
        if job.status != "running":
            return
        if not success:
            job.failed_items.append(label)
        elif model is Software:
            job.completed_software_ids.append(item_id)
        updated = AITriageJob.objects.filter(pk=job_id, status="running").update(
            processed=F("processed") + 1,
            succeeded=F("succeeded") + int(success),
            failed=F("failed") + int(not success),
            failed_items=job.failed_items,
            completed_software_ids=job.completed_software_ids,
        )
        if not updated:
            return
    job = AITriageJob.objects.get(pk=job_id)
    status = "completed" if not job.failed else ("partial" if job.succeeded else "failed")
    AITriageJob.objects.filter(pk=job_id, status="running").update(status=status, current_item="", finished_at=now())


def _run_tracked_triage(job_id, get_items, model, callback):
    close_old_connections()
    stopped = threading.Event()
    heartbeat = threading.Thread(target=_triage_heartbeat, args=(job_id, stopped), daemon=True)
    try:
        heartbeat.start()
        items = get_items()
        if AITriageJob.objects.filter(pk=job_id, status="running").update(total=len(items), current_item=""):
            _process_triage_job(job_id, items, model, callback)
    except Exception:
        logger.exception("AI triage job %s stopped unexpectedly", job_id)
        AITriageJob.objects.filter(pk=job_id, status="running").update(status="failed", current_item="", finished_at=now())
    finally:
        stopped.set()
        if heartbeat.is_alive():
            heartbeat.join(timeout=2)
        close_old_connections()


def _finding_triage_ids():
    active = _active_triage_findings()
    ids = []
    for vuln in active.select_related("host", "software").prefetch_related("software__hosts").order_by("pk"):
        if vuln.ai_result == "tbd":
            ids.append(vuln.pk)
        else:
            host = vuln.most_critical_host
            if vuln.ai_last_criticality != ((host.criticality or "Low") if host else "Low"):
                ids.append(vuln.pk)
    return ids


def run_triage_background(job_id):
    def triage_finding(vulnerability):
        ai_triage.triage(vulnerability, should_cancel=lambda: not AITriageJob.objects.filter(pk=job_id, status="running").exists())
    _run_tracked_triage(job_id, _finding_triage_ids, Vulnerability, triage_finding)


def _start_triage_job(job, target, args):
    try:
        worker = threading.Thread(target=target, args=(job.pk, *args), daemon=True)
        worker.start()
        return True
    except Exception:
        logger.exception("Could not start AI triage job %s", job.pk)
        AITriageJob.objects.filter(pk=job.pk, status="running").update(status="failed", finished_at=now())
        return False


@login_required
@require_POST
def do_triage(request):
    ai_extension, _ = get_ai_triage_config()
    if not ai_extension.is_active:
        return HttpResponseForbidden("ai_triage_disabled")
    job = AITriageJob.objects.create(kind="findings", host_label="General finding triage", started_by=request.user, heartbeat_at=now(), current_item="Identifying findings")
    _start_triage_job(job, run_triage_background, ())
    return redirect("ai_dashboard")


@login_required
@require_POST
def triage_single_vulnerability(request, pk):
    ai_extension, _ = get_ai_triage_config()
    if not ai_extension.is_active:
        return HttpResponseForbidden("ai_triage_disabled")
    vuln = get_object_or_404(Vulnerability, pk=pk)

    def _run_single_triage(vuln_id):
        triage_target = Vulnerability.objects.filter(pk=vuln_id).first()
        if not triage_target:
            return
        ai_triage.triage(triage_target)

    worker = threading.Thread(
        target=_run_single_triage,
        args=(vuln.id,),
        daemon=True,
    )
    worker.start()

    log_vulnerability_event(
        vuln,
        "updated",
        user=request.user,
        details={"source": "manual_retriage"},
    )
    return redirect("vuln_detail", pk=pk)


def run_host_software_triage(job_id, software_ids):
    def triage_component(software):
        ai_triage.triage_software(software, should_cancel=lambda: not AITriageJob.objects.filter(pk=job_id, status="running").exists())
    _run_tracked_triage(job_id, lambda: software_ids, Software, triage_component)


@login_required
@require_POST
def triage_host_software(request, pk):
    host = get_object_or_404(Host, pk=pk)
    ai_extension, _ = get_ai_triage_config()
    if not ai_extension.is_active:
        return HttpResponseForbidden("ai_triage_disabled")
    software_ids = list(host.software_inventory.order_by("pk").values_list("pk", flat=True))
    if software_ids:
        job = AITriageJob.objects.create(host=host, host_label=str(host), started_by=request.user, total=len(software_ids), heartbeat_at=now(), software_ids=software_ids)
        if _start_triage_job(job, run_host_software_triage, (software_ids,)):
            messages.success(request, f"AI triage started in the background for {len(software_ids)} software components. Track progress in AI Dashboard; results are shared across hosts.")
        else:
            messages.error(request, "AI triage could not be started. See AI Dashboard for details.")
    else:
        messages.info(request, "No software is assigned to this host.")
    return redirect(f"{reverse('host_detail', args=[host.pk])}?tab=inventory")


@login_required
@require_POST
def cancel_triage_job(request, pk):
    get_object_or_404(AITriageJob, pk=pk)
    changed = AITriageJob.objects.filter(pk=pk, status="running").update(status="cancelled", finished_at=now(), current_item="")
    if not changed:
        return HttpResponse("Only running jobs can be cancelled", status=409)
    messages.success(request, "Triage cancelled. An in-flight request may still finish.")
    return redirect("ai_dashboard")


@login_required
@require_POST
def dismiss_triage_job(request, pk):
    job = get_object_or_404(AITriageJob, pk=pk)
    if job.status == "running":
        return HttpResponse("Running jobs cannot be dismissed", status=409)
    AITriageJob.objects.filter(pk=pk).update(dismissed=True)
    return redirect("ai_dashboard")


@login_required
@require_POST
def resume_triage_job(request, pk):
    ai_extension, _ = get_ai_triage_config()
    if not ai_extension.is_active:
        return HttpResponseForbidden("ai_triage_disabled")
    job = get_object_or_404(AITriageJob, pk=pk)
    if job.kind != "software" or job.status not in ("interrupted", "partial", "failed") or not job.host_id:
        return HttpResponse("This job cannot be resumed", status=409)
    if job.software_ids is None:
        # Older jobs did not record component IDs. Only software with a
        # completed triage timestamp in this run can be safely omitted.
        original_ids = list(job.host.software_inventory.order_by("pk").values_list("pk", flat=True))
    else:
        original_ids = job.software_ids
    completed = set(job.completed_software_ids)
    completed.update(Software.objects.filter(
        pk__in=original_ids, ai_triage_time__gte=job.started_at,
        ai_triage_time__lte=job.finished_at or now(),
    ).values_list("pk", flat=True))
    remaining = [software_id for software_id in original_ids if software_id not in completed]
    with transaction.atomic():
        claimed = AITriageJob.objects.filter(pk=pk, resumed_at__isnull=True, status__in=("interrupted", "partial", "failed")).update(resumed_at=now())
        if not claimed:
            return HttpResponse("This job has already been resumed", status=409)
        new_job = AITriageJob.objects.create(host=job.host, host_label=job.host_label, started_by=request.user,
                                            total=len(remaining), heartbeat_at=now(), software_ids=remaining)
    if remaining:
        _start_triage_job(new_job, run_host_software_triage, (remaining,))
    else:
        AITriageJob.objects.filter(pk=new_job.pk).update(status="completed", finished_at=now())
    return redirect("ai_dashboard")


@login_required
@require_POST
def triage_single_software(request, pk):
    ai_extension, _ = get_ai_triage_config()
    if not ai_extension.is_active:
        return HttpResponseForbidden("ai_triage_disabled")
    sw = get_object_or_404(Software, pk=pk)

    def _run_software_triage(sw_id):
        sw_target = Software.objects.filter(pk=sw_id).first()
        if not sw_target:
            return
        ai_triage.triage_software(sw_target)

    worker = threading.Thread(
        target=_run_software_triage,
        args=(sw.id,),
        daemon=True,
    )
    worker.start()

    return redirect("software_detail", pk=pk)


@login_required
@require_POST
def enrich_single_vulnerability(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    apply_cve_enrichment(vuln, get_cve_enrichment(vuln.cve_id), user=request.user)

    return redirect("vuln_detail", pk=pk)


@login_required
@require_POST
def update_vulnerability_work(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    assignee = request.POST.get("assignee", "")
    if assignee and not User.objects.filter(pk=assignee, is_active=True).exists():
        return HttpResponse("invalid_assignee", status=400)
    due = request.POST.get("due_date", "")
    try:
        due = datetime.date.fromisoformat(due) if due else None
    except ValueError:
        return HttpResponse("invalid_due_date", status=400)
    reference = request.POST.get("remediation_reference", "").strip()
    if reference:
        from django.core.validators import URLValidator
        try:
            URLValidator(schemes=["http", "https"])(reference)
        except ValidationError:
            return HttpResponse("invalid_reference", status=400)
    vuln.assignee_id = assignee or None
    vuln.owner_team = request.POST.get("owner_team", "").strip()[:200]
    vuln.due_date = due
    vuln.remediation_notes = request.POST.get("remediation_notes", "").strip()
    vuln.remediation_reference = reference
    vuln.fixed_version = request.POST.get("fixed_version", "").strip()[:200]
    vuln.verification_notes = request.POST.get("verification_notes", "").strip()
    vuln.save(update_fields=["assignee", "owner_team", "due_date", "remediation_notes", "remediation_reference", "fixed_version", "verification_notes"])
    log_vulnerability_event(vuln, "updated", user=request.user, details={"work_details_updated": True})
    return redirect("vuln_detail", pk=pk)

@login_required
def coverage(request):
    cutoff = now() - timedelta(days=1)
    return render(request, "vuln_manager/coverage.html", {
        "stale_agents": Host.objects.filter(last_agent_contact__lt=cutoff).order_by("last_agent_contact"),
        "never_agents": Host.objects.filter(last_agent_contact__isnull=True).order_by("hostname"),
        "unknown_versions": Software.objects.filter(Q(version__isnull=True) | Q(version="")).order_by("name"),
        "recent_scans": Scan.objects.order_by("-uploaded_at")[:20],
        "settings_obj": get_system_settings(),
        "epss_latest": EpssEntry.objects.aggregate(latest=Max("last_updated"))["latest"],
        "feed_runs": FeedRun.objects.order_by("-started_at")[:30],
    })


@login_required
@require_POST
def merge_vulnerabilities(request, pk, other_pk):
    if pk == other_pk:
        return HttpResponse("Cannot merge a finding with itself", status=400)
    with transaction.atomic():
        rows = list(Vulnerability.objects.select_for_update().filter(pk__in=[pk, other_pk]).order_by("pk"))
        if len(rows) != 2:
            return HttpResponseNotFound()
        by_id = {v.pk: v for v in rows}
        target, other = by_id[pk], by_id[other_pk]
        if (not re.fullmatch(r"CVE-\d{4}-\d{4,}", target.cve_id, re.IGNORECASE)
                or target.cve_id.upper() != other.cve_id.upper()
                or not (target.host_id or target.software_id)
                or (target.host_id, target.software_id, target.port_id) != (other.host_id, other.software_id, other.port_id)):
            return HttpResponse("Findings do not have an identical CVE and target", status=400)
        if target.status != other.status:
            return HttpResponse("Statuses differ; review them before merging", status=400)
        fields = ["assignee_id", "owner_team", "due_date", "exception_reason", "exception_expires", "exception_reviewer_id", "remediation_notes", "remediation_reference", "fixed_version", "verification_notes", "wrike_task_id", "wrike_task_url"]
        for field in fields:
            left, right = getattr(target, field), getattr(other, field)
            if left and right and left != right:
                return HttpResponse("Conflicting work details: " + field, status=400)
            if not left and right:
                setattr(target, field, right)
        sources = set(target.observations.values_list("source", flat=True))
        if sources.intersection(other.observations.values_list("source", flat=True)):
            return HttpResponse("Both findings already contain the same source", status=400)
        source_id = other.pk
        summary = {"merged_finding_id": source_id, "name": other.name, "source": other.scan.scan_type, "first_seen": other.first_seen.isoformat(), "last_seen": other.last_seen.isoformat()}
        other.observations.update(vulnerability=target)
        other.audit_events.update(vulnerability=target)
        target.first_seen = min(target.first_seen, other.first_seen)
        target.last_seen = max(target.last_seen, other.last_seen)
        target.detection_count += other.detection_count
        target.save()
        other.delete()
        log_vulnerability_event(target, "updated", user=request.user, details=summary)
    return redirect("vuln_detail", pk=pk)


@login_required
@require_POST
def save_reminder_settings(request):
    if not request.user.is_staff:
        return HttpResponseForbidden("forbidden")
    from django.core.validators import validate_email
    addresses = [a.strip() for a in request.POST.get("escalation_recipients", "").replace(";", ",").split(",") if a.strip()]
    try:
        for address in addresses:
            validate_email(address)
        days = int(request.POST.get("escalation_after_days", "7"))
        if days < 1 or days > 3650:
            raise ValueError()
    except (ValidationError, ValueError):
        return HttpResponse("Invalid escalation configuration", status=400)
    obj = get_system_settings()
    obj.reminders_enabled = request.POST.get("reminders_enabled") == "on"
    obj.escalation_recipients = ", ".join(addresses)
    obj.escalation_after_days = days
    obj.save(update_fields=["reminders_enabled", "escalation_recipients", "escalation_after_days"])
    return redirect("user_admin")
