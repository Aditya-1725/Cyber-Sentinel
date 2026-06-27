"""
Cyber Sentinel — Main Flask Application
----------------------------------------
Entry point.  Initialises the database, registers all routes, and wires
together the modules.  CSRF protection is provided by Flask-WTF.
"""

import os
import sqlite3

from flask import Flask, flash, redirect, render_template, request, send_from_directory, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import NotFound

from config import MAX_CONTENT_LENGTH, REPORT_FOLDER, SECRET_KEY, UPLOAD_FOLDER
from database.database import (
    get_all_alerts,
    get_all_history,
    get_all_threats,
    get_dashboard_stats,
    get_history_modules,
    get_integrity_baselines,
    get_packet_protocols,
    get_recent_activity,
    get_recent_alerts,
    get_recent_integrity_events,
    get_recent_log_files,
    get_recent_log_findings,
    get_recent_packets,
    get_recent_port_scans,
    get_recent_reports,
    get_recent_threats,
    get_port_scan_results,
    get_report_context,
    get_scan_history,
    get_threat_context,
    initialize_database,
    resolve_alert,
    save_alert,
    save_alerts_from_threats,
    save_integrity_scan,
    save_log_analysis,
    save_packet_captures,
    save_port_scan,
    save_report,
    save_threats,
)
from modules.alert_manager import validate_alert
from modules.integrity_monitor import scan_folder, validate_folder_path
from modules.log_analyzer import analyze_log_file, save_uploaded_log, validate_log_upload
from modules.packet_sniffer import capture_packets, list_interfaces, validate_capture_request
from modules.port_scanner import scan_ports, validate_scan_request
from modules.report_generator import generate_security_report
from modules.threat_engine import evaluate_threats


# ── Application setup ─────────────────────────────────────────────────────────

app = Flask(__name__)
app.config["SECRET_KEY"]          = SECRET_KEY
app.config["UPLOAD_FOLDER"]       = UPLOAD_FOLDER
app.config["REPORT_FOLDER"]       = REPORT_FOLDER
app.config["MAX_CONTENT_LENGTH"]  = MAX_CONTENT_LENGTH
app.config["WTF_CSRF_TIME_LIMIT"] = 3600  # 1 hour

csrf = CSRFProtect(app)

initialize_database()
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)


# ── Dashboard ─────────────────────────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template(
        "dashboard.html",
        stats=get_dashboard_stats(),
        recent_activity=get_recent_activity(),
        recent_alerts=get_recent_alerts(5, include_resolved=False),
        active_page="dashboard",
    )


# ── Port Scanner ──────────────────────────────────────────────────────────────

@app.route("/scanner", methods=["GET", "POST"])
def scanner():
    scan_result = None
    saved_scan_id = None

    if request.method == "POST":
        scan_request, errors = validate_scan_request(
            request.form.get("target_ip"),
            request.form.get("start_port"),
            request.form.get("end_port"),
        )
        if errors:
            _flash_errors(errors)
        else:
            try:
                scan_result = scan_ports(scan_request)
                saved_scan_id = save_port_scan(scan_result)
                flash(f"Scan complete — {scan_result['open_port_count']} open port(s) found.", "success")
            except (OSError, sqlite3.Error):
                app.logger.exception("Port scan failed")
                flash("The scan could not be completed. Check the target and try again.", "error")

    return render_template(
        "scanner.html",
        scan_result=scan_result,
        saved_scan_id=saved_scan_id,
        recent_scans=get_recent_port_scans(),
        selected_scan_results=get_port_scan_results(saved_scan_id) if saved_scan_id else [],
        active_page="scanner",
    )


# ── Packet Sniffer ────────────────────────────────────────────────────────────

@app.route("/sniffer", methods=["GET", "POST"])
def sniffer():
    captured_packets = []
    interfaces = list_interfaces()

    if request.method == "POST":
        capture_request, errors = validate_capture_request(
            request.form.get("packet_count"),
            request.form.get("timeout_seconds"),
            request.form.get("interface"),
        )
        if errors:
            _flash_errors(errors)
        else:
            try:
                captured_packets = capture_packets(**capture_request)
                saved_count = save_packet_captures(captured_packets)
                flash(f"Captured and saved {saved_count} IP packet(s).", "success")
            except PermissionError:
                flash(
                    "Packet capture requires elevated privileges. "
                    "Run as Administrator (Windows) or with sudo (Linux/macOS).",
                    "error",
                )
            except RuntimeError as error:
                flash(str(error), "error")
            except Exception:
                app.logger.exception("Packet capture failed")
                flash(
                    "Packet capture failed. Verify Scapy/Npcap is installed "
                    "and the interface name is correct.",
                    "error",
                )

    return render_template(
        "sniffer.html",
        captured_packets=captured_packets,
        recent_packets=get_recent_packets(),
        interfaces=interfaces,
        active_page="sniffer",
    )


# ── Log Analyzer ──────────────────────────────────────────────────────────────

@app.route("/logs", methods=["GET", "POST"])
def logs():
    analysis_result = None

    if request.method == "POST":
        file_storage = request.files.get("log_file")
        errors = validate_log_upload(file_storage)
        if errors:
            _flash_errors(errors)
        else:
            try:
                original_filename, stored_filename, stored_path = save_uploaded_log(
                    file_storage, UPLOAD_FOLDER
                )
                analysis_result = analyze_log_file(stored_path, original_filename, stored_filename)
                save_log_analysis(analysis_result)
                flash(
                    f"Analysed '{original_filename}' — "
                    f"{analysis_result['findings_count']} finding(s) in "
                    f"{analysis_result['total_lines']} lines.",
                    "success",
                )
            except OSError:
                app.logger.exception("Log analysis failed")
                flash("The log file could not be read or saved.", "error")

    return render_template(
        "logs.html",
        analysis_result=analysis_result,
        recent_logs=get_recent_log_files(),
        recent_findings=get_recent_log_findings(),
        active_page="logs",
    )


# ── Integrity Monitor ─────────────────────────────────────────────────────────

@app.route("/integrity", methods=["GET", "POST"])
def integrity():
    scan_result = None

    if request.method == "POST":
        folder_path, errors = validate_folder_path(request.form.get("folder_path"))
        if errors:
            _flash_errors(errors)
        else:
            try:
                scan_result = scan_folder(folder_path, get_integrity_baselines())
                save_integrity_scan(scan_result)
                flash(
                    f"Integrity scan complete — {scan_result['scanned_files']} file(s) checked, "
                    f"{len(scan_result['events'])} event(s) detected.",
                    "success",
                )
            except OSError:
                app.logger.exception("Integrity scan failed")
                flash("The folder could not be scanned. Check permissions and try again.", "error")

    return render_template(
        "integrity.html",
        scan_result=scan_result,
        recent_events=get_recent_integrity_events(),
        active_page="integrity",
    )


# ── Threat Detection ──────────────────────────────────────────────────────────

@app.route("/threats", methods=["GET", "POST"])
def threats():
    evaluated_threats = []

    if request.method == "POST":
        evaluated_threats = evaluate_threats(get_threat_context())
        saved_count = save_threats(evaluated_threats)
        alert_count = save_alerts_from_threats(evaluated_threats)

        if evaluated_threats:
            flash(
                f"Evaluation complete — {len(evaluated_threats)} rule(s) fired, "
                f"{saved_count} new threat(s) saved, {alert_count} new alert(s) created.",
                "success",
            )
        else:
            flash("Evaluation complete — no threats detected in current telemetry.", "success")

    # Filtering / search / pagination
    search   = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()
    sort     = request.args.get("sort", "newest")
    page     = max(1, int(request.args.get("page", 1)))
    per_page = 20
    offset   = (page - 1) * per_page

    all_threats = get_all_threats(per_page + 1, offset, search, severity, sort)
    has_next = len(all_threats) > per_page
    paged_threats = all_threats[:per_page]

    return render_template(
        "threats.html",
        evaluated_threats=evaluated_threats,
        recent_threats=paged_threats,
        search=search,
        severity=severity,
        sort=sort,
        page=page,
        has_next=has_next,
        active_page="threats",
    )


# ── Alert Manager ─────────────────────────────────────────────────────────────

@app.route("/alerts", methods=["GET", "POST"])
def alerts():
    if request.method == "POST":
        alert_data, errors = validate_alert(
            request.form.get("module"),
            request.form.get("threat_level"),
            request.form.get("message"),
        )
        if errors:
            _flash_errors(errors)
        else:
            save_alert(alert_data["module"], alert_data["threat_level"], alert_data["message"])
            flash("Alert created successfully.", "success")
            return redirect(url_for("alerts"))

    search       = request.args.get("search", "").strip()
    threat_level = request.args.get("threat_level", "").strip()
    status       = request.args.get("status", "").strip()
    sort         = request.args.get("sort", "newest")
    page         = max(1, int(request.args.get("page", 1)))
    per_page     = 20
    offset       = (page - 1) * per_page

    all_alerts = get_all_alerts(per_page + 1, offset, search, threat_level, status, sort)
    has_next   = len(all_alerts) > per_page
    paged_alerts = all_alerts[:per_page]

    return render_template(
        "alerts.html",
        alerts=paged_alerts,
        search=search,
        threat_level=threat_level,
        status=status,
        sort=sort,
        page=page,
        has_next=has_next,
        active_page="alerts",
    )


@app.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert_route(alert_id):
    resolve_alert(alert_id)
    flash(f"Alert #{alert_id} marked as resolved.", "success")
    return redirect(url_for("alerts"))


# ── Reports ───────────────────────────────────────────────────────────────────

@app.route("/reports", methods=["GET", "POST"])
def reports():
    generated_report = None

    if request.method == "POST":
        try:
            filename, _ = generate_security_report(REPORT_FOLDER, get_report_context())
            save_report(filename, "Security Summary")
            generated_report = filename
            flash(f"PDF report generated: {filename}", "success")
        except Exception:
            app.logger.exception("Report generation failed")
            flash("The report could not be generated.", "error")

    return render_template(
        "reports.html",
        generated_report=generated_report,
        reports=get_recent_reports(),
        active_page="reports",
    )


@app.route("/reports/download/<path:filename>")
def download_report(filename):
    safe_filename = os.path.basename(filename)
    if safe_filename != filename:
        raise NotFound()
    return send_from_directory(REPORT_FOLDER, safe_filename, as_attachment=True)


# ── Scan History ──────────────────────────────────────────────────────────────

@app.route("/history")
def history():
    search  = request.args.get("search", "").strip()
    module  = request.args.get("module", "").strip()
    sort    = request.args.get("sort", "newest")
    page    = max(1, int(request.args.get("page", 1)))
    per_page = 25
    offset  = (page - 1) * per_page

    all_history = get_all_history(per_page + 1, offset, search, module, sort)
    has_next    = len(all_history) > per_page
    paged_history = all_history[:per_page]
    modules     = [r["module"] for r in get_history_modules()]

    return render_template(
        "history.html",
        history=paged_history,
        modules=modules,
        search=search,
        module=module,
        sort=sort,
        page=page,
        has_next=has_next,
        active_page="history",
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _flash_errors(errors):
    for error in errors:
        flash(error, "error")


if __name__ == "__main__":
    app.run(debug=True)
