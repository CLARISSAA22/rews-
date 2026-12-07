"""
REWS - Command Line Interface (CLI)
Provides administrative commands: start, stop, status, report, resume, kill, whitelist, simulate.
"""

import argparse
import json
import os
import sys
import time

# Auto-resolve sys.path so 'import rews...' works cleanly from any working directory
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
for p in (parent_dir, current_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from rews.database.db import get_db_path
from rews.database.models import DatabaseManager
from rews.reports.report_generator import ReportGenerator
from rews.core.response_engine import ResponseEngine
from rews.services.service_manager import ServiceManager
from rews.tests.simulator.safe_simulator import SafeSimulator


def cmd_start(args):
    srv = ServiceManager()
    ok, msg = srv.start_daemon(config_path=args.config)
    print(msg)
    sys.exit(0 if ok else 1)


def cmd_stop(args):
    srv = ServiceManager()
    ok, msg = srv.stop_daemon()
    print(msg)
    sys.exit(0 if ok else 1)


def cmd_status(args):
    srv = ServiceManager()
    st = srv.status()
    db = DatabaseManager()
    metrics = db.get_dashboard_metrics()

    print("\n================== REWS SYSTEM STATUS ==================")
    print(f"  Daemon State       : {st['status_string']}")
    if st["running"]:
        print(f"  Daemon PID         : {st['pid']}")
        print(f"  Memory Footprint   : {st['memory_mb']} MB")
        print(f"  CPU Consumption    : {st['cpu_percent']}%")
    print(f"  Monitored Events   : {metrics['total_events']}")
    print(f"  Open Incidents     : {metrics['open_incidents']}")
    print(f"  Warning Processes  : {metrics['warning_processes']}")
    print(f"  Critical Processes : {metrics['critical_processes']}")
    print(f"  Response Actions   : {metrics['total_responses']}")
    print("========================================================\n")


def cmd_report(args):
    db = DatabaseManager()
    gen = ReportGenerator(db)
    summary = gen.generate_summary_report(window_hours=args.hours)

    print(f"\n================== REWS SECURITY REPORT ({args.hours}h) ==================")
    print(f"  Total Events Analyzed: {summary['total_events_analyzed']}")
    print("\n  --- Top Suspicious Processes ---")
    if summary["top_suspicious_processes"]:
        for p in summary["top_suspicious_processes"]:
            print(f"    PID {p['pid']:<6} {p['process_name']:<18} Score: {p['risk_score']:<3}/100 [{p['severity']}]")
    else:
        print("    No suspicious processes recorded.")

    print("\n  --- Behavioural Indicators Triggered ---")
    if summary["indicator_statistics"]:
        for ind in summary["indicator_statistics"]:
            print(f"    [{ind['indicator_code']}] {ind['indicator_name']:<30} Triggers: {ind['trigger_count']:<4} Weight: {ind['total_weight']} pts")
    else:
        print("    No indicators triggered in window.")

    print("\n  --- Automated Backups ---")
    bs = summary["backup_summary"]
    print(f"    Backups: {bs['backup_count']}, Files: {bs['total_files_saved']}, Data: {bs['total_bytes_saved']/1024:.1f} KB")
    print("===============================================================\n")


def cmd_resume(args):
    resp = ResponseEngine()
    db = DatabaseManager()
    res = resp.resume_process(pid=args.pid, requested_by="cli_admin")
    if res["success"]:
        db.update_process_suspension(pid=args.pid, is_suspended=False, action="SIGCONT")
        print(f"[SUCCESS] {res['message']}")
    else:
        print(f"[ERROR] {res['message']}")


def cmd_kill(args):
    confirm = input(f"Are you sure you want to send SIGKILL to PID {args.pid}? [y/N]: ")
    if confirm.lower() != "y":
        print("Aborted.")
        return
    resp = ResponseEngine()
    db = DatabaseManager()
    res = resp.terminate_process(pid=args.pid, confirmed=True, requested_by="cli_admin")
    if res["success"]:
        db.update_process_suspension(pid=args.pid, is_suspended=False, action="SIGKILL")
        print(f"[SUCCESS] {res['message']}")
    else:
        print(f"[ERROR] {res['message']}")


def cmd_whitelist(args):
    db = DatabaseManager()
    if args.action == "add":
        ok = db.add_whitelist(args.path, description="Added via CLI", added_by="cli_admin")
        print(f"Whitelist add: {'Success' if ok else 'Failed'}")
    elif args.action == "list":
        items = db.get_whitelist()
        print("\n--- Trusted Process Whitelist ---")
        for it in items:
            print(f"  {it['path']}")
        print("---------------------------------")


def cmd_inspect(args):
    db = DatabaseManager()
    target = args.target.strip()
    incident = None
    if target.startswith("INC-"):
        incident = db.get_incident(target)
    else:
        try:
            target_pid = int(target)
            incidents = db.get_incidents(limit=50)
            incident = next((i for i in incidents if i.get("pid") == target_pid), None)
        except ValueError:
            incident = db.get_incident(target)

    if not incident:
        print(f"[ERROR] No incident found matching target '{target}'.")
        sys.exit(1)

    src = incident.get("source_details", {})
    print(f"\n================== RANSOMWARE SOURCE FORENSICS ==================")
    print(f"  Incident ID          : {incident['incident_id']}")
    print(f"  Severity             : {incident['severity']} (Risk Score: {incident['risk_score']}/100)")
    print(f"  Status               : {incident['status']}")
    print(f"  Containment Result   : {incident.get('containment_result') or 'N/A'}")
    print("\n  --- Offending Process Provenance ---")
    print(f"  Target Process       : PID {src.get('pid') or incident.get('pid')} ({src.get('process_name') or incident.get('process_name')})")
    print(f"  Executable Path      : {src.get('exe_path') or incident.get('exe_path')}")
    print(f"  Binary SHA-256       : {src.get('binary_sha256') or 'Unavailable / Memory executed'}")
    if src.get('payload_script_path'):
        print(f"  Payload Script Path  : {src.get('payload_script_path')}")
        print(f"  Payload SHA-256      : {src.get('payload_script_sha256') or 'N/A'}")
    print(f"  Execution Origin     : {src.get('origin_category') or 'Unclassified'}")
    print(f"  Working Directory    : {src.get('cwd') or 'N/A'}")
    print(f"  Terminal / Session   : {src.get('terminal') or 'Non-interactive'}")
    print(f"  Executing User       : UID {src.get('uid')} ({src.get('username') or 'N/A'})")
    print(f"  Full Command Line    : {src.get('cmdline') or 'N/A'}")
    print("\n  --- Process Lineage (Parent Tree) ---")
    print(f"  Parent Process       : PPID {src.get('ppid')} ({src.get('parent_name') or 'unknown'})")
    print(f"  Parent Executable    : {src.get('parent_exe') or 'N/A'}")
    if src.get('process_lineage'):
        for idx, node in enumerate(src['process_lineage']):
            indent = "    " + ("  " * idx)
            prefix = "└── " if idx > 0 else ""
            print(f"{indent}{prefix}PID {node['pid']}: {node['name']} ({node.get('exe') or 'N/A'})")
    print("=================================================================\n")


def main():
    parser = argparse.ArgumentParser(description="REWS Endpoint Security CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # start
    p_start = subparsers.add_parser("start", help="Start background monitoring daemon")
    p_start.add_argument("--config", default=None, help="Config file path")
    p_start.set_defaults(func=cmd_start)

    # stop
    p_stop = subparsers.add_parser("stop", help="Stop background monitoring daemon")
    p_stop.set_defaults(func=cmd_stop)

    # status
    p_status = subparsers.add_parser("status", help="Display daemon and security status")
    p_status.set_defaults(func=cmd_status)

    # report
    p_report = subparsers.add_parser("report", help="Display security report")
    p_report.add_argument("--hours", type=float, default=24.0, help="Time window in hours")
    p_report.set_defaults(func=cmd_report)

    # resume
    p_resume = subparsers.add_parser("resume", help="Resume suspended process with SIGCONT")
    p_resume.add_argument("pid", type=int, help="Target process PID")
    p_resume.set_defaults(func=cmd_resume)

    # kill
    p_kill = subparsers.add_parser("kill", help="Terminate process with SIGKILL")
    p_kill.add_argument("pid", type=int, help="Target process PID")
    p_kill.set_defaults(func=cmd_kill)

    # whitelist
    p_wl = subparsers.add_parser("whitelist", help="Manage trusted whitelist")
    p_wl.add_argument("action", choices=["add", "list"], help="Action")
    p_wl.add_argument("path", nargs="?", default="", help="Path to whitelist")
    p_wl.set_defaults(func=cmd_whitelist)

    # inspect
    p_ins = subparsers.add_parser("inspect", help="Inspect detailed forensic source provenance of intercepted ransomware")
    p_ins.add_argument("target", help="Incident ID (e.g. INC-1234) or process PID")
    p_ins.set_defaults(func=cmd_inspect)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
