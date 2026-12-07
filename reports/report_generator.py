"""
REWS - Operational Reporting Engine
Generates forensic reports, indicator breakdowns, and CSV/JSON export artifacts.
"""

import csv
import io
import json
import time
from typing import Any, Dict, List, Optional
from rews.database.db import get_db
from rews.database.models import DatabaseManager


class ReportGenerator:
    """Compiles audit and incident reports from persistent database records."""

    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def generate_summary_report(
        self, window_hours: Optional[float] = 24.0
    ) -> Dict[str, Any]:
        """
        Compile high-level security metrics over the selected time window.
        If window_hours is None, includes all historical data.
        """
        cutoff = (time.time() - (window_hours * 3600.0)) if window_hours else 0.0

        with get_db(self.db.db_path) as conn:
            # Incidents by status
            cur = conn.execute(
                """
                SELECT status, COUNT(*) as count, severity
                FROM incidents WHERE opened_at >= ?
                GROUP BY status, severity
                """,
                (cutoff,),
            )
            incident_breakdown = [dict(r) for r in cur.fetchall()]

            # Indicator frequency
            cur = conn.execute(
                """
                SELECT indicator_code, indicator_name, COUNT(*) as trigger_count, SUM(weight) as total_weight
                FROM behavioural_indicators WHERE timestamp >= ?
                GROUP BY indicator_code
                ORDER BY trigger_count DESC
                """,
                (cutoff,),
            )
            indicator_stats = [dict(r) for r in cur.fetchall()]

            # Top suspicious processes
            cur = conn.execute(
                """
                SELECT pid, process_name, exe_path, risk_score, severity, file_count, state
                FROM process_snapshots
                WHERE risk_score > 0 AND last_seen >= ?
                ORDER BY risk_score DESC LIMIT 10
                """,
                (cutoff,),
            )
            top_processes = [dict(r) for r in cur.fetchall()]

            # Response actions count
            cur = conn.execute(
                """
                SELECT action_type, success, COUNT(*) as count
                FROM response_actions WHERE timestamp >= ?
                GROUP BY action_type, success
                """,
                (cutoff,),
            )
            response_stats = [dict(r) for r in cur.fetchall()]

            # Backup stats
            cur = conn.execute(
                """
                SELECT COUNT(*) as backup_count, COALESCE(SUM(total_bytes), 0) as total_bytes_saved,
                       COALESCE(SUM(file_count), 0) as total_files_saved
                FROM backup_records WHERE timestamp >= ? AND status = 'success'
                """,
                (cutoff,),
            )
            backup_summary = dict(cur.fetchone())

            # File events count
            total_events = conn.execute(
                "SELECT COUNT(*) FROM file_events WHERE timestamp >= ?", (cutoff,)
            ).fetchone()[0]

            return {
                "generated_at": time.time(),
                "window_hours": window_hours,
                "total_events_analyzed": total_events,
                "incident_breakdown": incident_breakdown,
                "indicator_statistics": indicator_stats,
                "top_suspicious_processes": top_processes,
                "response_actions": response_stats,
                "backup_summary": backup_summary,
            }

    def export_incidents_csv(self) -> str:
        """Export incidents table as a CSV string."""
        with get_db(self.db.db_path) as conn:
            cur = conn.execute("SELECT * FROM incidents ORDER BY opened_at DESC")
            rows = [dict(r) for r in cur.fetchall()]

        output = io.StringIO()
        if not rows:
            return "incident_id,opened_at,iso_time,severity,pid,process_name,risk_score,status\n"

        fields = list(rows[0].keys())
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return output.getvalue()

    def export_events_csv(self, limit: int = 1000) -> str:
        """Export recent file events table as CSV."""
        with get_db(self.db.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM file_events ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
            rows = [dict(r) for r in cur.fetchall()]

        output = io.StringIO()
        if not rows:
            return "id,timestamp,iso_time,pid,process_name,file_path,event_type,entropy,entropy_delta\n"

        fields = list(rows[0].keys())
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return output.getvalue()
