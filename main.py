import sys
from datetime import datetime
from typing import Optional
from orchestrators.api_orchestrator import APIManager
from orchestrators.graph_orchestrator import Graph_Manager


# Orchestrates synchronization of NVD CVE and MITRE ATT&CK data.
#
# run_sync parameters:
#   :param sync_nvd: bool (default False) — Enable NVD CVE synchronization.
#   :param sync_mitre: bool (default False) — Enable MITRE ATT&CK matrix synchronization.
#   :param mode: str (default "lastmod") — "full" for unfiltered catalog pull,
#       or "lastmod" for modified-date range / incremental sync.
#   :param days: Optional[int] (default None) — Lookback days from end_date when
#       start_date is not passed in "lastmod" mode (e.g., 7, 30, 90).
#   :param start_date: Optional[datetime] (default None) — Explicit start datetime
#       (UTC or naive treated as UTC) for "lastmod" mode; chunked into <=120-day windows.
#   :param end_date: Optional[datetime] (default None) — Explicit end datetime
#       (UTC or naive treated as UTC); defaults to current UTC time.
#   :param use_last_sync: bool (default True) — When mode="lastmod" and neither
#       start_date nor days is given, read last timestamp from MariaDB `sync_state`.
#   :param overlap_minutes: int (default 5) — Lookback buffer subtracted from the
#       stored last-sync timestamp to avoid missing boundary updates.
#   :param sync_key: str (default "nvd_cves") — Key identifier in `sync_state`.


def run_sync(
    sync_nvd: bool = False,
    sync_mitre: bool = False,
    mode: str = "lastmod",
    days: Optional[int] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    use_last_sync: bool = True,
    overlap_minutes: int = 5,
    sync_key: str = "nvd_cves",
):
    manager = APIManager()

    try:
        if sync_mitre:
            manager.run_mitre_sync()

        if sync_nvd:
            manager.run_nvd_sync(
                mode=mode,
                days=days,
                start_date=start_date,
                end_date=end_date,
                use_last_sync=use_last_sync,
                overlap_minutes=overlap_minutes,
                sync_key=sync_key,
            )

        print("\n[!] Synchronization cycle finished.")

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[ERROR] Sync failed: {e}")
        sys.exit(1)


# Graph_Manager.make_graph parameters:
#   :param query_type: str — Configured query/graph key from queries.conf & graphs.conf:
#       "cve_score_distribution", "severity_distribution", "volume_over_time",
#       "exploitability_vs_impact", "high_risk_matrix", "top_affected_vendors",
#       "top_vulnerable_products", "cisa_kev_trend", "top_weaknesses_cwe",
#       "vuln_status_breakdown", "ssvc_exploitation_breakdown", "mitre_tactic_coverage"
#   :param window_type: str (default "1-month") — Time window suffixing "-week",
#       "-month", or "-year" (e.g., "1-week", "2-week", "3-week", "1-month",
#       "3-month", "6-month", "1-year").
#   :param graph_type: Optional[str] (default None) — Override chart type from
#       graphs.conf ("bar", "line", "area", "scatter", "histogram").
#   :param smooth: Optional[int] (default None) — Override rolling window size
#       (values > 1 apply rolling average on line/area charts).


def run_visualization():
    gm = Graph_Manager()
    gm.make_graph(
        query_type="top_weaknesses_cwe",
        window_type="1-month",
        # graph_type=None,
        # smooth=None,
    )


if __name__ == "__main__":
    # Initial full catalog pull (streams all NVD records and saves timestamp to sync_state):
    run_sync(sync_nvd=True, sync_mitre=True, mode="full")

    # Incremental update from last DB timestamp in sync_state (with 5-min overlap):
    #run_sync(sync_nvd=True, sync_mitre=True, mode="lastmod", use_last_sync=True, overlap_minutes=5)

    # Custom lookback days or explicit date range in lastmod mode:
    # run_sync(sync_nvd=True, mode="lastmod", days=30, use_last_sync=False)
    # run_sync(
    #     sync_nvd=True,
    #     mode="lastmod",
    #     start_date=datetime(2026, 1, 1, 0, 0, 0),
    #     end_date=datetime(2026, 6, 1, 0, 0, 0),
    #     use_last_sync=False,
    # )

    #run_visualization()