import argparse
import sys
from datetime import datetime
from typing import Optional
from modules.logger import log_manager
from orchestrators.api_orchestrator import APIManager
from orchestrators.graph_orchestrator import Graph_Manager
from ui.app import app as flask_app, get_ui_config


VALID_WINDOWS = ("1-week", "2-week", "3-week", "1-month", "3-month", "6-month", "1-year")
VALID_GRAPH_TYPES = ("bar", "line", "area", "scatter", "histogram")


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
    logger = log_manager()
    log_dir = logger.log_path

    active_syncs = [
        name for enabled, name in [(sync_mitre, "MITRE ATT&CK"), (sync_nvd, "NVD CVE")] if enabled
    ]
    print(f"\n[Nexus-V]: Sync started | syncs={', '.join(active_syncs) if active_syncs else 'none'} | mode={mode}")
    if sync_nvd and mode.lower() in ("full", "all"):
        print("[Nexus-V]: Full sync may take ~5 minutes to complete.")

    manager: Optional[APIManager] = None
    total_cves_processed = 0
    try:
        manager = APIManager()

        if sync_mitre:
            print("[Nexus-V]: MITRE ATT&CK sync started.")
            manager.run_mitre_sync()
            print("[Nexus-V]: MITRE ATT&CK sync stopped (completed).")

        if sync_nvd:
            print(f"[Nexus-V]: NVD CVE sync started (mode={mode}, key={sync_key}).")
            total_cves_processed = manager.run_nvd_sync(
                mode=mode,
                days=days,
                start_date=start_date,
                end_date=end_date,
                use_last_sync=use_last_sync,
                overlap_minutes=overlap_minutes,
                sync_key=sync_key,
            )
            print("[Nexus-V]: NVD CVE sync stopped (completed).")

        print(f"\n[Nexus-V]: Sync stopped | CVE records processed: {total_cves_processed}")
        print(f"[Nexus-V]: Check log files in: {log_dir}")

    except KeyboardInterrupt:
        if manager is not None:
            total_cves_processed = max(total_cves_processed, manager.last_nvd_processed)
        print(f"\n[Nexus-V]: Sync stopped (interrupted by user) | CVE records processed: {total_cves_processed}")
        print(f"[Nexus-V]: Check log files in: {log_dir}")
        sys.exit(0)
    except Exception as e:
        if manager is not None:
            total_cves_processed = max(total_cves_processed, manager.last_nvd_processed)
        print(f"\n[Nexus-V]: Sync stopped (failed: {e}) | CVE records processed: {total_cves_processed}")
        print(f"[Nexus-V]: Check log files in: {log_dir}")
        sys.exit(1)
    finally:
        if manager is not None:
            manager.close()


def _resolve_ui_runtime(
    host: Optional[str] = None,
    port: Optional[int] = None,
    debug: Optional[bool] = None,
):
    ui_cfg = get_ui_config()
    if isinstance(ui_cfg, dict):
        cfg_host = ui_cfg.get("host", "127.0.0.1")
        cfg_port = ui_cfg.get("port", 5000)
        cfg_ssl_context = ui_cfg.get("ssl_context", None)
        cfg_debug = bool(ui_cfg.get("debug", False))
    else:
        cfg_host = ui_cfg[0]
        cfg_port = ui_cfg[1]
        cfg_ssl_context = ui_cfg[2]
        cfg_debug = bool(ui_cfg[3]) if len(ui_cfg) > 3 else False

    bind_host = host or cfg_host
    bind_port = port or cfg_port
    debug_enabled = cfg_debug if debug is None else debug
    return bind_host, bind_port, cfg_ssl_context, debug_enabled


def run_ui(
    host: Optional[str] = None,
    port: Optional[int] = None,
    debug: Optional[bool] = None,
    use_reloader: Optional[bool] = None,
) -> None:
    logger = log_manager()
    log_dir = logger.log_path
    bind_host, bind_port, cfg_ssl_context, debug_enabled = _resolve_ui_runtime(
        host=host,
        port=port,
        debug=debug,
    )
    reloader_enabled = debug_enabled if use_reloader is None else bool(use_reloader)
    scheme = "https" if cfg_ssl_context else "http"
    try:
        print(f"\n[Nexus-V]: Starting Flask UI at {scheme}://{bind_host}:{bind_port}")
        flask_app.run(
            host=bind_host,
            port=bind_port,
            ssl_context=cfg_ssl_context,
            debug=debug_enabled,
            use_reloader=reloader_enabled,
        )
    except KeyboardInterrupt:
        print("\n[Nexus-V]: Flask UI stopped (interrupted by user).")
        print(f"[Nexus-V]: Check log files in: {log_dir}")
    except Exception as e:
        print(f"\n[Nexus-V]: Flask UI stopped (failed: {e}).")
        print(f"[Nexus-V]: Check log files in: {log_dir}")
        sys.exit(1)


def _prompt_with_default(prompt: str, default: Optional[str]) -> Optional[str]:
    suffix = f" [{default}]" if default is not None else " [config default]"
    raw = input(f"{prompt}{suffix}: ").strip()
    if not raw:
        return default
    return raw


def _prompt_smooth(default: Optional[int] = None) -> Optional[int]:
    suffix = f" [{default}]" if default is not None else " [config default]"
    while True:
        raw = input(f"Smoothing window (>1 for line/area, Enter for default){suffix}: ").strip()
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            print("Enter a whole number (e.g., 3, 7, 14) or press Enter to use default.")


def _prompt_optional_int(prompt: str) -> Optional[int]:
    while True:
        raw = input(f"{prompt} [Enter for last-sync state]: ").strip()
        if not raw:
            return None
        try:
            val = int(raw)
            if val > 0:
                return val
            print("Enter a positive number of days or press Enter.")
        except ValueError:
            print("Enter a whole number of days or press Enter.")


def _prompt_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        raw = input(f"{prompt} ({hint}): ").strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("Enter 'y' or 'n'.")


def _run_db_sync_menu() -> None:
    print("\n--- Database Sync ---")
    print("  1. Recent records update (incremental / lastmod)")
    print("  2. Full pull (unfiltered catalog sync)")
    print("  b. Back to main menu")

    mode_choice = input("Select sync type: ").strip().lower()
    if mode_choice in ("b", "back", ""):
        return

    if mode_choice == "1":
        sync_nvd = _prompt_yes_no("Sync NVD CVEs?", default=True)
        sync_mitre = _prompt_yes_no("Sync MITRE ATT&CK matrix?", default=False)
        if not sync_nvd and not sync_mitre:
            print("Nothing selected; returning to menu.")
            return
        days = _prompt_optional_int("Lookback days for NVD CVEs") if sync_nvd else None
        run_sync(
            sync_nvd=sync_nvd,
            sync_mitre=sync_mitre,
            mode="lastmod",
            days=days,
            use_last_sync=(days is None),
        )
    elif mode_choice == "2":
        sync_nvd = _prompt_yes_no("Run full NVD CVE pull (~5 min)?", default=True)
        sync_mitre = _prompt_yes_no("Also sync MITRE ATT&CK matrix?", default=True)
        if not sync_nvd and not sync_mitre:
            print("Nothing selected; returning to menu.")
            return
        run_sync(
            sync_nvd=sync_nvd,
            sync_mitre=sync_mitre,
            mode="full",
            use_last_sync=False,
        )
    else:
        print("Invalid selection.")


def _run_graph_menu(gm: Graph_Manager, graph_keys: list[str], log_dir) -> None:
    while True:
        print("\n=== Nexus-V Graph Menu ===")
        for idx, key in enumerate(graph_keys, start=1):
            cfg = gm.grapher.config.get(key, {})
            default_type = cfg.get("graph_type", "line")
            title = cfg.get("title", key)
            print(f"  {idx:2d}. {key} — {title} (default: {default_type})")
        print("   b. Back to main menu")

        choice = input("\nSelect a graph number or name: ").strip()
        if choice.lower() in ("b", "back", "q", "quit"):
            return

        selected_query: Optional[str] = None
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(graph_keys):
                selected_query = graph_keys[num - 1]
        elif choice in graph_keys:
            selected_query = choice

        if not selected_query:
            print("Invalid selection. Enter a valid number from the list, exact graph key, or 'b'.")
            continue

        window_type = _prompt_with_default(
            f"Time window ({', '.join(VALID_WINDOWS)})",
            "1-month",
        ) or "1-month"

        override_type = _prompt_with_default(
            f"Graph type override ({', '.join(VALID_GRAPH_TYPES)})",
            None,
        )
        smooth_val = _prompt_smooth(None)

        try:
            print("\n[Nexus-V]: Graph generation started.")
            gm.make_graph(
                query_type=selected_query,
                window_type=window_type,
                graph_type=override_type,
                smooth=smooth_val,
            )
            print("[Nexus-V]: Graph generation stopped (completed).")
            print(f"[Nexus-V]: Check log files in: {log_dir}")
        except KeyboardInterrupt:
            print("\n[Nexus-V]: Graph generation interrupted.")
        except Exception as e:
            print(f"\n[Nexus-V]: Graph generation failed: {e}")
            print(f"[Nexus-V]: Check log files in: {log_dir}")


def run_interactive_menu() -> None:
    logger = log_manager()
    log_dir = logger.log_path
    gm = Graph_Manager()
    graph_keys = list(gm.grapher.config.keys())

    while True:
        print("\n=== Nexus-V Main Menu ===")
        print("  1. Generate a graph")
        print("  2. Update DB (recent records / full pull)")
        print("  3. Launch Flask Web UI")
        print("  q. Quit")

        choice = input("\nSelect an option: ").strip().lower()
        if choice in ("q", "quit", "exit"):
            print("[Nexus-V]: Exiting.")
            break
        if choice == "1":
            if not graph_keys:
                print("[Nexus-V]: No graphs found in graphs.conf.")
                continue
            _run_graph_menu(gm, graph_keys, log_dir)
        elif choice == "2":
            _run_db_sync_menu()
        elif choice == "3":
            run_ui(debug=None, use_reloader=False)
        else:
            print("Invalid option. Choose 1, 2, 3, or q.")


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Nexus-V entry point")
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Launch the interactive CLI menu instead of starting the web UI",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Override bind host for the Flask web UI",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Override listen port for the Flask web UI",
    )
    debug_group = parser.add_mutually_exclusive_group()
    debug_group.add_argument(
        "--debug",
        dest="debug",
        action="store_true",
        default=None,
        help="Enable Flask debug mode when running the web UI",
    )
    debug_group.add_argument(
        "--no-debug",
        dest="debug",
        action="store_false",
        default=None,
        help="Disable Flask debug mode even if enabled in ui.conf",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if args.cli:
        run_interactive_menu()
        return 0
    run_ui(host=args.host, port=args.port, debug=args.debug)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[Nexus-V]: Interrupted by user.")
        sys.exit(0)