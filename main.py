import sys
from orchestrators.api_orchestrator import APIManager
from orchestrators.graph_orchestrator import Graph_Manager


#    Orchestrates the synchronization of vulnerability and attack framework data.    
#    :param sync_nvd: Boolean to toggle NVD CVE synchronization.
#    :param sync_mitre: Boolean to toggle MITRE ATT&CK synchronization.
#    :param mode: 'full' for complete ingestion, 'lastmod' for incremental (NVD only).
#    :param days: Lookback period for 'lastmod' mode (NVD only).

def run_sync(sync_nvd=False, sync_mitre=False, mode='Full', days=None):
    manager = APIManager()
    
    try:
        if sync_mitre:
            manager.run_mitre_sync()

        if sync_nvd:
            manager.run_nvd_sync(mode=mode, days=days)

        print("\n[!] Synchronization cycle finished.")

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[ERROR] Sync failed: {e}")
        sys.exit(1)


# Automatically picks up preconfigured graph types and smoothing from graphs.conf
# Example of overriding preconfigured values if needed:
# gm.make_graph(query_type='volume_over_time', window_type='3m', graph_type='line', smooth=14)

def run_visualization():
    gm = Graph_Manager()
    
    gm.make_graph(
        query_type='volume_over_time', 
        window_type='3-month'
    )

if __name__ == "__main__":
    run_sync(sync_nvd=True, sync_mitre=True, mode='Full', days=None)
    run_visualization()