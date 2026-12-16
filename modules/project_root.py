from functools import lru_cache
from pathlib import Path
from typing import Optional, Sequence


DEFAULT_MARKERS: Sequence[str] = ("main.py", "configs")


@lru_cache(maxsize=None)
def get_project_root(
    anchor_file: Optional[str] = None,
    fallback_parents: int = 2,
    markers: Sequence[str] = DEFAULT_MARKERS,
) -> Path:
    start_path = Path(anchor_file).resolve() if anchor_file else Path(__file__).resolve()
    search_origin = start_path.parent if start_path.is_file() else start_path

    for candidate in (search_origin, *search_origin.parents):
        if all((candidate / marker).exists() for marker in markers):
            return candidate

    parents = list(search_origin.parents)
    if parents:
        idx = min(max(fallback_parents - 1, 0), len(parents) - 1)
        return parents[idx]

    return search_origin