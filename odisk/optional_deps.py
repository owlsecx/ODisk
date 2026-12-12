from __future__ import annotations

# Optional dependencies: pyyaml for config, tqdm for progress bars.
# Both have stdlib-only fallbacks so ODisk runs with neither installed.

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False


try:
    from tqdm import tqdm
    _HAS_TQDM = True
except ImportError:
    _HAS_TQDM = False


# ─── Fallback YAML (stdlib JSON-based minimal YAML R/W) ──────────────────────
if not _HAS_YAML:
    class _FakeYaml:
        """Minimal YAML-like shim using JSON when pyyaml is absent."""
        @staticmethod
        def safe_load(stream):
            import json
            try:
                return json.load(stream)
            except Exception:
                return {}

        @staticmethod
        def dump(data, stream, **kwargs):
            import json
            stream.write(json.dumps(data, indent=2, ensure_ascii=False))

    yaml = _FakeYaml()  # type: ignore


# ─── Fallback tqdm (no-op progress bar when tqdm is absent) ──────────────────
if not _HAS_TQDM:
    class _FakeTqdm:
        """Minimal tqdm shim — prints nothing, supports context manager."""
        def __init__(self, *args, total=None, unit="", unit_scale=False,
                     desc="", bar_format="", leave=True, **kwargs):
            self.total = total
            self._n    = 0
            self._desc = desc

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def update(self, n=1):
            self._n += n

        def close(self):
            pass

        def set_description(self, s):
            pass

    tqdm = _FakeTqdm  # type: ignore
