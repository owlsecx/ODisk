from __future__ import annotations

import logging
import os
import stat
from typing import Any, Dict

from .colour_design_system import print_warn
from .optional_deps import yaml

# ─── Logging (created on first use, never at import) ────────
LOG_FILE = ""
log = logging.getLogger("odisk")
log.propagate = False
_LOG_READY = False
_RUNTIME_READY = False
_WARNED_PATHS = set()


def data_root() -> str:
    base = os.environ.get("ODISK_HOME")
    if not base:
        xdg = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share")
        base = os.path.join(xdg, "odisk")
    return os.path.abspath(base)


def config_path() -> str:
    return os.path.join(data_root(), "odisk_config.yaml")


def _init_log() -> None:
    global LOG_FILE, _LOG_READY
    if _LOG_READY:
        return
    _mkdir(data_root())
    LOG_FILE = os.path.join(data_root(), "audit.log")
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    log.addHandler(fh)
    log.setLevel(logging.INFO)
    try:
        os.chmod(LOG_FILE, 0o600)
    except OSError:
        pass
    _LOG_READY = True


def audit(msg: str):
    _init_log()
    log.info(msg)


def audit_warn(msg: str):
    _init_log()
    log.warning(msg)


def audit_err(msg: str):
    _init_log()
    log.error(msg)


def audit_crit(msg: str):
    _init_log()
    log.critical(msg)


def _mkdir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _open_private(path: str, binary: bool = False):
    parent = os.path.dirname(path) or "."
    _mkdir(parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if binary:
        return os.fdopen(fd, "wb")
    return os.fdopen(fd, "w", encoding="utf-8")


# ─── Configuration ──────────────────────────────────────────
DEFAULT_CONFIG: Dict[str, Any] = {
    "hash_algorithms": ["sha256", "md5", "sha1", "sha512", "blake2b"],
    "hex_bytes"      : 512,
    "safe_mode"      : True,
    "sector_size"    : 512,
    "dump_dir"       : "dumps",
    "report_dir"     : "reports",
    "clone_dir"      : "clones",
    "string_min_len" : 6,
    "entropy_block"  : 512,
    "max_scan_mb"    : 256,
    "show_banner"    : True,
    "auto_log"       : True,
    "version"        : "1.0",
}


def _place(path: str) -> str:
    if os.path.isabs(path):
        return path
    return os.path.join(data_root(), path)


def load_config(write_if_missing: bool = False) -> Dict[str, Any]:
    path = config_path()
    if not os.path.isfile(path):
        cfg = dict(DEFAULT_CONFIG)
        if write_if_missing:
            _write_config(cfg)
        return cfg
    try:
        with open(path, "r", encoding="utf-8") as f:
            loaded = yaml.safe_load(f)
        if isinstance(loaded, dict):
            merged = dict(DEFAULT_CONFIG)
            merged.update(loaded)
            merged["version"] = DEFAULT_CONFIG["version"]
            return merged
    except Exception as e:
        print_warn(f"Config load error: {e} — using defaults")
    return dict(DEFAULT_CONFIG)


def _write_config(cfg: Dict[str, Any]) -> None:
    with _open_private(config_path()) as f:
        yaml.dump(cfg, f, allow_unicode=True, default_flow_style=False)


CONFIG: Dict[str, Any] = dict(DEFAULT_CONFIG)


def ensure_runtime() -> None:
    global _RUNTIME_READY
    if _RUNTIME_READY:
        return
    _mkdir(data_root())
    loaded = load_config(write_if_missing=True)
    CONFIG.clear()
    CONFIG.update(loaded)
    for key in ("dump_dir", "report_dir", "clone_dir"):
        CONFIG[key] = _place(str(CONFIG.get(key) or DEFAULT_CONFIG[key]))
        _mkdir(CONFIG[key])
    _init_log()
    _RUNTIME_READY = True


def reset_runtime() -> None:
    """Force the next ensure_runtime() to re-read config (menu 'Reload Config')."""
    global _RUNTIME_READY
    _RUNTIME_READY = False


def is_raw_device(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode)


def open_evidence(path: str):
    """Open a disk image or device for reading. Never write the source."""
    if not os.path.lexists(path):
        raise FileNotFoundError(path)
    st = os.stat(path)
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(path)
    if is_raw_device(path) and os.geteuid() != 0:
        raise PermissionError(f"raw device access needs root: {path}")
    if stat.S_ISREG(st.st_mode):
        real = os.path.realpath(path)
        if real not in _WARNED_PATHS and os.access(path, os.W_OK):
            _WARNED_PATHS.add(real)
            print_warn("Source is writable. ODisk only reads it. A write-blocked copy is safer.")
    return open(path, "rb")


# ─── Privilege Check ─────────────────────────────────────────
def check_root():
    """Raw /dev nodes need root. Ordinary image files do not."""
    if os.geteuid() != 0:
        print_warn("Not root. Image files you can read will work. Raw /dev devices are refused.")
