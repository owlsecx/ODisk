from __future__ import annotations

import json
import logging
import os
import stat
from datetime import datetime
from typing import Any, Dict, Tuple

from .colour_design_system import plain, print_warn

# ─── Logging (created on first use, never at import) ────────
_LOG: Dict[str, str] = {"file": ""}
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
    global _LOG_READY
    if _LOG_READY:
        return
    path = os.path.join(data_root(), "audit.log")
    try:
        _mkdir(data_root())
        os.close(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
        fh: logging.Handler = logging.FileHandler(path, encoding="utf-8", errors="replace")
        _LOG["file"] = path
    except OSError as e:
        print_warn(f"No audit log is kept: {e}")
        fh = logging.NullHandler()
    fh.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    log.addHandler(fh)
    log.setLevel(logging.INFO)
    _LOG_READY = True


def log_file() -> str:
    return _LOG["file"]

def audit(msg: str):
    _init_log()
    log.info("%s", plain(msg))


def audit_warn(msg: str):
    _init_log()
    log.warning("%s", plain(msg))


def audit_err(msg: str):
    _init_log()
    log.error("%s", plain(msg))


def audit_crit(msg: str):
    _init_log()
    log.critical("%s", plain(msg))


def _mkdir(path: str) -> None:
    """New folders are private; the rights of existing ones stay as they are."""
    os.makedirs(path, mode=0o700, exist_ok=True)


def _open_private(path: str):
    """A new file only the owner can read; an existing one is not replaced."""
    _mkdir(os.path.dirname(path) or ".")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", errors="replace")

def free_base(folder: str, name: str) -> str:
    """folder/name_<time> without ending, that no file has yet."""
    base = os.path.join(folder, f"{name.replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    path, n = base, 1
    while any(os.path.lexists(path + ext) for ext in (".txt", ".json", ".html", ".dd")):
        n += 1
        path = f"{base}_{n}"
    return path

# ─── Configuration ──────────────────────────────────────────
VERSION = "2.0.0"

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
    "version"        : VERSION,
}


def _place(path: str) -> str:
    if os.path.isabs(path):
        return path
    return os.path.join(data_root(), path)


def _scalar(text: str) -> Any:
    text = text.strip()
    if text[:1] in "\"'" and text[-1:] == text[:1] and len(text) > 1:
        return text[1:-1]
    if text.lower() in ("true", "yes", "on", "false", "no", "off"):
        return text.lower() in ("true", "yes", "on")
    try:
        return int(text, 0)
    except ValueError:
        return text

def read_settings(text: str) -> Dict[str, Any]:
    """The simple YAML this file consists of: "key: value", and lists as
    "- item" lines or [a, b]. JSON, which older versions wrote, too."""
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    out: Dict[str, Any] = {}
    last = ""
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split(" #")[0].rstrip()
        if not body.strip() or body.lstrip().startswith("#") or body.strip() == "---":
            continue
        if body.lstrip().startswith("- ") and last:
            if not isinstance(out[last], list):
                out[last] = []
            out[last].append(_scalar(body.lstrip()[2:]))
            continue
        key, sign, value = body.partition(":")
        if not sign or key != key.strip():
            raise ValueError(f"line {number} is not \"name: value\"")
        last  = key.strip()
        value = value.strip()
        out[last] = [_scalar(x) for x in value[1:-1].split(",") if x.strip()] if value.startswith("[") else _scalar(value) if value else None
    return out

def load_config(write_if_missing: bool = False) -> Dict[str, Any]:
    """Settings that are wrong are named and replaced by the default."""
    cfg, path = dict(DEFAULT_CONFIG), config_path()
    if not os.path.isfile(path):
        if write_if_missing:
            try:
                _write_config(cfg)
            except OSError as e:
                print_warn(f"Config not written: {e}")
        return cfg
    try:
        with open(path, "r", encoding="utf-8") as f:
            loaded = read_settings(f.read())
    except (OSError, ValueError) as e:
        print_warn(f"Config {path}: {e} — using defaults")
        return cfg
    for key, value in loaded.items():
        if key in ("version", "show_banner", "auto_log"):
            continue                            # written by earlier versions, without effect
        default = DEFAULT_CONFIG.get(key)
        if default is None:
            print_warn(f"Config: unknown setting {key}")
        elif isinstance(default, bool):
            good = isinstance(value, bool)
        elif isinstance(default, int):
            good = isinstance(value, int) and not isinstance(value, bool) and value > 0
        else:
            good = type(value) is type(default) and bool(value)
        if default is not None:
            if good:
                cfg[key] = value
            else:
                print_warn(f"Config: {key} cannot be {value!r}, using {default!r}")
    return cfg

def _write_config(cfg: Dict[str, Any]) -> None:
    with _open_private(config_path()) as f:
        for key, value in cfg.items():
            if key == "version":
                continue
            text = f"[{', '.join(value)}]" if isinstance(value, list) else str(value).lower() if isinstance(value, bool) else str(value)
            f.write(f"{key}: {text}\n")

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
    st = os.stat(path)
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(f"is a folder: {path}")
    if stat.S_ISBLK(st.st_mode):
        if os.geteuid() != 0 and not os.access(path, os.R_OK):
            raise PermissionError(f"raw device access needs root: {path}")
    elif not stat.S_ISREG(st.st_mode):
        raise ValueError(f"neither an image file nor a disk: {path}")
    else:
        real = os.path.realpath(path)
        if real not in _WARNED_PATHS and os.access(path, os.W_OK):
            _WARNED_PATHS.add(real)
            print_warn("Source is writable. ODisk only reads it. A write-blocked copy is safer.")
    return open(path, "rb")

def evidence_size(path: str) -> int:
    """Bytes of an image or a disk; the directory entry of a disk says 0."""
    if not stat.S_ISBLK(os.stat(path).st_mode):
        return os.path.getsize(path)
    with open(path, "rb") as f:
        return f.seek(0, os.SEEK_END)

def scan_limit(path: str) -> Tuple[int, int]:
    """(bytes to look at, size). Says so if that is not everything."""
    size, limit = evidence_size(path), CONFIG["max_scan_mb"] * 1024 * 1024
    if size > limit:
        print_warn(f"Only the first {CONFIG['max_scan_mb']} MB of {size / 1048576:,.0f} MB are looked at (max_scan_mb in {config_path()})")
    return min(size, limit), size

# ─── Privilege Check ─────────────────────────────────────────
def check_root():
    """Raw /dev nodes need root. Ordinary image files do not."""
    if os.geteuid() != 0:
        print_warn("Not root. Image files you can read will work. Raw /dev devices are refused.")
