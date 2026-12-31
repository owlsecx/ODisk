from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict

from .colour_design_system import print_err, print_info, print_section, print_warn
from .disk_enum import _human_size
from .hashing import digests_of
from .partition_analysis import partition_record, record_text
from .reports import save_reports
from .runtime import audit, ensure_runtime, evidence_size
# MODULE 10 — Forensic Report Generation

def generate_report(device_path: str) -> bool:
    ensure_runtime()
    print_section(f"Forensic Metadata Report — {os.path.basename(device_path)}")
    try:
        size = evidence_size(device_path)
        st   = os.stat(device_path)
        rec  = partition_record(device_path)
        print_info("Computing SHA-256 (for report)...")
        sha  = digests_of(device_path, ["sha256"])["sha256"]
    except KeyboardInterrupt:
        print_warn("\nReport cancelled by operator.")
        return False
    except (OSError, ValueError) as e:
        print_err(f"No report: {e}")
        return False
    data: Dict[str, Any] = {
        "operator":    os.environ.get("SUDO_USER") or os.environ.get("USER", "unknown"),
        "hostname":    os.uname().nodename,
        "size_bytes":  size,
        "size_human":  _human_size(size),
        "sha256":      sha,
        "file": {
            "mode":  oct(st.st_mode), "inode": st.st_ino,
            **{name: datetime.fromtimestamp(value).isoformat() for name, value in (("mtime", st.st_mtime), ("atime", st.st_atime), ("ctime", st.st_ctime))},
        },
        "partitions": rec,
    }
    text  = "".join(f"{k:<12}: {v}\n" for k, v in data.items() if not isinstance(v, dict))
    text += "".join(f"file {k:<7}: {v}\n" for k, v in data["file"].items()) + "\n" + (rec.get("error", "") + "\n" if rec.get("error") else record_text(rec))
    audit(f"Report generated for {device_path}")
    return save_reports("report", device_path, data, text)
