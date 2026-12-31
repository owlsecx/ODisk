from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Dict, List

from .colour_design_system import print_err, print_ok
from .htmlkit import html_page, html_search, html_table
from .runtime import CONFIG, VERSION, _open_private, audit, free_base

def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)

def _tables(obj: Any) -> str:
    if isinstance(obj, dict):
        flat = [[k.replace("_", " "), _as_text(v)] for k, v in obj.items() if not isinstance(v, (dict, list)) or not v]
        body = html_table(["Name", "Value"], flat) if flat else ""
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                body += f"<h2>{''.join(c if c.isalnum() else ' ' for c in str(k)).capitalize()}</h2>" + _tables(v)
        return body
    if obj and all(isinstance(x, dict) for x in obj):
        heads: List[str] = list(dict.fromkeys(k for x in obj for k in x))
        return html_table([h.replace("_", " ") for h in heads], [[_as_text(x.get(h, "")) for h in heads] for x in obj], True)
    return html_table(["Value"], [[_as_text(x)] for x in obj], True)

def save_reports(kind: str, source: str, data: Dict[str, Any], text: str) -> bool:
    """TXT, JSON and a self-contained HTML page side by side."""
    data = {"tool": f"ODisk {VERSION}", "generated": datetime.now().isoformat(timespec="seconds"), "source": source, **data}
    page = html_page("ODisk", VERSION, "khaled.s.haddad · owlsec.org", kind.replace("_", " ").capitalize(), [("Source", source), ("Time", data["generated"].replace("T", " "))],
                     html_search("Filter all tables…") + _tables({k: v for k, v in data.items() if k not in ("tool", "generated", "source")}))
    base = free_base(CONFIG["report_dir"], f"{kind}_{os.path.basename(source)}")
    head = f"ODisk {VERSION} — {kind.replace('_', ' ')}\nSource   : {source}\nGenerated: {data['generated']}\n{'─' * 72}\n"
    try:
        for ext, body in ((".txt", head + text), (".json", json.dumps(data, indent=2, ensure_ascii=False, default=str)), (".html", page)):
            with _open_private(base + ext) as f:
                f.write(body)
    except OSError as e:
        print_err(f"Report not saved: {e}")
        return False
    print_ok(f"Report saved → {base}.txt / .json / .html")
    audit(f"Report saved: {base}")
    return True
