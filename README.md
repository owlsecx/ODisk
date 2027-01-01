<h1 align="center">🦉 ODisk</h1>

<p align="center"><b>Advanced Low-Level Disk Forensic Suite</b><br/>
MBR/GPT · forensic hashing · hex · entropy · strings · signature carving · cloning · filesystem identity</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODisk/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — ODisk performs direct low-level disk access. It opens evidence read-only and never overwrites images, but a hardware write-blocker or a verified image is still the right way to work. Raw `/dev` devices require root; ordinary image files do not. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODisk is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODisk inspects disks and forensic images (`.dd` / `.img`) at the byte level
without mounting them. It enumerates physical drives, decodes MBR and GPT
partition tables (types, GUIDs, CRCs), computes multi-algorithm forensic hashes,
shows a colourised hex/ASCII view, measures per-block entropy, carves strings
and file signatures, clones a disk to a `.dd` image with a SHA-256 sidecar,
compares two devices sector-by-sector, builds a filesystem identity card from
on-disk superblocks, and writes structured JSON/TXT reports — all with an audit
log and private (0600) output files.

---

## 💭 Why I built this

First response to a disk should never touch it. I wanted one read-only toolkit
that answers the opening questions — what partitions, what filesystems, what
hashes, is anything encrypted, what files once lived here — straight off the
device or an image, no mounting, no writes, with an audit trail and reports I
can attach to a case. That's ODisk.

---

## ✨ Features

- **Disk enumeration** via `lsblk` with partitions, interface, model, RO state
- **MBR / GPT deep analysis** — partition types, GUIDs, header & array CRC32 checks
- **Forensic hashing** — MD5 / SHA1 / SHA256 / SHA512 / BLAKE2 with progress + report, and cross-device comparison
- **Hex sector viewer** (colourised) and **custom offset/size reads** (`.dd` / `.img`)
- **Disk cloning** to a `.dd` image with a SHA-256 sidecar (never overwrites). A bad sector costs only itself: it becomes zeros and is named; a copy that did not finish is marked `.incomplete`
- **Entropy analysis** per block with a heatmap (spots crypto/compression)
- **String extraction** (ASCII + UTF-16) and **file-signature scan** (35 kinds; only what continues like such a file counts, with its size)
- **Sector-by-sector comparison** of two devices/images
- **Filesystem identity card** from superblocks (ext2/3/4, NTFS, exFAT, FAT, btrfs, XFS, APFS, LUKS, swap) — no mount
- **Reports** (TXT + JSON + self-contained HTML page), an **audit log**, YAML config, and private 0600 output files, all in `~/.local/share/odisk` (`ODISK_HOME` for another place)

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODisk` from the
[v2.0.0 release](https://github.com/owlsecx/ODisk/releases/tag/v2.0.0):

```bash
chmod +x ODisk
./ODisk --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODisk.git
cd ODisk
python3 -m odisk --help        # run in place
pip install .                  # or install the `ODisk` command
```

---

## 🚀 Usage

```bash
ODisk                                   # interactive forensic menu
ODisk --version                         # print version and exit
ODisk --fsid disk.dd                    # filesystem identity card (prompts to accept)
ODisk --fsid disk.dd --offset 0x100000  # identity at a byte offset
ODisk --fsid disk.dd --accept           # skip the interactive warning (non-interactive)
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odisk/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODisk.desktop
odisk/
odisk/__init__.py
odisk/__main__.py
odisk/audit_log.py
odisk/banner.py
odisk/cli_menu.py
odisk/cloning.py
odisk/colour_design_system.py
odisk/device_select.py
odisk/disk_enum.py
odisk/entropy.py
odisk/entry_point.py
odisk/extent.py
odisk/filesystem_id.py
odisk/hashing.py
odisk/hex_viewer.py
odisk/htmlkit.py
odisk/interrupt.py
odisk/partition_analysis.py
odisk/progress.py
odisk/report_gen.py
odisk/reports.py
odisk/runtime.py
odisk/sector_compare.py
odisk/signature_scan.py
odisk/strings_extract.py
```

---

## 🔍 Transparency

ODisk is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODisk/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
