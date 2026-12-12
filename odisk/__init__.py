# ODisk — Advanced Low-Level Disk Forensic Suite
# Read-only inspection of disks and forensic images (.dd / .img)
# without mounting: physical disk enumeration, MBR/GPT deep analysis
# (types, GUIDs, CRC32), multi-algorithm forensic hashing and
# comparison, a colourised hex viewer, per-block entropy analysis,
# ASCII/UTF-16 string extraction, file-signature carving, disk
# cloning to .dd with a SHA-256 sidecar, sector comparison, a
# filesystem identity card from superblocks, structured JSON/TXT
# reports and an audit log. Standard library only (optional pyyaml /
# tqdm). Evidence is opened read-only; clones never overwrite.

__version__ = "1.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
