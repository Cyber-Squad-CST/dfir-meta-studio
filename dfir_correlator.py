#!/usr/bin/env python3
"""
DFIR Meta Studio - Single-File Correlator, Vault, Multi-Hash & Audit Suite.

Run:
  python3 dfir_correlator.py
  python3 dfir_correlator.py --auto-scan ./evidence --out-dir ./out
  python3 dfir_correlator.py --verify-folder ./evidence --out-dir ./out --csv
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

APP_VERSION = "v2.4"
REPO_HANDLE = "Cyber-Squad-CST"
TOOL_TAGLINE = "DFIR Correlator · Multi-Hash · CoC · Vault · IOCs"

BANNER = r"""
██████╗ ███████╗██╗██████╗     ██████╗ ██╗███████╗███████╗
██╔══██╗██╔════╝██║██╔══██╗    ██╔══██╗██║██╔════╝██╔════╝
██║  ██║█████╗  ██║██████╔╝    ██║  ██║██║█████╗  █████╗  
██║  ██║██╔══╝  ██║██╔══██╗    ██║  ██║██║██╔══╝  ██╔══╝  
██████╔╝██║     ██║██║  ██║    ██████╔╝██║██║     ██║     
╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝    ╚═════╝ ╚═╝╚═╝     ╚═╝     
"""

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
TEXT_EXTS = {
    ".txt", ".log", ".md", ".csv", ".ini", ".cfg", ".conf",
    ".yaml", ".yml", ".xml", ".html", ".py", ".sh",
}

GPS_PAIR_RE = re.compile(r"(-?\d{1,2}\.\d+)\s*[,;\s]\s*(-?\d{1,3}\.\d+)")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA512_RE = re.compile(r"\b[a-fA-F0-9]{128}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FILE_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+)+|[A-Za-z]:\\(?:[^\\\s\"']+\\)*[^\\\s\"']+")
SVG_EVENT_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
SVG_URL_RE = re.compile(r"(?:https?://|data:|xlink:href=|href=)", re.IGNORECASE)


class Palette:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    BG_BLUE = "\033[44m"


def _supports_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return True


def style(text: str, *codes: str, enabled: bool = True) -> str:
    if not enabled or not codes:
        return text
    return "".join(codes) + text + Palette.RESET


def badge(label: str, fg: str, enabled: bool = True) -> str:
    return style(f"[{label}]", Palette.BOLD, fg, enabled=enabled)


def section_header(title: str, fg: str = Palette.CYAN, color: bool = True) -> None:
    line = "-" * max(18, 56 - len(title))
    print(f"\n{style(f'== {title} {line}', Palette.BOLD, fg, enabled=color)}")


def print_meta_strip(color: bool = True) -> None:
    utc_now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    line1 = f" {APP_VERSION} | {REPO_HANDLE} | {utc_now} "
    line2 = f" {TOOL_TAGLINE} "
    print(style(line1, Palette.BOLD, Palette.WHITE, enabled=color))
    print(style(line2, Palette.DIM, Palette.CYAN, enabled=color))


def clear_screen(color: bool = True, show_banner: bool = True) -> None:
    cleared = False
    if os.name == "nt":
        try:
            subprocess.run(
                ["cmd", "/c", "cls"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            cleared = True
        except Exception:
            cleared = False
    else:
        try:
            sys.stdout.write("\x1b[0m\x1b[3J\x1b[2J\x1b[H")
            sys.stdout.flush()
            cleared = True
        except Exception:
            cleared = False
        clear_bin = shutil.which("clear")
        if clear_bin:
            try:
                subprocess.run(
                    [clear_bin],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                cleared = True
            except Exception:
                pass
    if not cleared:
        print("\n" * 45)
    if show_banner:
        print(style(BANNER.strip("\n"), Palette.BOLD, Palette.CYAN, enabled=color))
        print_meta_strip(color=color)


def pause(color: bool = True) -> None:
    try:
        input(style("\nPress Enter to clear & return to menu...", Palette.DIM, Palette.WHITE, enabled=color))
    except (EOFError, KeyboardInterrupt):
        pass


def _clean_path(raw: str) -> Path:
    cleaned = raw.strip().strip('"').strip("'")
    return Path(os.path.expandvars(cleaned)).expanduser()


def _safe_stem(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "report"


def _iter_files_safe(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    found: list[Path] = []
    seen_dirs: set[tuple[int, int]] = set()

    def _walk(current: Path) -> None:
        try:
            st = current.stat()
            dir_id = (st.st_dev, st.st_ino)
            if dir_id in seen_dirs:
                return
            seen_dirs.add(dir_id)
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if entry.name.startswith(".") or entry.name in SKIP_DIRS:
                continue
            if entry.is_symlink():
                continue
            if entry.is_dir():
                _walk(entry)
            elif entry.is_file():
                found.append(entry)

    _walk(target)
    return found


def _parse_timestamp(value: Any) -> tuple[str, float] | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        iso = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        return iso, ts
    if isinstance(value, str):
        s = value.strip()
        try:
            return _parse_timestamp(float(s))
        except ValueError:
            pass
        norm = s[:-1] + "+00:00" if s.endswith("Z") else s
        try:
            parsed = dt.datetime.fromisoformat(norm)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc).isoformat(), parsed.timestamp()
        except ValueError:
            return s, float("inf")
    return None


def _fingerprint_dict(obj: dict[str, Any]) -> str:
    canonical = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_file_hashes(filepath: Path) -> dict[str, Any]:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    h_sha512 = hashlib.sha512()
    total = 0

    with filepath.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
            h_sha512.update(chunk)
            total += len(chunk)

    return {
        "size": total,
        "md5": h_md5.hexdigest(),
        "sha1": h_sha1.hexdigest(),
        "sha256": h_sha256.hexdigest(),
        "sha512": h_sha512.hexdigest(),
    }


def compute_file_sha256(filepath: Path) -> tuple[str, int]:
    info = compute_file_hashes(filepath)
    return info["sha256"], info["size"]


def write_coc_checksum(target: Path) -> Path:
    info = compute_file_hashes(target)
    coc_path = Path(f"{target}.sha256")
    coc_path.write_text(f"{info['sha256']}  {target.name}  ({info['size']} bytes)\n", encoding="utf-8")

    bundle_path = Path(f"{target}.hashes.txt")
    bundle_path.write_text(
        "\n".join(
            [
                f"FILE   : {target.name}",
                f"SIZE   : {info['size']} bytes",
                f"MD5    : {info['md5']}",
                f"SHA1   : {info['sha1']}",
                f"SHA256 : {info['sha256']}",
                f"SHA512 : {info['sha512']}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return coc_path


def parse_sidecar_hashes(sidecar: Path) -> dict[str, str]:
    text = sidecar.read_text(encoding="utf-8", errors="ignore")
    found: dict[str, str] = {}

    for line in text.splitlines():
        labeled = re.match(
            r"^\s*(MD5|SHA1|SHA-1|SHA256|SHA-256|SHA512|SHA-512)\s*:\s*([a-fA-F0-9]+)\s*$",
            line,
            re.IGNORECASE,
        )
        if labeled:
            algo = labeled.group(1).lower().replace("-", "")
            found[algo] = labeled.group(2).lower()

    ext = sidecar.suffix.lower()
    if ext in {".md5", ".sha1", ".sha256", ".sha512"} and ext[1:] not in found:
        m = re.search(r"\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{128})\b", text)
        if m:
            found[ext[1:]] = m.group(1).lower()

    if not found:
        for algo, regex in (
            ("sha512", SHA512_RE),
            ("sha256", SHA256_RE),
            ("sha1", SHA1_RE),
            ("md5", MD5_RE),
        ):
            m = regex.search(text)
            if m:
                found[algo] = m.group(0).lower()
                break

    return found


def resolve_sidecar_path(target: Path, explicit_sidecar: str = "") -> Path:
    if explicit_sidecar.strip():
        return _clean_path(explicit_sidecar)
    candidates = [
        Path(f"{target}.hashes.txt"),
        Path(f"{target}.sha256"),
        Path(f"{target}.sha512"),
        Path(f"{target}.sha1"),
        Path(f"{target}.md5"),
    ]
    for cand in candidates:
        if cand.exists() and cand.is_file():
            return cand
    raise FileNotFoundError(f"No sidecar found for {target}")


def verify_file_against_sidecar(target: Path, explicit_sidecar: str = "") -> dict[str, Any]:
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"Not found: {target}")
    sidecar = resolve_sidecar_path(target, explicit_sidecar)
    expected = parse_sidecar_hashes(sidecar)
    if not expected:
        raise ValueError(f"No valid digests in sidecar: {sidecar}")

    actual = compute_file_hashes(target)
    checks = {algo: (actual.get(algo) == exp_digest) for algo, exp_digest in expected.items()}
    return {
        "file": str(target),
        "sidecar": str(sidecar),
        "passed": all(checks.values()),
        "checks": checks,
        "expected": expected,
    }


def _resolve_sidecar_target(sidecar: Path) -> Path:
    name = sidecar.name
    for suffix in (".hashes.txt", ".sha256", ".sha512", ".sha1", ".md5"):
        if name.lower().endswith(suffix):
            return sidecar.parent / name[: -len(suffix)]
    return sidecar.with_suffix("")


def _sidecar_priority(sidecar: Path) -> int:
    name = sidecar.name.lower()
    if name.endswith(".hashes.txt"):
        return 0
    if name.endswith(".sha512"):
        return 1
    if name.endswith(".sha256"):
        return 2
    if name.endswith(".sha1"):
        return 3
    if name.endswith(".md5"):
        return 4
    return 9


def export_verify_audit_csv(report: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["generated_at_utc", "folder", "file", "sidecar", "status", "checks", "error"]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in report.get("results", []):
            checks = r.get("checks")
            checks_str = (
                ";".join(f"{k.upper()}={'OK' if ok else 'FAIL'}" for k, ok in checks.items())
                if isinstance(checks, dict)
                else ""
            )
            writer.writerow(
                {
                    "generated_at_utc": report.get("generated_at_utc", ""),
                    "folder": report.get("folder", ""),
                    "file": r.get("file", ""),
                    "sidecar": r.get("sidecar", ""),
                    "status": r.get("status", ""),
                    "checks": checks_str,
                    "error": r.get("error", ""),
                }
            )
    return out_path


def verify_folder_sidecars(
    folder: Path,
    out_dir: Path | None = None,
    export_csv: bool = False,
) -> dict[str, Any]:
    if not folder.exists() or not folder.is_dir():
        raise NotADirectoryError(f"Folder not found: {folder}")

    raw_sidecars = [
        p
        for p in _iter_files_safe(folder)
        if p.name.lower().endswith((".hashes.txt", ".sha256", ".sha512", ".sha1", ".md5"))
    ]

    chosen_by_target: dict[Path, Path] = {}
    for sc in raw_sidecars:
        target = _resolve_sidecar_target(sc)
        prev = chosen_by_target.get(target)
        if prev is None or _sidecar_priority(sc) < _sidecar_priority(prev):
            chosen_by_target[target] = sc

    results: list[dict[str, Any]] = []
    passed_count = failed_count = 0

    for target in sorted(chosen_by_target.keys(), key=lambda p: str(p).lower()):
        sc = chosen_by_target[target]
        try:
            res = verify_file_against_sidecar(target, str(sc))
            status = "pass" if res["passed"] else "fail"
            entry = {"sidecar": str(sc), "file": str(target), "status": status, "checks": res["checks"]}
            if res["passed"]:
                passed_count += 1
            else:
                failed_count += 1
        except Exception as exc:
            entry = {"sidecar": str(sc), "file": str(target), "status": "error", "error": str(exc)}
            failed_count += 1
        results.append(entry)

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report: dict[str, Any] = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "folder": str(folder),
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "results": results,
    }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"batch_verify_{_safe_stem(folder.name)}_{stamp}.json"
        out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        report["report_file"] = str(out_file)
        if export_csv:
            csv_file = out_dir / f"batch_verify_{_safe_stem(folder.name)}_{stamp}.csv"
            export_verify_audit_csv(report, csv_file)
            report["csv_file"] = str(csv_file)

    return report


def load_json_report(filepath: Path) -> dict[str, Any]:
    if not filepath.exists():
        raise FileNotFoundError(f"Not found: {filepath}")
    if not filepath.is_file():
        raise IsADirectoryError(f"Directory given: {filepath}")
    with filepath.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return {"artifacts": data}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid JSON root: {filepath}")
    return data


@dataclass
class Artifact:
    key: str
    path: str
    sha256: str | None = None
    size: int | None = None
    eof_payload: Any = None
    gps: Any = None
    timestamps: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class TimelineEvent:
    timestamp: str
    epoch: float
    source: str
    kind: str
    artifact: str
    detail: str


def _extract_items(report: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ("artifacts", "files", "items", "entries", "records", "results"):
        val = report.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        if isinstance(val, dict):
            return [{"path": v.get("path") or v.get("file") or k, **v} for k, v in val.items() if isinstance(v, dict)]
    if any(k in report for k in ("sha256", "path", "file", "metadata")):
        return [report]
    return []


def normalize_artifacts(report: dict[str, Any], label: str) -> dict[str, Artifact]:
    items = _extract_items(report)
    report_ts = report.get("generated_at") or report.get("timestamp") or report.get("scan_time")
    artifacts: dict[str, Artifact] = {}

    for idx, item in enumerate(items):
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        path = str(
            item.get("path")
            or item.get("file")
            or item.get("filename")
            or meta.get("path")
            or f"{label}_{idx}"
        )
        sha = item.get("sha256") or item.get("hash") or item.get("sha256_hash") or meta.get("sha256")
        size = item.get("size") if item.get("size") is not None else item.get("file_size")
        try:
            size_int = int(size) if size is not None else None
        except (TypeError, ValueError):
            size_int = None

        eof_payload = item.get("eof_payload") if "eof_payload" in item else item.get("eof") or meta.get("eof_payload")
        gps = item.get("gps") or item.get("location") or meta.get("gps")

        timestamps: dict[str, str] = {}
        for field_name in ("mtime", "ctime", "atime", "created_at", "modified_at", "timestamp"):
            val = item.get(field_name) or meta.get(field_name)
            parsed = _parse_timestamp(val)
            if parsed:
                timestamps[field_name] = parsed[0]
        if not timestamps and report_ts:
            parsed = _parse_timestamp(report_ts)
            if parsed:
                timestamps["report_time"] = parsed[0]

        sha_str = str(sha).lower() if sha else _fingerprint_dict(item)
        key = os.path.normpath(path)
        artifacts[key] = Artifact(
            key=key,
            path=path,
            sha256=sha_str,
            size=size_int,
            eof_payload=eof_payload,
            gps=gps,
            timestamps=timestamps,
            raw=item,
        )
    return artifacts


def scan_single_report(report: dict[str, Any], report_name: str, source_path: str) -> dict[str, Any]:
    amap = normalize_artifacts(report, report_name)
    eof_items, gps_items, events = [], [], []

    for art in amap.values():
        if art.eof_payload:
            eof_items.append({"path": art.path, "size": art.size, "eof_payload": art.eof_payload})
        if art.gps:
            gps_items.append({"path": art.path, "gps": art.gps})
        for ts_label, ts_raw in art.timestamps.items():
            parsed = _parse_timestamp(ts_raw)
            if not parsed:
                continue
            iso, epoch = parsed
            detail = f"SCAN ({ts_label})"
            if art.eof_payload:
                detail += " [EOF]"
            if art.gps:
                detail += f" [GPS:{art.gps}]"
            events.append(TimelineEvent(iso, epoch, report_name, ts_label, art.path, detail))

    events.sort(key=lambda e: (e.epoch, e.timestamp, e.artifact))
    return {
        "mode": "scan",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "report_name": report_name,
        "source_path": source_path,
        "top_keys": list(report.keys()),
        "summary": {
            "artifact_count": len(amap),
            "eof_anomalies": len(eof_items),
            "gps_records": len(gps_items),
            "timeline_events": len(events),
        },
        "eof_items": eof_items,
        "gps_items": gps_items,
        "timeline": [e.__dict__ for e in events],
    }


def inspect_svg_file(filepath: Path) -> dict[str, Any]:
    raw = filepath.read_text(encoding="utf-8", errors="replace")
    root_tag = "unknown"
    try:
        root = ET.fromstring(raw)
        root_tag = root.tag.split("}")[-1]
        tag_count = sum(1 for _ in root.iter())
    except ET.ParseError:
        tag_count = len(re.findall(r"<[a-zA-Z0-9:_-]+", raw))

    has_script = bool(re.search(r"<\s*script\b", raw, re.IGNORECASE))
    event_handlers = sorted(set(m.group(0).rstrip("=").strip().lower() for m in SVG_EVENT_RE.finditer(raw)))
    has_external_refs = bool(SVG_URL_RE.search(raw))
    return {
        "type": "svg",
        "root": root_tag,
        "elements": tag_count,
        "has_script": has_script,
        "event_handlers": event_handlers,
        "external_refs": has_external_refs,
    }


def inspect_text_or_any_file(filepath: Path) -> dict[str, Any]:
    hinfo = compute_file_hashes(filepath)
    raw_bytes = filepath.read_bytes()
    text = raw_bytes.decode("utf-8", errors="ignore")
    strings_blob = " ".join(re.findall(r"[ -~]{4,}", raw_bytes.decode("latin-1", errors="ignore")))
    corpus = f"{text}\n{strings_blob}"

    hashes = {
        "md5": sorted(set(m.group(0).lower() for m in MD5_RE.finditer(corpus)))[:100],
        "sha1": sorted(set(m.group(0).lower() for m in SHA1_RE.finditer(corpus)))[:100],
        "sha256": sorted(set(m.group(0).lower() for m in SHA256_RE.finditer(corpus)))[:100],
        "sha512": sorted(set(m.group(0).lower() for m in SHA512_RE.finditer(corpus)))[:100],
    }
    return {
        "file": str(filepath),
        "size": hinfo["size"],
        "hashes_file": hinfo,
        "lines": text.count("\n") + (1 if text else 0),
        "hashes": hashes,
        "ips": sorted(set(m.group(0) for m in IPV4_RE.finditer(corpus)))[:100],
        "urls": sorted(set(m.group(0) for m in URL_RE.finditer(corpus)))[:100],
        "emails": sorted(set(m.group(0) for m in EMAIL_RE.finditer(corpus)))[:100],
        "gps": sorted(set(f"{m.group(1)}, {m.group(2)}" for m in GPS_PAIR_RE.finditer(corpus)))[:100],
        "paths": sorted(set(m.group(0) for m in FILE_PATH_RE.finditer(text)))[:100],
    }


def print_extracted_details(info: dict[str, Any], color: bool = True, limit: int = 25) -> None:
    section_header(f"DETAILS: {Path(str(info.get('file', ''))).name}", Palette.BLUE, color)
    print(f"  Path   : {info.get('file')} ({info.get('size', 0)} bytes, {info.get('lines', 0)} lines)")
    hf = info.get("hashes_file") or {}
    if hf:
        print(f"  MD5    : {hf.get('md5', '')}")
        print(f"  SHA1   : {hf.get('sha1', '')}")
        print(f"  SHA256 : {hf.get('sha256', '')}")
        print(f"  SHA512 : {hf.get('sha512', '')}")

    sections = [
        ("URLS", info.get("urls", []), Palette.CYAN),
        ("IPS", info.get("ips", []), Palette.GREEN),
        ("EMAILS", info.get("emails", []), Palette.YELLOW),
        ("GPS", info.get("gps", []), Palette.MAGENTA),
        ("PATHS", info.get("paths", []), Palette.BLUE),
    ]
    for label, items, fg in sections:
        if items:
            print(f"\n  {badge(label, fg, color)} ({len(items)})")
            for idx, item in enumerate(items[:limit], 1):
                extra = ""
                if label == "GPS":
                    m = GPS_PAIR_RE.search(str(item))
                    if m:
                        extra = f"  ->  https://maps.google.com/?q={m.group(1)},{m.group(2)}"
                print(f"    {idx:>2}. {item}{extra}")
            if len(items) > limit:
                print(f"    ... +{len(items) - limit} more")

    h_groups = info.get("hashes") or {}
    for algo in ("md5", "sha1", "sha256", "sha512"):
        vals = h_groups.get(algo) or []
        if vals:
            print(f"\n  {badge('IOC-' + algo.upper(), Palette.DIM, color)} ({len(vals)})")
            for idx, v in enumerate(vals[:limit], 1):
                print(f"    {idx:>2}. {v}")


def auto_inspect_path(raw_path: str, out_dir: Path, color: bool = True) -> dict[str, Any]:
    target = _clean_path(raw_path)
    if not target.exists():
        raise FileNotFoundError(f"Not found: {target}")

    files = _iter_files_safe(target)
    entries: list[dict[str, Any]] = []
    json_count = svg_count = text_count = other_count = 0

    for fp in files:
        ext = fp.suffix.lower()
        hinfo = compute_file_hashes(fp)
        row: dict[str, Any] = {
            "file": str(fp),
            "ext": ext or "(none)",
            "size": hinfo["size"],
            "sha256": hinfo["sha256"],
        }

        if ext == ".json":
            json_count += 1
            try:
                data = load_json_report(fp)
                scan = scan_single_report(data, fp.name, str(fp))
                row["status"] = "ok"
                row["summary"] = scan["summary"]
                row["eof_items"] = scan["eof_items"]
                row["gps_items"] = scan["gps_items"]
            except Exception as exc:
                row["status"] = "invalid_json"
                row["error"] = str(exc)
        elif ext == ".svg":
            svg_count += 1
            row["status"] = "ok"
            row["svg"] = inspect_svg_file(fp)
        elif ext in TEXT_EXTS:
            text_count += 1
            ext_info = inspect_text_or_any_file(fp)
            row["status"] = "ok"
            row["details"] = ext_info
            row["extracted"] = {
                "md5": len(ext_info["hashes"]["md5"]),
                "sha1": len(ext_info["hashes"]["sha1"]),
                "sha256": len(ext_info["hashes"]["sha256"]),
                "sha512": len(ext_info["hashes"]["sha512"]),
                "ips": len(ext_info["ips"]),
                "urls": len(ext_info["urls"]),
                "emails": len(ext_info["emails"]),
                "gps": len(ext_info["gps"]),
            }
        else:
            other_count += 1
            row["status"] = "file"
        entries.append(row)

    section_header("AUTO SCAN SUMMARY", Palette.CYAN, color)
    print(
        f"  total={len(entries)} | json={style(str(json_count), Palette.GREEN, enabled=color)} | "
        f"svg={style(str(svg_count), Palette.MAGENTA, enabled=color)} | "
        f"txt={style(str(text_count), Palette.YELLOW, enabled=color)} | other={other_count}"
    )

    for row in entries[:60]:
        name = Path(row["file"]).name
        ext = row["ext"]
        if ext == ".json" and row.get("status") == "ok":
            s = row["summary"]
            print(
                f"\n  {style(f'{ext:<6}', Palette.BOLD, Palette.GREEN, enabled=color)} {name} "
                f"(art={s['artifact_count']}, EOF={s['eof_anomalies']}, GPS={s['gps_records']})"
            )
            for e in row.get("eof_items", [])[:10]:
                print(f"    [EOF] {e.get('path')} -> {e.get('eof_payload')}")
            for g in row.get("gps_items", [])[:10]:
                print(f"    [GPS] {g.get('path')} -> {g.get('gps')}")
        elif ext == ".json":
            print(f"\n  {style(f'{ext:<6}', Palette.BOLD, Palette.RED, enabled=color)} {name} -> invalid_json ({row.get('error', '')})")
        elif ext == ".svg":
            sv = row["svg"]
            flags = []
            if sv["has_script"]:
                flags.append("SCRIPT")
            if sv["event_handlers"]:
                flags.append("EVT:" + ",".join(sv["event_handlers"]))
            if sv["external_refs"]:
                flags.append("REF")
            info = f"root={sv['root']} nodes={sv['elements']}" + (" | " + " ".join(flags) if flags else "")
            print(f"\n  {style(f'{ext:<6}', Palette.BOLD, Palette.MAGENTA, enabled=color)} {name} -> {info}")
        elif "details" in row:
            ex = row["extracted"]
            print(
                f"\n  {style(f'{ext:<6}', Palette.BOLD, Palette.YELLOW, enabled=color)} {name} "
                f"(h={ex['md5']}/{ex['sha1']}/{ex['sha256']}/{ex['sha512']}, "
                f"ip={ex['ips']}, url={ex['urls']}, mail={ex['emails']}, gps={ex['gps']})"
            )
            print_extracted_details(row["details"], color=color, limit=15)
        else:
            print(f"\n  {style(f'{ext:<6}', Palette.BOLD, Palette.DIM, enabled=color)} {name} ({row['size']}B, sha={row['sha256'][:16]})")

    report = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "target": str(target),
        "counts": {"total": len(entries), "json": json_count, "svg": svg_count, "text": text_count, "other": other_count},
        "files": entries,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_file = out_dir / f"auto_scan_{_safe_stem(target.stem)}_{stamp}.json"
    out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n{badge('SAVED', Palette.GREEN, color)} {out_file}")
    return report


def correlate_reports(base_report: dict[str, Any], target_report: dict[str, Any], base_name: str, target_name: str) -> dict[str, Any]:
    base_map = normalize_artifacts(base_report, base_name)
    target_map = normalize_artifacts(target_report, target_name)
    base_keys, target_keys = set(base_map.keys()), set(target_map.keys())
    added_keys = sorted(target_keys - base_keys)
    removed_keys = sorted(base_keys - target_keys)
    common_keys = sorted(base_keys & target_keys)

    modified, suspects = [], []
    unchanged_count = 0
    base_hashes = {a.sha256: a.path for a in base_map.values() if a.sha256}
    hash_reused = [
        {"sha256": a.sha256, "base_path": base_hashes[a.sha256], "target_path": a.path}
        for a in target_map.values()
        if a.sha256 and a.sha256 in base_hashes and base_hashes[a.sha256] != a.path
    ]

    for k in common_keys:
        b, t = base_map[k], target_map[k]
        eof_changed = json.dumps(b.eof_payload, sort_keys=True, default=str) != json.dumps(t.eof_payload, sort_keys=True, default=str)
        gps_changed = json.dumps(b.gps, sort_keys=True, default=str) != json.dumps(t.gps, sort_keys=True, default=str)
        hash_changed = b.sha256 != t.sha256
        size_changed = b.size != t.size
        b_mtime = b.timestamps.get("mtime") or b.timestamps.get("modified_at")
        t_mtime = t.timestamps.get("mtime") or t.timestamps.get("modified_at")
        timestomp_suspect = bool(hash_changed and b_mtime and t_mtime and b_mtime == t_mtime)
        if hash_changed or size_changed or eof_changed or gps_changed:
            entry = {
                "path": t.path,
                "base_sha256": b.sha256,
                "target_sha256": t.sha256,
                "base_size": b.size,
                "target_size": t.size,
                "size_delta": (t.size - b.size) if (b.size is not None and t.size is not None) else None,
                "eof_changed": eof_changed,
                "gps_changed": gps_changed,
                "timestomp_suspect": timestomp_suspect,
            }
            modified.append(entry)
            if timestomp_suspect or (eof_changed and t.eof_payload):
                suspects.append(entry)
        else:
            unchanged_count += 1

    added = [{"path": target_map[k].path, "sha256": target_map[k].sha256, "size": target_map[k].size} for k in added_keys]
    removed = [{"path": base_map[k].path, "sha256": base_map[k].sha256, "size": base_map[k].size} for k in removed_keys]
    events: list[TimelineEvent] = []
    for label, prefix, amap in ((base_name, "BASE", base_map), (target_name, "TARGET", target_map)):
        for art in amap.values():
            for ts_label, ts_raw in art.timestamps.items():
                parsed = _parse_timestamp(ts_raw)
                if parsed:
                    iso, epoch = parsed
                    events.append(TimelineEvent(iso, epoch, label, ts_label, art.path, f"{prefix} ({ts_label})"))
    events.sort(key=lambda e: (e.epoch, e.timestamp, e.artifact))
    return {
        "mode": "diff",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "base_report": base_name,
        "target_report": target_name,
        "summary": {
            "base_count": len(base_map),
            "target_count": len(target_map),
            "added": len(added),
            "removed": len(removed),
            "modified": len(modified),
            "unchanged": unchanged_count,
            "suspect_count": len(suspects),
            "hash_reused_count": len(hash_reused),
            "eof_anomalies_in_target": sum(1 for a in target_map.values() if a.eof_payload),
            "timeline_events": len(events),
        },
        "diff": {"added": added, "removed": removed, "modified": modified, "suspects": suspects, "hash_reused": hash_reused},
        "timeline": [e.__dict__ for e in events],
    }


def _md_cell(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\n", " ")


def render_scan_txt(result: dict[str, Any]) -> str:
    s = result["summary"]
    return f"SCAN: {result['report_name']} | artifacts={s['artifact_count']} EOF={s['eof_anomalies']} GPS={s['gps_records']}\n"


def render_scan_md(result: dict[str, Any]) -> str:
    s = result["summary"]
    return f"# Scan: `{result['report_name']}`\n\n- Artifacts: `{s['artifact_count']}` | EOF: `{s['eof_anomalies']}` | GPS: `{s['gps_records']}`\n"


def render_diff_txt(result: dict[str, Any]) -> str:
    s = result["summary"]
    return f"DIFF: {result['base_report']} vs {result['target_report']} | +{s['added']} -{s['removed']} ~{s['modified']} !{s['suspect_count']}\n"


def render_diff_md(result: dict[str, Any]) -> str:
    s = result["summary"]
    return f"# Diff: `{result['base_report']}` vs `{result['target_report']}`\n\n+{s['added']} / -{s['removed']} / ~{s['modified']} / !{s['suspect_count']}\n"


def render_global_search_md(source_name: str, payload: dict[str, Any]) -> str:
    matches = payload.get("matches", [])
    md = [
        f"# Search: `{_md_cell(source_name)}`",
        "",
        f"- UTC: `{_md_cell(payload.get('generated_at_utc', 'N/A'))}`",
        f"- KW: `{_md_cell(payload.get('keyword') or '(empty)')}`",
        f"- EOF Only: `{bool(payload.get('eof_only', False))}`",
        f"- Total: `{payload.get('total_matches', len(matches))}`",
        "",
        "| # | Report | Artifact | SHA-256 | Size | GPS | EOF |",
        "| :---: | :--- | :--- | :--- | :---: | :--- | :---: |",
    ]
    if not matches:
        md.append("| - | none | - | - | - | - | - |")
    for i, m in enumerate(matches, 1):
        md.append(
            f"| {i} | `{_md_cell(Path(str(m.get('report_file', 'N/A'))).name)}` | "
            f"`{_md_cell(m.get('path', 'N/A'))}` | `{_md_cell((m.get('sha256') or '')[:16])}` | "
            f"`{_md_cell(m.get('size'))}` | `{_md_cell(m.get('gps') or '-')}` | {'YES' if m.get('has_eof') else 'NO'} |"
        )
    eof_details = [m for m in matches if m.get("has_eof")]
    if eof_details:
        md.extend(["", "## EOF Payloads"])
        for m in eof_details:
            md.append(f"- `{_md_cell(m.get('path'))}`: `{_md_cell(m.get('eof_payload'))}`")
    return "\n".join(md) + "\n"


def write_outputs(result: dict[str, Any], out_dir: Path, stem: str, fmt: str, color: bool = True) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = _safe_stem(stem)
    is_scan = result.get("mode") == "scan"
    if fmt in ("json", "all"):
        p = out_dir / f"{safe}.json"
        p.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"{badge('SAVED', Palette.GREEN, color)} {p}")
    if fmt in ("txt", "all"):
        p = out_dir / f"{safe}.txt"
        p.write_text(render_scan_txt(result) if is_scan else render_diff_txt(result), encoding="utf-8")
        print(f"{badge('SAVED', Palette.GREEN, color)} {p}")
    if fmt in ("md", "all"):
        p = out_dir / f"{safe}.md"
        p.write_text(render_scan_md(result) if is_scan else render_diff_md(result), encoding="utf-8")
        print(f"{badge('SAVED', Palette.GREEN, color)} {p}")


def run_diff(base_raw: str, target_raw: str, out_dir: Path, fmt: str, color: bool = True) -> None:
    b_path, t_path = _clean_path(base_raw), _clean_path(target_raw)
    result = correlate_reports(load_json_report(b_path), load_json_report(t_path), b_path.name, t_path.name)
    write_outputs(result, out_dir, f"diff_{b_path.stem}_vs_{t_path.stem}", fmt, color=color)
    s = result["summary"]
    section_header("DIFF SUMMARY", Palette.BLUE, color)
    print(f"  Added: +{s['added']} | Removed: -{s['removed']} | Modified: ~{s['modified']} | Suspects: !{s['suspect_count']}")
    for m in result["diff"]["modified"][:20]:
        print(f"    ~ {m['path']} (delta={m['size_delta']}B, ts={m['timestomp_suspect']}, eof={m['eof_changed']})")


def run_batch_folder_scan(folder_raw: str, out_dir: Path, fmt: str, color: bool = True) -> None:
    folder = _clean_path(folder_raw)
    if not folder.exists() or not folder.is_dir():
        raise NotADirectoryError(f"Folder not found: {folder}")
    files = [jf for jf in _iter_files_safe(folder) if jf.suffix.lower() == ".json"]
    rows = []
    section_header("BATCH JSON SCAN", Palette.MAGENTA, color)
    for jf in files:
        try:
            data = load_json_report(jf)
            res = scan_single_report(data, jf.name, str(jf))
            write_outputs(res, out_dir, f"batch_{jf.stem}", fmt, color=color)
            s = res["summary"]
            print(f"  [OK] {jf.name} -> art={s['artifact_count']} EOF={s['eof_anomalies']} GPS={s['gps_records']}")
            rows.append({"file": str(jf), "status": "ok", **s})
        except Exception as exc:
            print(f"  [ERR] {jf.name} -> {exc}")
            rows.append({"file": str(jf), "status": "err", "error": str(exc)})
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_p = out_dir / f"batch_{stamp}.json"
    out_p.write_text(json.dumps({"folder": str(folder), "results": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{badge('BATCH', Palette.MAGENTA, color)} {len(rows)} -> {out_p}")


def discover_internal_jsons(root: Path, out_dir: Path) -> list[Path]:
    out_resolved = out_dir.resolve()
    found = []
    for p in _iter_files_safe(root):
        if p.suffix.lower() != ".json":
            continue
        try:
            if p.resolve().is_relative_to(out_resolved):
                continue
        except Exception:
            pass
        found.append(p)
    return found


def search_artifacts_in_report(data: dict[str, Any], label: str, keyword: str) -> list[dict[str, Any]]:
    needle = keyword.strip().lower()
    if not needle:
        return []
    hits = []
    for art in normalize_artifacts(data, label).values():
        gps_str = json.dumps(art.gps, ensure_ascii=False, default=str).lower() if art.gps else ""
        if needle in (art.sha256 or "").lower() or needle in gps_str or needle in art.path.lower():
            hits.append(
                {
                    "path": art.path,
                    "sha256": art.sha256,
                    "size": art.size,
                    "gps": art.gps,
                    "has_eof": bool(art.eof_payload),
                    "eof_payload": art.eof_payload,
                }
            )
    return hits


def search_all_internal_jsons(files: list[Path], keyword: str, eof_only: bool = False) -> list[dict[str, Any]]:
    needle = keyword.strip().lower()
    if not needle and not eof_only:
        return []
    hits = []
    for fpath in files:
        try:
            data = load_json_report(fpath)
        except Exception:
            continue
        for art in normalize_artifacts(data, fpath.name).values():
            has_eof = bool(art.eof_payload)
            if eof_only and not has_eof:
                continue
            gps_str = json.dumps(art.gps, ensure_ascii=False, default=str).lower() if art.gps else ""
            if needle and not (needle in (art.sha256 or "").lower() or needle in gps_str or needle in art.path.lower()):
                continue
            hits.append(
                {
                    "report_file": str(fpath),
                    "path": art.path,
                    "sha256": art.sha256,
                    "size": art.size,
                    "gps": art.gps,
                    "has_eof": has_eof,
                    "eof_payload": art.eof_payload,
                }
            )
    return hits


def bulk_ioc_lookup(files: list[Path], iocs: list[str]) -> list[dict[str, Any]]:
    cleaned = [x.strip().lower() for x in iocs if x.strip()]
    if not cleaned:
        return []
    hits = []
    for fpath in files:
        try:
            data = load_json_report(fpath)
        except Exception:
            continue
        for art in normalize_artifacts(data, fpath.name).values():
            hay = " ".join(
                [
                    (art.sha256 or "").lower(),
                    art.path.lower(),
                    json.dumps(art.gps, ensure_ascii=False, default=str).lower() if art.gps else "",
                ]
            )
            matched = [ioc for ioc in cleaned if ioc in hay]
            if matched:
                hits.append({"matched_iocs": matched, "report_file": str(fpath), "path": art.path, "sha256": art.sha256})
    return hits


def export_timeline_csv(result: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["timestamp", "epoch", "source", "kind", "artifact", "detail"])
        writer.writeheader()
        for r in result.get("timeline", []):
            writer.writerow({k: r.get(k, "") for k in writer.fieldnames})


def list_saved_global_searches(out_dir: Path) -> list[dict[str, Any]]:
    if not out_dir.exists():
        return []
    entries = []
    for p in sorted(out_dir.glob("global_search_*.json"), reverse=True):
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
            entries.append(
                {
                    "file": p.name,
                    "generated_at_utc": payload.get("generated_at_utc", "N/A"),
                    "keyword": payload.get("keyword") or "(empty)",
                    "eof_only": bool(payload.get("eof_only", False)),
                    "total_matches": payload.get("total_matches", len(payload.get("matches", []))),
                }
            )
        except Exception as exc:
            entries.append({"file": p.name, "error": str(exc)})
    return entries


def index_reports_to_sqlite(files: list[Path], db_path: Path) -> int:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_file TEXT,
                path TEXT,
                sha256 TEXT,
                size INTEGER,
                has_eof INTEGER,
                gps TEXT
            )
            """
        )
        conn.execute("DELETE FROM artifacts")
        count = 0
        for fpath in files:
            try:
                data = load_json_report(fpath)
            except Exception:
                continue
            for art in normalize_artifacts(data, fpath.name).values():
                gps_text = json.dumps(art.gps, ensure_ascii=False, default=str) if art.gps else ""
                conn.execute(
                    "INSERT INTO artifacts (report_file, path, sha256, size, has_eof, gps) VALUES (?, ?, ?, ?, ?, ?)",
                    (str(fpath), art.path, art.sha256, art.size, int(bool(art.eof_payload)), gps_text),
                )
                count += 1
        conn.commit()
        return count
    finally:
        conn.close()


def query_sqlite_vault(db_path: Path, keyword: str, eof_only: bool = False) -> list[tuple[Any, ...]]:
    if not db_path.exists():
        return []
    conn = sqlite3.connect(str(db_path))
    try:
        like = f"%{keyword.strip().lower()}%"
        if eof_only:
            return conn.execute(
                "SELECT report_file, path, sha256, size, gps FROM artifacts WHERE has_eof = 1 AND (LOWER(path) LIKE ? OR LOWER(sha256) LIKE ? OR LOWER(gps) LIKE ?)",
                (like, like, like),
            ).fetchall()
        return conn.execute(
            "SELECT report_file, path, sha256, size, gps FROM artifacts WHERE LOWER(path) LIKE ? OR LOWER(sha256) LIKE ? OR LOWER(gps) LIKE ?",
            (like, like, like),
        ).fetchall()
    finally:
        conn.close()


def stats_sqlite_vault(db_path: Path) -> dict[str, int]:
    if not db_path.exists():
        return {"total": 0, "eof": 0, "gps": 0}
    conn = sqlite3.connect(str(db_path))
    try:
        total = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        eof = conn.execute("SELECT COUNT(*) FROM artifacts WHERE has_eof = 1").fetchone()[0]
        gps = conn.execute("SELECT COUNT(*) FROM artifacts WHERE gps != ''").fetchone()[0]
        return {"total": int(total), "eof": int(eof), "gps": int(gps)}
    finally:
        conn.close()


def export_gps_maps_report(files: list[Path], out_path: Path) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows = ["# GPS Maps Links", ""]
    total = 0
    for fpath in files:
        try:
            data = load_json_report(fpath)
        except Exception:
            continue
        for art in normalize_artifacts(data, fpath.name).values():
            if not art.gps:
                continue
            gps_text = json.dumps(art.gps, ensure_ascii=False, default=str) if isinstance(art.gps, (dict, list)) else str(art.gps)
            m = GPS_PAIR_RE.search(gps_text)
            if m:
                lat, lon = m.group(1), m.group(2)
                rows.append(f"- `{art.path}` ({fpath.name}): [{lat}, {lon}](https://maps.google.com/?q={lat},{lon})")
                total += 1
    out_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return total


def export_html_dashboard(files: list[Path], saved_count: int, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    eof_hits = search_all_internal_jsons(files, "", eof_only=True)
    cards = [("Reports", len(files), "#38bdf8"), ("EOF", len(eof_hits), "#facc15"), ("Saved", saved_count, "#4ade80")]
    card_html = "".join(
        f'<div class="card" style="border-top:4px solid {c}"><div class="num">{v}</div><div class="lbl">{html.escape(k)}</div></div>'
        for k, v, c in cards
    )
    rows_html = "".join(
        f"<tr><td>{html.escape(Path(h['report_file']).name)}</td><td>{html.escape(h['path'])}</td><td>{html.escape(str(h.get('eof_payload')))}</td></tr>"
        for h in eof_hits[:100]
    ) or "<tr><td colspan='3'>No EOF anomalies</td></tr>"
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>DFIR Dashboard</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}}
.grid{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}}
.card{{background:#1e293b;padding:18px 24px;border-radius:10px;min-width:140px}}
.num{{font-size:28px;font-weight:700}} .lbl{{color:#94a3b8;font-size:13px}}
table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}}
th,td{{padding:10px 14px;border-bottom:1px solid #334155;text-align:left;font-size:13px}}
th{{background:#0284c7;color:#fff}}
</style></head><body>
<h2>DFIR Meta Studio</h2><div class="grid">{card_html}</div>
<table><thead><tr><th>Report</th><th>Artifact</th><th>EOF</th></tr></thead><tbody>{rows_html}</tbody></table>
</body></html>"""
    out_path.write_text(doc, encoding="utf-8")
    return out_path


def print_menubar(out_dir: Path, fmt: str, base_path: str | None, color: bool) -> None:
    plain_hdr = f" {Path(out_dir).name} | {fmt.upper()} | {Path(base_path).name if base_path else 'no-base'} "
    centered_hdr = plain_hdr[:54].center(54)
    print("\n" + style("+" + "-" * 54 + "+", Palette.CYAN, enabled=color))
    print(
        style("|", Palette.CYAN, enabled=color)
        + style(centered_hdr, Palette.BOLD, Palette.WHITE, Palette.BG_BLUE, enabled=color)
        + style("|", Palette.CYAN, enabled=color)
    )
    print(style("+" + "-" * 54 + "+", Palette.CYAN, enabled=color))

    modes = [
        ("1", Palette.GREEN, "Auto Scan"),
        ("2", Palette.CYAN, "Inspector"),
        ("3", Palette.BLUE, "Diff"),
        ("4", Palette.BLUE, "Quick Diff"),
        ("5", Palette.RED, "Tamper"),
        ("6", Palette.MAGENTA, "Batch JSON"),
        ("7", Palette.YELLOW, "Settings"),
        ("8", Palette.CYAN, "IOC Lookup"),
        ("9", Palette.GREEN, "CSV"),
        ("10", Palette.MAGENTA, "HTML Dash"),
        ("11", Palette.YELLOW, "Hashes"),
        ("12", Palette.GREEN, "CoC Sign"),
        ("13", Palette.CYAN, "Vault"),
        ("14", Palette.MAGENTA, "GPS Maps"),
        ("15", Palette.YELLOW, "Extract"),
        ("16", Palette.CYAN, "Verify"),
        ("17", Palette.GREEN, "Batch Ver"),
        ("0", Palette.RED, "Exit"),
    ]
    for i in range(0, len(modes), 2):
        left = modes[i]
        right = modes[i + 1] if i + 1 < len(modes) else None
        l_str = f"{style(f'[{left[0]:>2}]', Palette.BOLD, left[1], enabled=color)} {left[2]:<15}"
        r_str = f"{style(f'[{right[0]:>2}]', Palette.BOLD, right[1], enabled=color)} {right[2]:<15}" if right else ""
        print(f"  {l_str}  {r_str}")
    print(style("+" + "-" * 54 + "+", Palette.CYAN, enabled=color))


def mode_menu(default_out: Path, default_fmt: str, color: bool) -> int:
    out_dir, fmt, base_path = default_out, default_fmt, None

    while True:
        clear_screen(color=color, show_banner=True)
        print_menubar(out_dir, fmt, base_path, color)
        choice = input(style("> ", Palette.BOLD, Palette.CYAN, enabled=color)).strip().lower()

        try:
            if choice == "0":
                return 0
            if choice == "1":
                raw = input("Path: ")
                if raw.strip():
                    auto_inspect_path(raw, out_dir, color=color)
                    pause(color)
            elif choice == "2":
                files = discover_internal_jsons(Path.cwd(), out_dir)
                if not files:
                    print(f"{badge('NO JSON', Palette.YELLOW, color)}")
                    pause(color)
                    continue
                section_header("INTERNAL JSON REPORTS", Palette.CYAN, color)
                for idx, f in enumerate(files, 1):
                    print(f"  {style(f'[{idx}]', Palette.GREEN, enabled=color)} {f}")
                act = input("f/s/g/l/v/b: ").strip().lower()
                if act == "g":
                    eof_only = input("EOF (y/n): ").strip().lower() == "y"
                    kw = input("KW: ").strip()
                    hits = search_all_internal_jsons(files, kw, eof_only=eof_only)
                    section_header(f"GLOBAL SEARCH ({len(hits)})", Palette.CYAN, color)
                    for i, h in enumerate(hits, 1):
                        print(f"  {i:>2}. {Path(h['report_file']).name} | {h['path']} | EOF={h['has_eof']} | GPS={h['gps']}")
                    if hits and input("Save (y/n): ").strip().lower() == "y":
                        out_dir.mkdir(parents=True, exist_ok=True)
                        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                        p = out_dir / f"global_search_{stamp}{'_eof' if eof_only else ''}.json"
                        p.write_text(
                            json.dumps(
                                {
                                    "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                                    "keyword": kw,
                                    "eof_only": eof_only,
                                    "total_matches": len(hits),
                                    "matches": hits,
                                },
                                indent=2,
                            ),
                            encoding="utf-8",
                        )
                        print(f"{badge('SAVED', Palette.GREEN, color)} {p}")
                    pause(color)
                elif act == "l":
                    saved = list_saved_global_searches(out_dir)
                    section_header("SAVED SEARCHES", Palette.CYAN, color)
                    for idx, item in enumerate(saved, 1):
                        print(f"  [{idx}] {item['file']} ({item.get('total_matches', '?')})")
                    pick = input("View #: ").strip()
                    if pick:
                        idx_num = int(pick) - 1
                        if idx_num < 0 or idx_num >= len(saved):
                            raise IndexError("Selection out of range")
                        p = out_dir / saved[idx_num]["file"]
                        payload = json.loads(p.read_text(encoding="utf-8"))
                        for m in payload.get("matches", []):
                            print(f"  - {m.get('path')} | GPS={m.get('gps')} | EOF={m.get('eof_payload')}")
                        if input("MD (y/n): ").strip().lower() == "y":
                            md_p = out_dir / f"{p.stem}.md"
                            md_p.write_text(render_global_search_md(p.name, payload), encoding="utf-8")
                            print(f"{badge('SAVED', Palette.GREEN, color)} {md_p}")
                    pause(color)
                elif act in ("f", "s", "v"):
                    pick = input("#: ").strip()
                    if not pick:
                        continue
                    idx_num = int(pick) - 1
                    if idx_num < 0 or idx_num >= len(files):
                        raise IndexError("Selection out of range")
                    chosen = files[idx_num]
                    data = load_json_report(chosen)
                    res = scan_single_report(data, chosen.name, str(chosen.resolve()))
                    if act == "v":
                        section_header(f"REPORT: {chosen.name}", Palette.GREEN, color)
                        print(json.dumps(res, indent=2, ensure_ascii=False))
                    elif act == "f":
                        write_outputs(res, out_dir, f"internal_{chosen.stem}", fmt, color=color)
                    elif act == "s":
                        hits = search_artifacts_in_report(data, chosen.name, input("KW: ").strip())
                        section_header(f"MATCHES ({len(hits)})", Palette.YELLOW, color)
                        for h in hits:
                            print(f"  - {h['path']} | {h['sha256']} | GPS={h['gps']} | EOF={h['eof_payload']}")
                    pause(color)
            elif choice == "3":
                b, t = input("Base: "), input("Target: ")
                if b.strip() and t.strip():
                    run_diff(b, t, out_dir, fmt, color=color)
                    pause(color)
            elif choice == "4":
                if not base_path:
                    print(f"{badge('NO BASE', Palette.RED, color)}")
                    pause(color)
                    continue
                t = input("Target: ")
                if t.strip():
                    run_diff(base_path, t, out_dir, fmt, color=color)
                    pause(color)
            elif choice == "5":
                b_p, t_p = _clean_path(input("Base: ")), _clean_path(input("Target: "))
                res = correlate_reports(load_json_report(b_p), load_json_report(t_p), b_p.name, t_p.name)
                section_header("TAMPER SUSPECTS", Palette.RED, color)
                for sp in res["diff"]["suspects"]:
                    print(f"  ! {sp['path']} | ts={sp['timestomp_suspect']} | eof={sp['eof_changed']}")
                pause(color)
            elif choice == "6":
                f = input("Folder: ")
                if f.strip():
                    run_batch_folder_scan(f, out_dir, fmt, color=color)
                    pause(color)
            elif choice == "7":
                no = input("out_dir: ").strip()
                nf = input("fmt: ").strip().lower()
                nb = input("base: ").strip()
                if no:
                    out_dir = _clean_path(no)
                if nf in ("json", "txt", "md", "all"):
                    fmt = nf
                if nb:
                    p = _clean_path(nb)
                    load_json_report(p)
                    base_path = str(p)
                print(f"{badge('OK', Palette.GREEN, color)}")
                pause(color)
            elif choice == "8":
                iocs = [x for x in input("IOCs: ").split(",") if x.strip()]
                files = discover_internal_jsons(Path.cwd(), out_dir)
                hits = bulk_ioc_lookup(files, iocs)
                section_header(f"IOC LOOKUP ({len(hits)})", Palette.CYAN, color)
                for h in hits:
                    print(f"  {h['matched_iocs']} -> {h['path']} ({h['sha256']})")
                pause(color)
            elif choice == "9":
                p = _clean_path(input("JSON: "))
                res = scan_single_report(load_json_report(p), p.name, str(p))
                out_csv = out_dir / f"timeline_{_safe_stem(p.stem)}.csv"
                export_timeline_csv(res, out_csv)
                print(f"{badge('SAVED', Palette.GREEN, color)} {out_csv}")
                pause(color)
            elif choice == "10":
                files = discover_internal_jsons(Path.cwd(), out_dir)
                saved = len(list_saved_global_searches(out_dir))
                dash = export_html_dashboard(files, saved, out_dir / "dashboard.html")
                print(f"{badge('SAVED', Palette.GREEN, color)} {dash}")
                pause(color)
            elif choice == "11":
                fp = _clean_path(input("File: "))
                info = compute_file_hashes(fp)
                section_header(f"HASHES: {fp.name}", Palette.YELLOW, color)
                print(f"  SIZE   : {info['size']} bytes")
                print(f"  MD5    : {info['md5']}")
                print(f"  SHA1   : {info['sha1']}")
                print(f"  SHA256 : {info['sha256']}")
                print(f"  SHA512 : {info['sha512']}")
                pause(color)
            elif choice == "12":
                fp = _clean_path(input("File: "))
                coc = write_coc_checksum(fp)
                print(f"{badge('SIGNED', Palette.GREEN, color)} {coc}")
                pause(color)
            elif choice == "13":
                db_p = out_dir / "evidence_vault.sqlite"
                act = input("i/q/s: ").strip().lower()
                if act == "i":
                    files = discover_internal_jsons(Path.cwd(), out_dir)
                    cnt = index_reports_to_sqlite(files, db_p)
                    print(f"{badge('VAULT', Palette.CYAN, color)} {cnt} -> {db_p}")
                elif act == "q":
                    kw = input("KW: ").strip()
                    eof_only = input("EOF (y/n): ").strip().lower() == "y"
                    rows = query_sqlite_vault(db_p, kw, eof_only=eof_only)
                    section_header(f"VAULT QUERY ({len(rows)})", Palette.CYAN, color)
                    for r in rows:
                        print(f"  {Path(r[0]).name} | {r[1]} | {r[2]} | GPS={r[4]}")
                elif act == "s":
                    st = stats_sqlite_vault(db_p)
                    print(f"{badge('STATS', Palette.CYAN, color)} total={st['total']} eof={st['eof']} gps={st['gps']}")
                else:
                    print(f"{badge('SKIP', Palette.YELLOW, color)} Use i (index), q (query), or s (stats)")
                pause(color)
            elif choice == "14":
                files = discover_internal_jsons(Path.cwd(), out_dir)
                maps_p = out_dir / "gps_maps.md"
                cnt = export_gps_maps_report(files, maps_p)
                print(f"{badge('MAPS', Palette.MAGENTA, color)} {cnt} -> {maps_p}")
                pause(color)
            elif choice == "15":
                fp = _clean_path(input("File: "))
                info = inspect_text_or_any_file(fp)
                print_extracted_details(info, color=color, limit=50)
                out_dir.mkdir(parents=True, exist_ok=True)
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                out_p = out_dir / f"extract_{_safe_stem(fp.stem)}_{stamp}.json"
                out_p.write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
                print(f"\n{badge('SAVED', Palette.GREEN, color)} {out_p}")
                pause(color)
            elif choice == "16":
                fp = _clean_path(input("File: "))
                sc = input("Sidecar (Enter auto): ").strip()
                res = verify_file_against_sidecar(fp, sc)
                tag = badge("PASS", Palette.GREEN, color) if res["passed"] else badge("FAIL", Palette.RED, color)
                summary = ", ".join(f"{k.upper()}={'OK' if ok else 'MISMATCH'}" for k, ok in res["checks"].items())
                print(f"{tag} {Path(res['sidecar']).name} -> {summary}")
                pause(color)
            elif choice == "17":
                folder = _clean_path(input("Folder: "))
                want_csv = input("CSV audit log (y/n): ").strip().lower() == "y"
                rep = verify_folder_sidecars(folder, out_dir, export_csv=want_csv)
                section_header("BATCH VERIFY", Palette.GREEN, color)
                for r in rep["results"]:
                    st = r["status"].upper()
                    fg = Palette.GREEN if r["status"] == "pass" else Palette.RED
                    print(f"  {badge(st, fg, color)} {Path(r['file']).name} ({Path(r['sidecar']).name})")
                print(f"{badge('SUMMARY', Palette.CYAN, color)} total={rep['total']} pass={rep['passed']} fail={rep['failed']}")
                if "report_file" in rep:
                    print(f"{badge('SAVED', Palette.GREEN, color)} {rep['report_file']}")
                if "csv_file" in rep:
                    print(f"{badge('CSV', Palette.GREEN, color)} {rep['csv_file']}")
                pause(color)
            else:
                print(f"{badge('ERR', Palette.RED, color)}")
                pause(color)
        except Exception as exc:
            print(f"{badge('ERR', Palette.RED, color)} {exc}")
            pause(color)


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--out-dir", type=Path, default=Path("./dfir_correlator_out"))
    parser.add_argument("--format", choices=["json", "txt", "md", "all"], default="all")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--auto-scan", type=str, default="")
    parser.add_argument("--verify-folder", type=str, default="")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()

    color = _supports_color(args.no_color)
    try:
        if args.auto_scan:
            auto_inspect_path(args.auto_scan, args.out_dir, color=color)
            return 0
        if args.verify_folder:
            rep = verify_folder_sidecars(_clean_path(args.verify_folder), args.out_dir, export_csv=args.csv)
            print(f"total={rep['total']} pass={rep['passed']} fail={rep['failed']}")
            return 0 if rep["failed"] == 0 else 1
    except Exception as exc:
        print(f"{badge('ERR', Palette.RED, color)} {exc}")
        return 1
    return mode_menu(args.out_dir, args.format, color)


if __name__ == "__main__":
    raise SystemExit(main())
