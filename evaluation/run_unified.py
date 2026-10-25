#!/usr/bin/env python3
"""Unified evaluation harness (read-only w.r.t. detector).

Runs fixed tools on the manifest files and stores native + mapped results.
No sample is executed: Ours uses the static VM; PickleScan/ModelScan are
static scanners; PickleBall is not run.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

AUD = os.environ.get("DPS_EVAL_OUT", os.path.join(ROOT, "audit_results/20261025_0840"))
MANIFEST = os.path.join(ROOT, "audit_results/20261024_225535/dataset_manifest.csv")
PICKLESCAN = os.path.join(ROOT, ".venv/bin/picklescan")
MODELSCAN = os.environ.get("MODELSCAN_BIN", "/tmp/msvenv/bin/modelscan")
TIMEOUT = 180
KEYWORDS = [b'os', b'system', b'eval', b'exec', b'subprocess', b'posix', b'pickle', b'requests']


def load_manifest():
    rows = [r for r in csv.DictReader(open(MANIFEST, encoding="utf-8")) if r["scanner_included"] == "1"]
    rows.sort(key=lambda r: r["rel_path"])
    return rows


def ours(path):
    from run_final_evaluation import scan_with_ours
    t0 = time.perf_counter()
    verdict, meta = scan_with_ours(path)
    wall = time.perf_counter() - t0
    status_map = {"complete": "success", "incomplete": "partial", "invalid": "error",
                  "error": "error", "timeout": "timeout"}
    status = status_map.get(meta.get("analysis_status"), "error")
    positive = 1 if verdict else (0 if status in ("success", "partial") else None)
    return {
        "native": {
            "is_dangerous": bool(verdict),
            "analysis_status": meta.get("analysis_status"),
            "reason_codes": meta.get("reason_codes", []),
            "resolved_reasons": meta.get("resolved_reasons", []),
            "findings": meta.get("findings", []),
            "pending_unknowns_count": meta.get("pending_unknowns_count", 0),
            "parse_stop_offset": meta.get("parse_stop_offset"),
            "trailing_bytes": meta.get("trailing_bytes"),
        },
        "positive": positive, "status": status, "exit_code": None,
        "wall_s": wall, "error": None, "includes_process_start": False,
        "config": "VirtualMachine(timeout_s=60, use_taint=False)",
    }


def picklescan(path):
    t0 = time.perf_counter()
    try:
        cp = subprocess.run([PICKLESCAN, "-p", path], capture_output=True, text=True, timeout=TIMEOUT)
        wall = time.perf_counter() - t0
        out, err, code = cp.stdout, cp.stderr, cp.returncode
    except subprocess.TimeoutExpired:
        return {"native": {}, "positive": None, "status": "timeout", "exit_code": None,
                "wall_s": time.perf_counter() - t0, "error": "timeout",
                "includes_process_start": True, "config": "picklescan -p PATH (default)"}
    def num(pattern, text):
        m = re.search(pattern, text)
        return int(m.group(1)) if m else None
    dangerous = num(r"Dangerous globals:\s*(\d+)", out)
    suspicious = num(r"Suspicious globals:\s*(\d+)", out)
    infected = num(r"Infected files:\s*(\d+)", out)
    parse_error = ("ERROR: parsing pickle" in out) or ("ERROR: parsing pickle" in err)
    found = [line.strip() for line in out.splitlines() if "FOUND" in line]
    detected = (dangerous or 0) > 0 or (infected or 0) > 0
    if code == 0 and not parse_error:
        status = "success"
    elif code == 1 and detected:
        status = "success"
    elif code == 2 and detected:
        status = "partial"
    elif parse_error and detected:
        status = "partial"
    else:
        status = "error"
    if dangerous is None and infected is None:
        positive = None
        status = "error"
    elif detected:
        positive = 1
    elif not parse_error and code == 0:
        positive = 0
    else:
        positive = None
    return {
        "native": {"dangerous_globals": dangerous, "suspicious_globals": suspicious,
                   "infected_files": infected, "parse_error": parse_error,
                   "found_lines": found, "stdout_tail": out[-2000:], "stderr_tail": err[-500:]},
        "positive": positive, "status": status, "exit_code": code,
        "wall_s": wall, "error": None if code in (0, 1, 2) else "exit_%d" % code,
        "includes_process_start": True, "config": "picklescan -p PATH (default)",
    }


def modelscan(path):
    t0 = time.perf_counter()
    fd, tmp = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        cp = subprocess.run([MODELSCAN, "scan", "-p", path, "-r", "json", "-o", tmp, "-l", "ERROR", "--show-skipped"],
                            capture_output=True, text=True, timeout=TIMEOUT)
        wall = time.perf_counter() - t0
        data = None
        try:
            data = json.load(open(tmp, encoding="utf-8"))
        except Exception:
            data = None
    except subprocess.TimeoutExpired:
        try: os.unlink(tmp)
        except OSError: pass
        return {"native": {}, "positive": None, "status": "timeout", "exit_code": None,
                "wall_s": time.perf_counter() - t0, "error": "timeout",
                "includes_process_start": True, "config": "modelscan scan -r json (default)"}
    try: os.unlink(tmp)
    except OSError: pass
    if data is None:
        return {"native": {"stdout_tail": cp.stdout[-1000:], "stderr_tail": cp.stderr[-1000:]},
                "positive": None, "status": "error", "exit_code": cp.returncode,
                "wall_s": wall, "error": "json_missing", "includes_process_start": True,
                "config": "modelscan scan -r json (default)"}
    summary = data.get("summary", {})
    issues = data.get("issues", [])
    errors = data.get("errors", [])
    scanned = summary.get("scanned", {}).get("total_scanned", 0)
    total = summary.get("total_issues", len(issues))
    if not scanned and not errors:
        status = "unsupported"
    elif errors:
        status = "partial"
    else:
        status = "success"
    if total > 0:
        positive = 1
    elif total == 0 and not errors and scanned:
        positive = 0
    else:
        positive = None
    return {
        "native": {"total_issues": total, "issues": issues, "errors": errors,
                   "scanned": scanned, "skipped": summary.get("skipped", {}),
                   "severity": summary.get("total_issues_by_severity", {}),
                   "stdout_tail": cp.stdout[-500:]},
        "positive": positive, "status": status, "exit_code": cp.returncode,
        "wall_s": wall, "error": None, "includes_process_start": True,
        "config": "modelscan 0.8.8 scan -r json (default)",
    }


def keyword(path):
    t0 = time.perf_counter()
    try:
        with open(path, "rb") as f:
            content = f.read(1024 * 1024)
        hits = [k.decode() for k in KEYWORDS if k in content]
        status = "success"
        positive = 1 if hits else 0
        err = None
    except Exception as exc:  # noqa: BLE001
        hits, status, positive, err = [], "error", None, repr(exc)
    return {"native": {"keyword_hits": hits, "scope_bytes": 1024 * 1024},
            "positive": positive, "status": status, "exit_code": None,
            "wall_s": time.perf_counter() - t0, "error": err,
            "includes_process_start": False, "config": "first 1 MiB, 8 keywords"}


def pickleball(path):
    return {"native": {"not_run": "artifact unavailable; see BASELINE_ACQUISITION_LOG.md"},
            "positive": None, "status": "unsupported", "exit_code": None,
            "wall_s": 0.0, "error": "not_acquired", "includes_process_start": False,
            "config": "not run"}


TOOLS = [
    ("ours", "958e36a", ours),
    ("picklescan", "1.0.5", picklescan),
    ("modelscan", "0.8.8", modelscan),
    ("keyword", "project-implementation", keyword),
    ("pickleball", "not_acquired", pickleball),
]


def trial_selection(rows):
    by = {r["filename"]: r for r in rows}
    wanted = ["evasion_pydoc_0.pkl", "GHSA-g344-hcph-8g8v.pkl"]
    names = []
    for n in ["evasion_pydoc_0.pkl", "GHSA-g344-hcph-8vgg.pkl", "malicious6.pkl", "malicious17.pkl"]:
        if n in by: names.append(n)
    pth = [r for r in rows if r["label"] == "1" and r["filename"].endswith(".pth")]
    binm = [r for r in rows if r["label"] == "1" and r["filename"].endswith(".bin")]
    if pth: names.append(pth[0]["filename"])
    if len(pth) > 1: names.append(pth[-1]["filename"])
    if binm: names.append(binm[0]["filename"])
    ben_pkl = [r for r in rows if r["label"] == "0" and r["filename"].endswith(".pkl")]
    ben_bin = [r for r in rows if r["label"] == "0" and r["filename"].endswith(".bin")]
    ben_pkl.sort(key=lambda r: int(r["size"]))
    ben_bin.sort(key=lambda r: int(r["size"]))
    if ben_pkl: names.append(ben_pkl[0]["filename"])
    if ben_bin: names.append(ben_bin[-1]["filename"])  # large
    for r in rows:
        if r["label"] == "0" and "real_hf/" in r["rel_path"]:
            names.append(r["filename"]); break
    for r in rows:
        if r["label"] == "0" and "simulated_samples/" in r["rel_path"]:
            names.append(r["filename"]); break
    out = []
    seen = set()
    for n in names:
        if n in by and n not in seen:
            out.append(by[n]); seen.add(n)
    return out


def run(rows, out_prefix, tools=TOOLS):
    os.makedirs(os.path.join(AUD, "raw_outputs", "native"), exist_ok=True)
    jsonl = open(os.path.join(AUD, "raw_outputs", "native", out_prefix + ".jsonl"), "w", encoding="utf-8")
    csvf = open(os.path.join(AUD, out_prefix + ".csv"), "w", newline="", encoding="utf-8")
    writer = csv.writer(csvf)
    writer.writerow(["sample_id", "rel_path", "filename", "sha256", "size", "label",
                     "tool", "tool_version", "config", "positive", "status", "exit_code",
                     "wall_s", "includes_process_start", "error", "native_summary", "native_ref"])
    for i, r in enumerate(rows, 1):
        path = os.path.join(ROOT, r["rel_path"])
        for tool, version, fn in tools:
            rec = fn(path)
            native = rec.pop("native")
            native_ref = "%s:%s" % (out_prefix, r["filename"])
            jsonl.write(json.dumps({"sample_id": r["rel_path"], "filename": r["filename"],
                                    "sha256": r["sha256"], "label": int(r["label"]),
                                    "tool": tool, "version": version, "native": native,
                                    "positive": rec["positive"], "status": rec["status"],
                                    "exit_code": rec["exit_code"], "wall_s": rec["wall_s"],
                                    "error": rec["error"], "config": rec["config"]},
                                   ensure_ascii=False) + "\n")
            summary = json.dumps(native, ensure_ascii=False)[:500]
            writer.writerow([r["rel_path"], r["rel_path"], r["filename"], r["sha256"], r["size"],
                             r["label"], tool, version, rec["config"], rec["positive"], rec["status"],
                             rec["exit_code"], "%.4f" % rec["wall_s"], rec["includes_process_start"],
                             rec["error"], summary, native_ref])
        if i % 50 == 0:
            jsonl.flush(); csvf.flush()
            print("progress", i, "/", len(rows), flush=True)
    jsonl.close(); csvf.close()
    print("wrote", out_prefix, "rows", len(rows) * len(tools), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["trial", "full"], required=True)
    args = ap.parse_args()
    rows = load_manifest()
    if args.mode == "trial":
        sel = trial_selection(rows)
        with open(os.path.join(AUD, "trials", "trial_selection.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["sample_id", "filename", "label", "size", "sha256", "rule"])
            for r in sel:
                w.writerow([r["rel_path"], r["filename"], r["label"], r["size"], r["sha256"], "fixed-rule"])
        print("trial files:", [r["filename"] for r in sel], flush=True)
        run(sel, "trial_results")
    else:
        run(rows, "per_tool_per_sample_results")


if __name__ == "__main__":
    main()
