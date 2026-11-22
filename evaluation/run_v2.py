#!/usr/bin/env python3
"""v2 全量静态重跑（任务 08）：对 1073 个样本跑 core.api.scan_bytes，不加载样本。

用法：
    .venv/bin/python -B evaluation/run_v2.py --dataset dataset --config base_none \
        --out <run_dir>/base_none

- 文件筛选与 run_final_evaluation.get_all_files 相同（扩展名 .pth/.pkl/.bin/.pt）
- zip 容器：扫每个 `*.pkl` 成员（与 core/parser.py 的成员处理方式一致）
- legacy 多流：按 STOP 切分，逐流扫描后合并
- 每个文件一个子进程（run_v2_child），墙钟超时 60 s
- 资源计数由外层再跑一遍同配置的引擎对象读取（不改 core/）
"""
import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

CONFIGS = {
    "base_none": ("base", "none", None),
    "base_lookup": ("base", "lookup", None),
    "base_composed": ("base", "composed", None),
    "state": ("state", "none", None),
    # 任务 09：A4 之后的两个主配置
    "v2_default": ("base", "composed", "torch"),
    "v2_no_kb": ("base", "composed", None),
    # 任务 10：返回摘要消融（关掉 lookup/composed，只留 torch KB）
    "v2_no_summary": ("base", "none", "torch"),
}

FIELDS = ["file", "set", "sha256", "container", "verdict", "verdict_reasons",
          "is_dangerous", "n_call_findings", "n_reference_findings", "call_sinks",
          "analysis_status", "reason_codes", "op_count", "max_stack_depth",
          "max_container_nesting", "memo_entries", "total_items", "nested_pickle_depth",
          "limit_hits", "duration_s", "max_rss_kb"]
EXT = (".pth", ".pkl", ".bin", ".pt")
TIMEOUT = 60


# ---------------------------------------------------------------- 子进程侧
def _streams(data):
    """把字节切成若干 pickle 流：zip → 各 *.pkl 成员；否则按 STOP 逐流切分。"""
    import pickletools
    out = []
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if name.endswith(".pkl"):
                    out.append(("zip", name, zf.read(name)))
        return out
    rest = data
    while rest:
        try:
            last = None
            for op, arg, pos in pickletools.genops(rest):
                if op.name == "STOP":
                    last = pos
            if last is None:
                break
            out.append(("raw", "", rest[: last + 1]))
            rest = rest[last + 1:]
        except Exception:  # noqa: BLE001
            break
    if not out:
        out.append(("raw", "", data))
    return out


def _merge(results):
    """把多条流的结果合成一条（恶意优先、原因并集、计数相加、资源取最大）。"""
    if not results:
        return None
    rank = {"MALICIOUS": 0, "UNRESOLVED": 1, "CLEAN": 2}
    best = min(results, key=lambda r: rank.get(r.get("verdict"), 3))
    merged = dict(best)
    reasons = []
    for r in results:
        for x in r.get("verdict_reasons") or []:
            if x not in reasons:
                reasons.append(x)
    merged["verdict_reasons"] = reasons
    merged["findings"] = [f for r in results for f in (r.get("findings") or [])]
    merged["reason_codes"] = [c for r in results for c in (r.get("reason_codes") or [])]
    merged["is_dangerous"] = any(r.get("is_dangerous") for r in results)
    return merged


def child(config, path):
    from core.api import scan_bytes

    engine, mode, model_kb = CONFIGS[config]
    t0 = time.perf_counter()
    with open(path, "rb") as f:
        data = f.read()
    sha = hashlib.sha256(data).hexdigest()
    streams = _streams(data)
    results, counters = [], []
    for container, member, payload in streams:
        kwargs = ({"summary_mode": mode, "model_kb": model_kb} if engine == "base"
                  else {"state_mode": "state"})
        results.append(scan_bytes(payload, engine=engine, **kwargs))
        counters.append(_counters(payload, engine, mode, model_kb))
    merged = _merge(results) or {}
    counter = {
        "op_count": sum(c.get("op_count", 0) for c in counters),
        "max_stack_depth": max([c.get("max_stack_depth", 0) for c in counters] or [0]),
        "max_container_nesting": max([c.get("max_container_nesting", 0) for c in counters] or [0]),
        "memo_entries": max([c.get("memo_entries", 0) for c in counters] or [0]),
        "total_items": sum(c.get("total_items", 0) for c in counters),
        "nested_pickle_depth": max([c.get("nested_pickle_depth", 0) for c in counters] or [0]),
        "limit_hits": sum([c.get("limit_hits", 0) for c in counters]),
    }
    findings = merged.get("findings") or []
    calls = [f for f in findings if (f.get("kind") or "call") == "call"]
    refs = [f for f in findings if (f.get("kind") or "call") != "call"]
    rec = {
        "file": path,
        "sha256": sha,
        "container": "zip" if streams and streams[0][0] == "zip" else "raw",
        "member": ";".join(m for _, m, _ in streams if m),
        "verdict": merged.get("verdict"),
        "verdict_reasons": json.dumps(merged.get("verdict_reasons") or [], ensure_ascii=False),
        "is_dangerous": bool(merged.get("is_dangerous")),
        "n_call_findings": len(calls),
        "n_reference_findings": len(refs),
        "call_sinks": ";".join(sorted({str(f.get("sink")) for f in calls})),
        "analysis_status": merged.get("analysis_status"),
        "reason_codes": json.dumps(merged.get("reason_codes") or [], ensure_ascii=False),
        "duration_s": round(time.perf_counter() - t0, 4),
        "max_rss_kb": _rss(),
    }
    rec.update(counter)
    print("##RESULT## " + json.dumps(rec, ensure_ascii=False))


def _rss():
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def _counters(payload, engine, mode, model_kb=None):
    """再跑一遍引擎对象，读资源计数（scan_result 里没有这些字段；不改 core/）。"""
    import pickletools
    from core.parser import PickleParser
    try:
        ops = [{"name": op.name, "arg": arg, "pos": pos} for op, arg, pos in pickletools.genops(payload)]
    except Exception:  # noqa: BLE001
        return {}
    if engine == "base":
        from core.vm import VirtualMachine
        vm = VirtualMachine(summary_mode=mode, model_kb=model_kb)
    else:
        from core.state_engine import StateVM, default_knowledge
        vm = StateVM(default_knowledge())
    parser = PickleParser(io.BytesIO(payload))
    if not parser.parse():
        return {}
    vm.run(parser.ops)
    return {
        "op_count": getattr(vm, "op_count", 0),
        "max_stack_depth": getattr(vm, "max_stack_seen", 0),
        "max_container_nesting": getattr(vm, "max_depth_seen", 0),
        "memo_entries": len(getattr(vm, "memo", {})),
        "total_items": getattr(vm, "item_count", 0),
        "nested_pickle_depth": getattr(vm, "nested_depth", 0),
        "limit_hits": len(getattr(vm, "limit_hits", [])),
    }


# ---------------------------------------------------------------- 驱动侧
def files_of(root):
    out = []
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            if name.endswith(EXT):
                setname = "malicious" if "/malicious/" in dirpath + "/" else "benign"
                out.append((setname, os.path.join(dirpath, name)))
    return sorted(out, key=lambda x: x[1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--config", required=True, choices=sorted(CONFIGS))
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    files = files_of(args.dataset)
    if args.limit:
        files = files[: args.limit]
    os.makedirs(args.out, exist_ok=True)
    csv_path = os.path.join(args.out, "results.csv")
    raw_path = os.path.join(args.out, "raw.jsonl")
    print("config=%s files=%d -> %s" % (args.config, len(files), args.out), flush=True)

    n = err = to = 0
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as cf, \
            open(raw_path, "w", encoding="utf-8") as rf:
        w = csv.DictWriter(cf, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        for setname, path in files:
            rec = {"file": path, "set": setname, "container": "?", "verdict": "ERROR",
                   "verdict_reasons": "[]", "duration_s": 0, "max_rss_kb": 0,
                   "op_count": 0, "max_stack_depth": 0, "max_container_nesting": 0,
                   "memo_entries": 0, "total_items": 0, "nested_pickle_depth": 0,
                   "limit_hits": 0, "call_sinks": "", "reason_codes": "[]",
                   "analysis_status": "error", "is_dangerous": False,
                   "n_call_findings": 0, "n_reference_findings": 0, "sha256": ""}
            try:
                cp = subprocess.run([sys.executable, "-B", os.path.abspath(__file__),
                                     "--child", args.config, path],
                                    capture_output=True, text=True, timeout=TIMEOUT,
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
                line = ""
                for cand in cp.stdout.splitlines():
                    if cand.startswith("##RESULT##"):
                        line = cand[len("##RESULT##"):].strip()
                if line:
                    rec.update(json.loads(line))
                else:
                    err += 1
                    rec["analysis_status"] = "error"
                    rec["reason_codes"] = json.dumps([{"stderr": (cp.stderr or "")[-300:]}])
            except subprocess.TimeoutExpired:
                to += 1
                rec["verdict"] = "TIMEOUT"
                rec["analysis_status"] = "timeout"
            rf.write(json.dumps(rec, ensure_ascii=False) + "\n")
            w.writerow(rec)
            n += 1
            if n % 100 == 0:
                print("  %d/%d (error=%d timeout=%d)" % (n, len(files), err, to), flush=True)
    print("done %d error=%d timeout=%d" % (n, err, to), flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
    else:
        main()
