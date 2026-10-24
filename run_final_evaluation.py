import os
import csv
import io
import json
import time
import zipfile
from tqdm import tqdm

# --- 引入 DeepPickleScan (Ours) ---
try:
    from core.parser import PickleParser
    from core.vm import VirtualMachine
except ImportError:
    print("Error: 无法导入 core 模块，请在 DeepPickleScan 根目录运行。")
    exit(1)

# --- 引入 PickleScan (Baseline A) ---
try:
    from picklescan.scanner import scan_pickle_bytes, SafetyLevel
except ImportError:
    print("Error: 这里的环境没安装 picklescan？请运行 pip install picklescan")
    exit(1)

# ================= 配置区域 =================
DATASET_ROOT = "./dataset"
MALICIOUS_DIR = os.path.join(DATASET_ROOT, "malicious")
BENIGN_DIR = os.path.join(DATASET_ROOT, "benign")
OUTPUT_CSV = "final_comparison_report.csv"
PER_SAMPLE_CSV = "per_sample_results.csv"
KEYWORDS = [b'os', b'system', b'eval', b'exec', b'subprocess', b'posix', b'pickle', b'requests']

SCAN_TIMEOUT = float(os.environ.get("DPS_SCAN_TIMEOUT", "60"))
RAW_DIR = os.environ.get("DPS_RAW_DIR")  # 可选：逐文件 JSON 输出目录
ADMISSION_POLICY = "none"
ADMISSION_DECISION = "not_implemented"
# ===========================================

_STATUS_ORDER = {"complete": 0, "incomplete": 1, "invalid": 2, "error": 3, "timeout": 4}


def escalate(status, new_status):
    if _STATUS_ORDER[new_status] > _STATUS_ORDER[status]:
        return new_status
    return status


def empty_meta():
    return {
        "analysis_status": "complete",
        "reason_codes": [],
        "findings": [],
        "unknowns": [],
        "duration_s": 0.0,
        "parse_stop_offset": None,
        "trailing_bytes": 0,
        "op_count": 0,
        "member": None,
        "status_detail": None,
        "terminated_early": False,
        "resolved_reasons": [],
        "pending_unknowns_count": 0,
    }


def scan_bytes_with_ours(data, member, meta):
    """扫描单个 pickle 字节流，返回 (is_dangerous, meta)。"""
    start = time.time()
    parser = PickleParser(io.BytesIO(data))
    if not parser.parse():
        meta["analysis_status"] = escalate(meta["analysis_status"], "invalid")
        meta["reason_codes"].append("PARSE_FAIL")
        meta["status_detail"] = parser.parse_error
        meta["duration_s"] += time.time() - start
        meta["member"] = member
        return False, meta

    vm = VirtualMachine(timeout_s=SCAN_TIMEOUT)
    result = vm.run(parser.ops)

    status = result.get("analysis_status", "complete")
    if parser.trailing_len and parser.trailing_len > 0:
        status = escalate(status, "incomplete")
        if "TRAILING_DATA_UNANALYZED" not in result.get("reason_codes", []):
            result.setdefault("reason_codes", []).append("TRAILING_DATA_UNANALYZED")
    meta["analysis_status"] = escalate(meta["analysis_status"], status)
    for code in result.get("reason_codes", []):
        if code not in meta["reason_codes"]:
            meta["reason_codes"].append(code)
    meta["findings"].extend(result.get("findings", []))
    meta["unknowns"].extend(result.get("unknowns", []))
    meta["resolved_reasons"].extend(result.get("resolved_reason_codes", []))
    meta["pending_unknowns_count"] += len(result.get("pending_unknowns", []))
    meta["duration_s"] += time.time() - start
    meta["parse_stop_offset"] = parser.stop_offset
    meta["trailing_bytes"] = parser.trailing_len
    meta["op_count"] += parser.op_count
    meta["member"] = member
    if result.get("status_detail"):
        meta["status_detail"] = result.get("status_detail")
    if result.get("stopped_early"):
        meta["terminated_early"] = True
    return bool(result.get("is_dangerous")), meta


# --- 1. DeepPickleScan (Ours) ---
def scan_with_ours(file_path):
    meta = empty_meta()
    verdict = 0
    start = time.time()
    try:
        if zipfile.is_zipfile(file_path):
            scanned_pkl = False
            with zipfile.ZipFile(file_path, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".pkl"):
                        scanned_pkl = True
                        with zf.open(name) as f:
                            dangerous, meta = scan_bytes_with_ours(f.read(), name, meta)
                        if dangerous:
                            verdict = 1
                            break
            if not scanned_pkl:
                meta["analysis_status"] = escalate(meta["analysis_status"], "incomplete")
                meta["reason_codes"].append("ZIP_NO_PKL")
        else:
            with open(file_path, "rb") as f:
                dangerous, meta = scan_bytes_with_ours(f.read(), os.path.basename(file_path), meta)
            verdict = 1 if dangerous else 0
    except Exception as exc:  # noqa: BLE001 - 适配器异常必须记录为 error
        meta["analysis_status"] = escalate(meta["analysis_status"], "error")
        meta["reason_codes"].append("EXCEPTION")
        meta["status_detail"] = repr(exc)
        verdict = 0
    meta["duration_s"] += time.time() - start
    meta["admission_policy"] = ADMISSION_POLICY
    meta["admission_decision"] = ADMISSION_DECISION
    return verdict, meta


# --- 2. PickleScan (Baseline A) ---
def scan_with_picklescan(file_path):
    try:
        content = b""
        is_zip = zipfile.is_zipfile(file_path)
        if is_zip:
            with zipfile.ZipFile(file_path, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".pkl") or name.endswith(".pth"):
                        with zf.open(name) as f:
                            content = f.read()
                            break
        else:
            with open(file_path, "rb") as f:
                content = f.read()

        if not content:
            return 0

        scan_res = scan_pickle_bytes(io.BytesIO(content), "test_file")
        if hasattr(scan_res, 'globals') and any(g.safety == SafetyLevel.Dangerous for g in scan_res.globals):
            return 1
        return 0
    except Exception:
        return 0


# --- 3. Keyword Match (Baseline B) ---
def scan_with_keyword(file_path):
    try:
        with open(file_path, 'rb') as f:
            content = f.read(1024 * 1024)
            for kw in KEYWORDS:
                if kw in content:
                    return 1
        return 0
    except:
        return 0


def get_all_files(directory):
    files = []
    if not os.path.exists(directory):
        return []
    for root, _, filenames in os.walk(directory):
        for f in filenames:
            if f.endswith(('.pth', '.pkl', '.bin', '.pt')):
                files.append(os.path.join(root, f))
    return files


def calculate_metrics(y_true, y_pred):
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

    return {
        "Acc": accuracy * 100, "Prec": precision * 100,
        "Recall": recall * 100, "F1": f1 * 100
    }


def main():
    print("=== DeepPickleScan 最终全量评测 (Turbo Mode) ===")

    malicious_files = get_all_files(MALICIOUS_DIR)
    benign_files = get_all_files(BENIGN_DIR)
    print(f"恶意样本: {len(malicious_files)} | 良性样本: {len(benign_files)}")

    if not malicious_files:
        return

    if RAW_DIR:
        os.makedirs(RAW_DIR, exist_ok=True)

    all_files = [(f, 1) for f in malicious_files] + [(f, 0) for f in benign_files]
    results = []
    results_full = []
    y_true, preds_ours, preds_a, preds_b = [], [], [], []

    print("正在急速扫描...")
    for f_path, label in tqdm(all_files):
        res_ours, meta_ours = scan_with_ours(f_path)
        res_a = scan_with_picklescan(f_path)
        res_b = scan_with_keyword(f_path)

        y_true.append(label)
        preds_ours.append(res_ours)
        preds_a.append(res_a)
        preds_b.append(res_b)

        name = os.path.basename(f_path)
        results.append({
            "filename": name, "label": label,
            "Ours": res_ours, "PickleScan": res_a, "Keyword": res_b
        })
        results_full.append({
            "filename": name, "label": label,
            "Ours": res_ours, "PickleScan": res_a, "Keyword": res_b,
            "analysis_status": meta_ours["analysis_status"],
            "reason_codes": "|".join(dict.fromkeys(meta_ours["reason_codes"])),
            "findings_count": len(meta_ours["findings"]),
            "findings": json.dumps(meta_ours["findings"], ensure_ascii=False),
            "unknowns_count": len(meta_ours["unknowns"]),
            "unknowns": json.dumps(meta_ours["unknowns"][:20], ensure_ascii=False),
            "resolved_reasons": "|".join(dict.fromkeys(meta_ours["resolved_reasons"])),
            "pending_unknowns_count": meta_ours["pending_unknowns_count"],
            "duration_s": "%.4f" % meta_ours["duration_s"],
            "scan_timeout_s": SCAN_TIMEOUT,
            "parse_stop_offset": meta_ours["parse_stop_offset"],
            "trailing_bytes": meta_ours["trailing_bytes"],
            "op_count": meta_ours["op_count"],
            "member": meta_ours["member"],
            "status_detail": meta_ours["status_detail"],
            "admission_policy": meta_ours["admission_policy"],
            "admission_decision": meta_ours["admission_decision"],
        })

        if RAW_DIR:
            with open(os.path.join(RAW_DIR, name + ".json"), "w", encoding="utf-8") as fh:
                json.dump({"filename": name, "path": f_path, "label": label,
                           "Ours": res_ours, "PickleScan": res_a, "Keyword": res_b,
                           "meta": meta_ours}, fh, ensure_ascii=False, indent=2)

    metrics_ours = calculate_metrics(y_true, preds_ours)
    metrics_a = calculate_metrics(y_true, preds_a)
    metrics_b = calculate_metrics(y_true, preds_b)

    print("\n" + "=" * 75)
    print(f"{'Method':<15} | {'Acc':<8} | {'Prec':<8} | {'Recall':<8} | {'F1':<8}")
    print("-" * 75)

    def print_row(name, m):
        print(f"{name:<15} | {m['Acc']:.2f}%   | {m['Prec']:.2f}%   | {m['Recall']:.2f}%   | {m['F1']:.2f}%")

    print_row("Keyword (B)", metrics_b)
    print_row("PickleScan (A)", metrics_a)
    print_row("DeepPickleScan", metrics_ours)
    print("=" * 75)

    with open(OUTPUT_CSV, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=["filename", "label", "Ours", "PickleScan", "Keyword"])
        writer.writeheader()
        writer.writerows(results)
    print(f"\n[+] 结果已保存: {OUTPUT_CSV}")

    with open(PER_SAMPLE_CSV, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=[
            "filename", "label", "Ours", "PickleScan", "Keyword",
            "analysis_status", "reason_codes", "findings_count", "findings",
            "unknowns_count", "unknowns", "resolved_reasons", "pending_unknowns_count",
            "duration_s", "scan_timeout_s",
            "parse_stop_offset", "trailing_bytes", "op_count", "member",
            "status_detail", "admission_policy", "admission_decision"
        ])
        writer.writeheader()
        writer.writerows(results_full)
    print(f"[+] 逐样本诊断已保存: {PER_SAMPLE_CSV}")


if __name__ == "__main__":
    main()
