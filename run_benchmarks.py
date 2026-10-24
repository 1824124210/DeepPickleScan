import os
import subprocess
import csv
import time
from tqdm import tqdm

# ================= 配置区域 =================
# 你的数据集路径
DATASET_ROOT = "./dataset"
MALICIOUS_DIR = os.path.join(DATASET_ROOT, "malicious")
BENIGN_DIR = os.path.join(DATASET_ROOT, "benign")

# 输出结果文件名
OUTPUT_CSV = "baseline_comparison_results.csv"

# 关键词列表 (Baseline B)
KEYWORDS = [b'os', b'system', b'eval', b'exec', b'subprocess', b'posix', b'pickle', b'requests']
# ===========================================

def scan_with_picklescan(file_path):
    """Baseline A: PickleScan (通过命令行调用)"""
    try:
        # 这里的 picklescan 命令可能需要根据你安装的位置调整，通常在 path 里直接用
        result = subprocess.run(
            ["picklescan", "-p", file_path],
            capture_output=True,
            text=True,
            timeout=10 # 防止卡死
        )
        # 如果 output 包含 DANGEROUS 或 exit code != 0 则视为恶意
        if result.returncode != 0 or "dangerous" in result.stdout.lower():
            return 1 # Malicious
        return 0 # Benign
    except Exception:
        return 0 # 出错暂且当做没扫出来，或者你可以标记为 -1

def scan_with_keyword(file_path):
    """Baseline B: Keyword Match"""
    try:
        with open(file_path, 'rb') as f:
            content = f.read()
            for kw in KEYWORDS:
                if kw in content:
                    return 1 # Malicious
        return 0 # Benign
    except:
        return 0

def get_all_files(directory):
    files = []
    for root, _, filenames in os.walk(directory):
        for f in filenames:
            if f.endswith(('.pth', '.pkl', '.bin', '.pt')):
                files.append(os.path.join(root, f))
    return files

def main():
    # 1. 准备 CSV 文件
    headers = ['filename', 'ground_truth', 'picklescan_pred', 'keyword_pred']
    
    # 获取文件列表
    print("[*] Loading file lists...")
    malicious_files = get_all_files(MALICIOUS_DIR)
    benign_files = get_all_files(BENIGN_DIR)
    
    print(f"    - Malicious samples: {len(malicious_files)}")
    print(f"    - Benign samples: {len(benign_files)}")

    results = []

    # 2. 扫描恶意样本 (Ground Truth = 1)
    print("\n[Phase 1] Scanning Malicious Samples...")
    for f_path in tqdm(malicious_files, desc="Malicious"):
        p_res = scan_with_picklescan(f_path)
        k_res = scan_with_keyword(f_path)
        results.append({
            'filename': os.path.basename(f_path),
            'ground_truth': 1,
            'picklescan_pred': p_res,
            'keyword_pred': k_res
        })

    # 3. 扫描良性样本 (Ground Truth = 0)
    print("\n[Phase 2] Scanning Benign Samples...")
    for f_path in tqdm(benign_files, desc="Benign"):
        p_res = scan_with_picklescan(f_path)
        k_res = scan_with_keyword(f_path)
        results.append({
            'filename': os.path.basename(f_path),
            'ground_truth': 0,
            'picklescan_pred': p_res,
            'keyword_pred': k_res
        })

    # 4. 写入 CSV
    print(f"\n[*] Saving results to {OUTPUT_CSV}...")
    with open(OUTPUT_CSV, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(results)
    
    print("[+] Done! CSV file is ready for analysis.")

if __name__ == "__main__":
    main()
