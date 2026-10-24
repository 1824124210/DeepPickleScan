import os
import pandas as pd
import time

# === Baseline B 的核心逻辑：朴素关键字匹配 ===
# 它不懂 Pickle 协议，只是在二进制流里找这些字符串
# 包含 'storage' 是为了复现论文中提到的 "因无法区分合法引用(如 torch.storage)而导致的高误报"
BLACKLIST_KEYWORDS = [
    b'os.system', b'os.popen', b'subprocess', b'exec', b'eval', 
    b'shutil', b'requests', b'curl', b'wget',
    b'storage', b'torch.storage', b'rebuild_tensor' 
]

def scan_baseline():
    dataset_path = "dataset"
    records = []
    print(f"[*] 正在运行 Baseline B (关键字扫描) ...")
    start_time = time.time()
    
    # 遍历所有文件 (递归)
    files_scanned = 0
    for root, _, files in os.walk(dataset_path):
        for file in files:
            if not file.endswith(('.pth', '.pkl', '.bin', '.ckpt', '.zip')):
                continue
            
            path = os.path.join(root, file)
            files_scanned += 1
            is_dangerous = False
            hit_word = "Safe"
            
            try:
                with open(path, 'rb') as f:
                    content = f.read()
                    # 暴力匹配
                    for kw in BLACKLIST_KEYWORDS:
                        if kw in content:
                            is_dangerous = True
                            hit_word = kw.decode('utf-8', errors='ignore')
                            break
            except Exception as e:
                print(f"[-] Error reading {file}: {e}")
                continue
            
            records.append({
                "Filename": file,
                "Is_Dangerous": "YES" if is_dangerous else "NO",
                "Risk_Detail": hit_word
            })

    # 保存结果
    df = pd.DataFrame(records)
    output_csv = "baseline_b_result.csv"
    df.to_csv(output_csv, index=False)
    
    print(f"[*] Baseline B 扫描结束！")
    print(f"    - 扫描文件数: {files_scanned}")
    print(f"    - 总耗时: {time.time() - start_time:.2f}s")
    print(f"    - 结果已保存至: {output_csv}")

if __name__ == "__main__":
    scan_baseline()
