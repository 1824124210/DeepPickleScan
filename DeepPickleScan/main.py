import os
import sys
import argparse
import time
import zipfile
import pickletools
import math
from core.vm import VirtualMachine
from core.reporter import Reporter

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    RESET = '\033[0m'

def load_smart_content(file_path):
    """
    智能加载器：自动穿透 ZIP/PTH 容器，获取核心 Pickle 数据流
    """
    try:
        # 1. 尝试作为 ZIP (PTH) 打开
        if zipfile.is_zipfile(file_path):
            with zipfile.ZipFile(file_path, 'r') as zf:
                all_names = zf.namelist()
                # 策略: 优先找 .pkl, 其次找包含 data 的, 最后找最大的
                candidates = [n for n in all_names if n.endswith('.pkl')]
                if not candidates:
                    candidates = [n for n in all_names if 'data' in n]

                if candidates:
                    target = candidates[0]
                else:
                    # 兜底：找最大的文件
                    target = max(all_names, key=lambda x: zf.getinfo(x).file_size)

                return zf.read(target)

        # 2. 普通文件直接读取
        else:
            with open(file_path, 'rb') as f:
                return f.read()
    except Exception as e:
        print(f"[-] Load Error: {e}")
        return None

def calculate_entropy(data):
    """计算信息熵 (用于评估混淆度)"""
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def scan_single_file(file_path, reporter, verbose=False):
    """扫描单个文件"""
    start_t = time.time()
    try:
        # Step 1: 智能读取数据 (Bytes)
        file_data = load_smart_content(file_path)
        if file_data is None: return

        # 计算熵
        entropy = calculate_entropy(file_data)
        if verbose:
            print(f"[*] 文件信息熵: {entropy:.4f}")

        # Step 2: 解析指令 (Parsing)
        ops = []
        try:
            for opcode, arg, pos in pickletools.genops(file_data):
                ops.append({
                    'name': opcode.name,
                    'arg': arg,
                    'pos': pos
                })
        except Exception as e:
            return

        # Step 3: 模拟执行 (Brain)
        vm = VirtualMachine()
        result = vm.run(ops)

        duration = time.time() - start_t

        # Step 4: 记录与输出
        reporter.add_record(
            file_path,
            result["is_dangerous"],
            result["sink"],
            result["detail"],
            duration,
            entropy
        )

        if result["is_dangerous"]:
            print(f"{Colors.RED}[RESULT] 发现威胁: {result['sink']}{Colors.RESET}")
        else:
            print(f"{Colors.GREEN}[RESULT] 安全{Colors.RESET}")

    except Exception as e:
        print(f"[-] 扫描异常: {e}")

def main():
    parser = argparse.ArgumentParser(description="DeepPickleScan v1.5 (Smart)")
    parser.add_argument("path", help="扫描路径")
    parser.add_argument("-r", "--recursive", action="store_true", help="递归扫描")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示详细信息")
    parser.add_argument("--csv", default="scan_report.csv", help="CSV报告文件名")
    args = parser.parse_args()

    reporter = Reporter(args.csv)
    target_path = args.path
    files_to_scan = []

    # 扩展支持的文件类型
    VALID_EXTS = ('.pth', '.pkl', '.bin', '.ckpt', '.zip')

    if os.path.isfile(target_path):
        files_to_scan.append(target_path)
    elif os.path.isdir(target_path):
        if args.recursive:
            for root, _, files in os.walk(target_path):
                for file in files:
                    if file.endswith(VALID_EXTS):
                        files_to_scan.append(os.path.join(root, file))
        else:
            for file in os.listdir(target_path):
                if file.endswith(VALID_EXTS):
                    files_to_scan.append(os.path.join(target_path, file))

    if not files_to_scan:
        print(f"{Colors.YELLOW}[!] 未找到支持的模型文件{Colors.RESET}")
        return

    print(f"{Colors.BLUE}=== DeepPickleScan v1.5 (Smart Container Support) ==={Colors.RESET}")
    print(f"[*] 扫描目标: {target_path}")
    print(f"[*] 待处理文件: {len(files_to_scan)}")

    # [新增] 1. 开始总计时
    total_start_time = time.time()

    for f in files_to_scan:
        print(f"Scanning: {os.path.basename(f)} ...")
        scan_single_file(f, reporter, args.verbose)

    # [新增] 2. 结束计时并计算时长
    total_duration = time.time() - total_start_time

    reporter.save()
    print(f"\n{Colors.GREEN}[*] 报告已保存: {args.csv}{Colors.RESET}")
    
    # [新增] 3. 打印总耗时
    print(f"{Colors.BLUE}[*] 扫描总耗时: {total_duration:.2f} 秒{Colors.RESET}")
    print(f"{Colors.BLUE}[*] 平均单文件耗时: {total_duration / len(files_to_scan):.4f} 秒{Colors.RESET}")

if __name__ == "__main__":
    main()
