# test_ssir.py
# 用途：单独验证 ASM 是否成功生成 SSIR 需要的三个核心字段
# 用法：python test_ssir.py

import os
import zipfile
import pickletools
from core.vm import VirtualMachine


def load_smart_content(file_path):
    """智能加载器：自动穿透 ZIP/PTH 容器，获取核心 Pickle 数据流"""
    try:
        if zipfile.is_zipfile(file_path):
            with zipfile.ZipFile(file_path, 'r') as zf:
                all_names = zf.namelist()
                candidates = [n for n in all_names if n.endswith('.pkl')]
                if not candidates:
                    candidates = [n for n in all_names if 'data' in n]
                if candidates:
                    target = candidates[0]
                else:
                    target = max(all_names, key=lambda x: zf.getinfo(x).file_size)
                return zf.read(target)
        else:
            with open(file_path, 'rb') as f:
                return f.read()
    except Exception as e:
        print(f"[-] Load Error: {e}")
        return None


def parse_ops(file_data):
    """使用 pickletools 解析为 opcode 列表，字段结构与 main.py 保持一致"""
    ops = []
    for opcode, arg, pos in pickletools.genops(file_data):
        ops.append({
            'name': opcode.name,
            'arg': arg,
            'pos': pos
        })
    return ops


def main():
    # ===== 修改这里可以换其他测试样本 =====
    sample_path = "dataset/malicious/evasion_pydoc_0.pkl"
    # =====================================

    print(f"[*] 正在测试 SSIR 生成: {sample_path}")

    # 1. 读取字节流
    file_data = load_smart_content(sample_path)
    if file_data is None:
        print("[-] 文件读取失败，退出")
        return

    # 2. 解析 opcode
    try:
        ops = parse_ops(file_data)
    except Exception as e:
        print(f"[-] 解析失败（可能为非标准字节导致 pickletools 崩溃）: {e}")
        return

    print(f"[*] 解析到 {len(ops)} 条 opcode")

    # 3. 创建虚拟机并运行（启用污点分析，确保记录污点链）
    vm = VirtualMachine(use_kb=True, use_taint=True)
    result = vm.run(ops)

    # 4. 打印三个关键字段
    print("\n=== op_history (操作码历史) ===")
    print(result.get("op_history"))

    print("\n=== stack_trace (栈变化轨迹) ===")
    if result.get("stack_trace"):
        for trace in result["stack_trace"]:
            print(trace)
    else:
        print("(空)")

    print("\n=== taint_chain_log (污点传播路径) ===")
    print(result.get("taint_chain_log"))

    # 5. 校验结果
    print("\n=== 校验结果 ===")
    has_op = bool(result.get("op_history"))
    has_stack = bool(result.get("stack_trace"))
    has_taint = bool(result.get("taint_chain_log"))

    print(f"op_history        : {'✅ 已生成' if has_op else '❌ 缺失'}")
    print(f"stack_trace       : {'✅ 已生成' if has_stack else '❌ 缺失'}")
    print(f"taint_chain_log   : {'✅ 已生成' if has_taint else '❌ 缺失'}")

    if has_op and has_stack and has_taint:
        print("\n🎉 阶段1完成：SSIR 原始数据三要素已全部生成。")
    else:
        print("\n⚠️ 阶段1未完成：请检查 vm.py 中是否已正确记录上述字段。")


if __name__ == "__main__":
    main()