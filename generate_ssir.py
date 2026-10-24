# generate_ssir.py
# 作用：将 ASM 扫描结果转化为结构化语义中间表示（SSIR）
# 输入：vm.run() 返回的结果字典
# 输出：可以直接喂给 LLM 的 JSON 结构

import json


def clean_str(s):
    """清理字符串中的内部标记 [T] [C] [DANGER]"""
    if s is None:
        return None
    return str(s).replace("[T]", "").replace("[C]", "").replace("[DANGER]", "").strip()


def clean_obj(obj):
    """把 TaintedObject 或 MockObject 转成干净字符串"""
    if hasattr(obj, 'value'):
        raw = str(obj.value)
    else:
        raw = str(obj)

    # 清理内部标记
    raw = raw.replace("[T]", "").replace("[C]", "").replace("[DANGER]", "").strip()
    return raw


def generate_ssir(scan_result):
    """
    生成 SSIR JSON
    """
    ssir = {
        "opcode_summary": _build_opcode_summary(scan_result.get("op_history", [])),
        "critical_stack_trace": _build_stack_trace(scan_result.get("stack_trace", [])),
        "taint_path": _build_taint_path(scan_result.get("taint_chain_log", [])),
        "final_detection": {
            "is_dangerous": scan_result.get("is_dangerous", False),
            "sink": clean_str(scan_result.get("sink", None)),
            "detail": clean_str(scan_result.get("detail", None)),
        }
    }
    return ssir


def _build_opcode_summary(op_history):
    """压缩操作码历史，去掉 MEMOIZE 等噪声"""
    # 去掉纯存储/协议类指令，保留语义关键指令
    noise = {'MEMOIZE', 'FRAME', 'PROTO'}
    important = [op for op in op_history if op not in noise]

    # 如果过滤后为空，则回退到原始列表
    if len(important) == 0:
        important = op_history

    return important


def _build_stack_trace(stack_trace):
    """提取最关键的栈变化，过滤掉无意义指令和内部标记"""
    critical = []

    # 这些指令本身不改变语义，直接跳过
    skip_ops = {'MEMOIZE', 'FRAME', 'PROTO'}

    for step in stack_trace:
        opcode = step.get("opcode")
        if opcode in skip_ops:
            continue

        before = step.get("before_stack", [])
        after = step.get("after_stack", [])

        # 关键步骤：栈发生了变化，或者出现了危险标记
        before_str = str(before)
        after_str = str(after)

        if before != after or "[DANGER]" in before_str or "[DANGER]" in after_str:
            critical.append({
                "opcode": opcode,
                "arg": step.get("arg"),
                "before_stack": [clean_obj(x) for x in before],
                "after_stack": [clean_obj(x) for x in after],
            })

    # 只保留最后 5 条关键变化，避免过长
    return critical[-5:]


def _build_taint_path(taint_chain_log):
    """清洗污点链，转成 LLM 易懂的描述"""
    clean_path = []
    for entry in taint_chain_log:
        clean_path.append({
            "step": entry.get("step"),
            "called_function": clean_str(entry.get("func", "")),
            "tainted_argument": clean_str(entry.get("tainted_arg", "")),
            "source": clean_str(entry.get("source", "Unknown")),
        })
    return clean_path


# 使用示例
if __name__ == "__main__":
    from core.vm import VirtualMachine
    import pickle

    # 读取解析好的 ops 运行
    from test_ssir import load_smart_content, parse_ops

    path = "dataset/malicious/evasion_pydoc_0.pkl"
    data = load_smart_content(path)
    ops = parse_ops(data)

    vm = VirtualMachine(use_kb=True, use_taint=True)
    result = vm.run(ops)

    ssir_json = generate_ssir(result)

    print(json.dumps(ssir_json, indent=2, ensure_ascii=False))