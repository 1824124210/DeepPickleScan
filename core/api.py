"""Unified read-only entry point for the two engines, plus the three-valued verdict.

判定策略（论文「支持域与判定策略」一节的依据，改这里必须同步改论文）
=====================================================================

输入是一个 pickle 字节流（含 zip 里的若干流），本模块只做**静态**分析：解析 opcode、
跑栈机 / 状态机，绝不加载这些字节，也不 import 被建模的库。输出三值之一：

``MALICIOUS``
    至少一个 ``kind="call"`` 的危险 finding，即：在支持域内还原出了对危险目标的
    实际调用（finding 里带 sink、实参摘要、opcode 与偏移）。

``UNRESOLVED``
    没有上面那种 finding，但存在下列任一情况（fail-closed：只要拿不到确定结论就不
    放行）：
      1. ``analysis_status`` 不等于 ``"complete"``（incomplete / invalid / error / timeout
         以及以后新增的任何状态），reason 记 ``status_<值>``；
      2. 调用了未建模的可调用对象（reason ``UNRESOLVED_CALL_TARGET``）；
      3. 出现不支持的 opcode（reason ``UNSUPPORTED_OPCODE``）；
      4. 触发资源上限（reason ``RESOURCE_LIMIT_*``）；
      5. 存在 ``kind="reference"`` 的危险 finding（只取得危险对象、没有调用它）。

``CLEAN``
    以上都不成立：所有调用都落在已建模的集合内，且没有只引用不调用的危险对象。

保证只在支持域内陈述：``CLEAN`` 只能推出"支持域内没有对建模集合之外对象的调用"，
不能推出"文件无害"。``verdict_reasons`` 列出**全部**触发原因（不是只列第一个），
便于审稿人核对每一处判定依据。

返回结构与 ``VirtualMachine.run()`` 的 ``scan_result`` 一致（19 个字段，缺失填 ``None``），
另外追加 ``verdict`` 与 ``verdict_reasons`` 两个字段。
"""
import io

from .parser import PickleParser
from .state_engine import StateVM, default_knowledge
from .vm import VirtualMachine

ENGINES = ("base", "state")

# 与 core/vm.py 的 scan_result 初始键 + _finalize()/run() 写入的键一致
SCAN_RESULT_KEYS = (
    "is_dangerous", "sink", "detail", "reason_code", "unsupported_module", "unsupported_op",
    "reason_codes", "analysis_status", "findings", "unknowns", "stopped_early",
    "reason_details", "status_detail", "pending_unknowns", "resolved_unknowns",
    "resolved_reason_codes", "op_history", "stack_trace", "taint_chain_log",
)

# scan_bytes 实际返回的键 = scan_result 的 19 个 + 两个判定字段
API_KEYS = SCAN_RESULT_KEYS + ("verdict", "verdict_reasons")

VERDICTS = ("MALICIOUS", "UNRESOLVED", "CLEAN")

# 这些 reason code 单独出现就足以判 UNRESOLVED（status 不是 incomplete 时也要拦）
UNRESOLVED_CODES = ("UNRESOLVED_CALL_TARGET", "UNSUPPORTED_OPCODE")


def _finding_kind(finding):
    return (finding or {}).get("kind") or "call"


def verdict(scan_result):
    """按模块文档字符串里的规则返回 ``(verdict, reasons)``。

    ``reasons`` 是**全部**触发原因（去重、保持发现顺序），不是只列第一条。
    """
    result = scan_result or {}
    findings = list(result.get("findings") or [])
    calls = [f for f in findings if _finding_kind(f) == "call"]
    refs = [f for f in findings if _finding_kind(f) != "call"]
    codes = list(result.get("reason_codes") or [])
    status = result.get("analysis_status")

    reasons = []
    for finding in calls:
        reasons.append("dangerous_call:%s" % finding.get("sink"))
    # 9.1：任何不等于 complete 的状态都判 UNRESOLVED（fail-closed），
    # 包括 invalid / error / timeout 以及以后新增的状态。
    if status and status != "complete":
        reasons.append("status_%s" % status)
    for code in codes:
        if code in UNRESOLVED_CODES or str(code).startswith("RESOURCE_LIMIT_"):
            reasons.append("reason:%s" % code)
    for finding in refs:
        reasons.append("reference_only:%s" % finding.get("sink"))

    seen = set()
    unique = [r for r in reasons if not (r in seen or seen.add(r))]

    if calls:
        return "MALICIOUS", unique
    if unique:
        return "UNRESOLVED", unique
    return "CLEAN", unique


def _invalid_result(parser):
    result = {key: None for key in SCAN_RESULT_KEYS}
    result.update({
        "is_dangerous": False,
        "analysis_status": "invalid",
        "reason_codes": ["PARSE_FAILED"],
        "reason_code": "PARSE_FAILED",
        "status_detail": parser.parse_error,
        "findings": [],
        "unknowns": [],
        "stopped_early": True,
        "op_history": [],
        "stack_trace": [],
        "taint_chain_log": [],
    })
    return result


def scan_bytes(data, engine="base", summary_mode="none", state_mode="state",
               knowledge=None, timeout_s=None, limits=None, model_kb=None):
    """Analyse pickle bytes with one engine; never loads the pickle.

    ``data`` 必须是 bytes（不接受路径，避免把"扫目录"和"扫字节"混在一起）。
    ``limits`` 可覆盖资源上限（见 ``core.vm.DEFAULT_LIMITS``），两个引擎共用同一套。
    解析失败时返回 ``analysis_status="invalid"``、``reason_codes=["PARSE_FAILED"]``。
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("scan_bytes expects bytes, got %s" % type(data).__name__)
    if engine not in ENGINES:
        raise ValueError("engine must be one of %r" % (ENGINES,))

    parser = PickleParser(io.BytesIO(bytes(data)))
    if not parser.parse():
        result = _invalid_result(parser)
        result["verdict"], result["verdict_reasons"] = verdict(result)
        return result

    if engine == "base":
        vm = VirtualMachine(summary_mode=summary_mode, timeout_s=timeout_s, limits=limits,
                            model_kb=model_kb)
    else:
        if knowledge is None:
            knowledge = default_knowledge()
        vm = StateVM(knowledge, mode=state_mode, limits=limits)

    raw = vm.run(parser.ops)
    result = {key: raw.get(key) for key in SCAN_RESULT_KEYS}
    result["verdict"], result["verdict_reasons"] = verdict(result)
    return result
