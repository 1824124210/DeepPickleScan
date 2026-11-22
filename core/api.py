"""Unified read-only entry point for the two engines.

``scan_bytes(data, engine=..., ...)`` 只做静态分析：解析 opcode、跑栈机/状态机，
**绝不加载这些字节**，也不 import 被建模的库。

- ``engine="base"``：``core/vm.py`` 的 ``VirtualMachine``（``summary_mode`` 生效）。
- ``engine="state"``：``core/state_engine.py`` 的 ``StateVM``（``summary_mode`` 不生效，
  它的模式由 ``state_mode`` 决定，默认 ``"state"``）。

返回结构与 ``VirtualMachine.run()`` 的 ``scan_result`` 一致：固定 19 个键，
引擎没产出的键填 ``None``；引擎特有的额外字段不带出（需要时直接用引擎对象）。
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
               knowledge=None, timeout_s=None):
    """Analyse pickle bytes with one engine; never loads the pickle.

    ``data`` 必须是 bytes（不接受路径，避免把"扫目录"和"扫字节"混在一起）。
    解析失败时返回 ``analysis_status="invalid"``、``reason_codes=["PARSE_FAILED"]``。
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("scan_bytes expects bytes, got %s" % type(data).__name__)
    if engine not in ENGINES:
        raise ValueError("engine must be one of %r" % (ENGINES,))

    parser = PickleParser(io.BytesIO(bytes(data)))
    if not parser.parse():
        return _invalid_result(parser)

    if engine == "base":
        vm = VirtualMachine(summary_mode=summary_mode, timeout_s=timeout_s)
    else:
        if knowledge is None:
            knowledge = default_knowledge()
        vm = StateVM(knowledge, mode=state_mode)

    raw = vm.run(parser.ops)
    return {key: raw.get(key) for key in SCAN_RESULT_KEYS}
