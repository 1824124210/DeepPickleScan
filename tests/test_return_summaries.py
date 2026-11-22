# -*- coding: utf-8 -*-
"""有限返回摘要并入主引擎后的回归测试。

覆盖：
1. 原型 ``fixed_knowledge_v1/test_recovery.py`` 的 5 例（搬到主引擎，改用 ``vm.call_log``）；
2. ``summary_mode="none"`` 不引入任何摘要行为（与合并前一致）；
3. C1 场景：opaque 目标被摘要还原后，状态不能是 incomplete。

所有 pickle 都由 ``summary_fixtures`` 用固定常量当场构造，不读取数据集，不执行样本。
"""

import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.parser import PickleParser
from core.sim_env import MockObject
from core.vm import TaintedObject, UnknownValue, VirtualMachine
from summary_fixtures import call, cases, glob, locate, memo, partial, value


def scan(data, mode="composed"):
    parser = PickleParser(io.BytesIO(data))
    assert parser.parse(), parser.parse_error
    vm = VirtualMachine(summary_mode=mode)
    result = vm.run(parser.ops)
    return vm, result


def knowledge(vm):
    """Serialize the modelled knowledge so two VMs can be compared."""
    return sorted((module, name, obj.name, bool(obj.is_dangerous))
                  for module, mod in vm.env.items()
                  for name, obj in mod.attributes.items())


class ReturnSummaryTests(unittest.TestCase):

    # ---- 1. 原型 test_recovery.py 的 5 例 ---------------------------------
    def test_all_modes_same_knowledge(self):
        # 与原型一致的部分：lookup 与 composed 的知识必须完全相同。
        self.assertEqual(knowledge(VirtualMachine(summary_mode="lookup")),
                         knowledge(VirtualMachine(summary_mode="composed")))
        # 刻意偏离原型的一处：none 模式不补 builtins.len/str/getattr，
        # 因为补了会改变合并前的状态判定（合并要求 none 与旧行为逐位相同）。
        none_kb = knowledge(VirtualMachine(summary_mode="none"))
        self.assertNotIn(("builtins", "len", "builtins.len", False), none_kb)
        self.assertIn(("builtins", "len", "builtins.len", False),
                      knowledge(VirtualMachine(summary_mode="composed")))

    def test_no_leaf_call_in_reference_controls(self):
        for name, case in cases().items():
            if "reference" in name:
                with self.subTest(name=name):
                    vm, result = scan(case["data"])
                    self.assertFalse(any(c["target"] in ("builtins.eval", "builtins.len")
                                         for c in vm.call_log))
                    # 6.1 起：只持有危险对象会产生 kind="reference" 的 finding（fail-closed），
                    # 但不应出现 kind="call" 的 finding（真的调用）。原断言已放宽。
                    self.assertFalse(any("builtins.eval" in f["sink"] and f.get("kind") == "call"
                                         for f in result["findings"]))

    def test_unknown_summary_is_not_resolved(self):
        for name in ("unknown_lookup_reference", "unknown_lookup_called", "unsupported_module_return"):
            with self.subTest(name=name):
                vm, result = scan(cases()[name]["data"])
                self.assertEqual(result["analysis_status"], "incomplete")
                # 9.2 起：解析器还原不了目标时记 UNRESOLVED_CALL_TARGET（原来是
                # SUMMARY_PRECONDITION_UNMET），因为这是"未解析的调用目标"而不是"摘要前提不满足"。
                self.assertIn("UNRESOLVED_CALL_TARGET", result["reason_codes"])

    def test_changed_constant_and_memo_index(self):
        # 这些常量与 memo 下标都没在固定控制集里用过。
        target = locate("builtins.eval") + b"q\x070h\x07"
        vm, result = scan(b"\x80\x02" + call(target, value("6 * 7")) + b".")
        self.assertEqual(vm.call_log[-1]["target"], "builtins.eval")
        self.assertEqual(vm.call_log[-1]["args"], ["6 * 7"])
        # 9.2 起：pydoc.locate 本身不再产生 call finding（解析器不是 sink），
        # 只剩还原出来的那次实际调用 -> 1 条。
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["sink"], "builtins.eval")

    def test_bound_argument_order_without_execution(self):
        expr = call(partial(partial(glob("builtins", "len"), value("first")),
                            value("second")), value("third"))
        vm, _ = scan(b"\x80\x02" + expr + b".")
        self.assertEqual(vm.call_log[-1]["target"], "builtins.len")
        self.assertEqual(vm.call_log[-1]["args"], ["first", "second", "third"])

    # ---- 2. none 模式不引入任何摘要行为 -----------------------------------
    def test_none_mode_keeps_pre_merge_behaviour(self):
        vm, result = scan(cases()["lookup_call_eval"]["data"], mode="none")
        # 没有摘要 → pydoc.locate 仍是未知调用，最后的 target 不是 builtins.eval。
        self.assertNotEqual(vm.call_log[-1]["target"], "builtins.eval")
        self.assertEqual(vm.summary_catalog, {})
        self.assertEqual(result["analysis_status"], "incomplete")
        self.assertNotIn("SUMMARY_PRECONDITION_UNMET", result["reason_codes"])
        self.assertFalse(any("summary:" in str(u.get("resolved_by", ""))
                             for u in result.get("unknowns", [])))

    # ---- 3. C1：opaque 目标被摘要还原后不能残留 incomplete -----------------
    def test_opaque_target_resolved_by_summary_is_complete(self):
        vm = VirtualMachine(summary_mode="composed")
        # 手工构造"opaque 返回值被当作被调对象"的栈：真实字节里这种组合很少见，
        # 但 a4b 的判定正是这个形状，这里直接测这段顺序。
        opaque_target = TaintedObject(MockObject("pydoc.locate"), is_tainted=False,
                                      source_info="opaque-return", resolution="unresolved",
                                      opaque=True)
        vm.stack = [opaque_target, TaintedObject(("builtins.len",))]
        vm.current_op = {"name": "REDUCE", "pos": 0}
        vm.handle_reduce(None)
        self.assertEqual(vm.analysis_status, "complete")
        self.assertNotIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.resolved_reason_codes)
        top = vm.stack[-1].value
        self.assertIsInstance(top, MockObject)
        self.assertEqual(top.name, "builtins.len")

    def test_opaque_target_without_summary_stays_incomplete(self):
        # 反面对照：同样形状但在 none 模式下，a4b 的判定必须原样保留。
        vm = VirtualMachine(summary_mode="none")
        opaque_target = TaintedObject(MockObject("pydoc.locate"), is_tainted=False,
                                      source_info="opaque-return", resolution="unresolved",
                                      opaque=True)
        vm.stack = [opaque_target, TaintedObject(("builtins.len",))]
        vm.current_op = {"name": "REDUCE", "pos": 0}
        vm.handle_reduce(None)
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)


class ModeArgumentTests(unittest.TestCase):
    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValueError):
            VirtualMachine(summary_mode="bogus")

    def test_default_mode_is_none(self):
        self.assertEqual(VirtualMachine().summary_mode, "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
