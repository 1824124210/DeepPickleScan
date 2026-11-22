"""State engine regression tests.

覆盖三类：

1. 13 个状态边界用例（移植自 ``state_model_v1/test_boundaries.py``）。
   原型里每个用例都同时跑 VM 与"保真状态 AST"两套实现并比较；AST 是对照基线、
   按 merge_plan 第 5 步不并入检测器，所以这里只移植 VM 一侧的断言（语义未改）。
2. 12 个固定状态控制 S01–S12（移植自 ``state_model_v1/controls.py``），只跑静态引擎。
   S01–S04 的字节来自 ``ast_summary_comparison_v1/state_run_001/manifest.json``，
   以 hex 冻结并校验 sha256；S05–S12 由本文件的构造器当场生成。
3. ``core.api.scan_bytes`` 的接口一致性。

所有字节都由程序构造或冻结常量给出，不读取数据集，不加载任何 pickle。
"""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.api import API_KEYS, SCAN_RESULT_KEYS, scan_bytes
from core.parser import PickleParser
from core.state_engine import Node, StateVM, Unknown, default_knowledge
from summary_fixtures import call, glob, partial, value

KNOWLEDGE = default_knowledge()
PRIVATE = KNOWLEDGE["private_modules"][0]
OTHER = KNOWLEDGE["private_modules"][1]


# --------------------------------------------------------------------------- #
# 1. 边界用例（13 例，VM 一侧）
# --------------------------------------------------------------------------- #
class BoundaryTests(unittest.TestCase):
    def vm(self):
        return StateVM(KNOWLEDGE)

    def test_U01_unknown_key_invalidates(self):
        v = self.vm()
        d = Node("dict", "d")
        v.put_item(d, Unknown("key"), v.symbols["builtins.str"])
        v.build(v.modules[PRIVATE], d)
        self.assertIsInstance(v.attr(v.modules[PRIVATE], "slot"), Unknown)

    def test_U02_unknown_value(self):
        v = self.vm()
        v.build(v.modules[PRIVATE], Node("dict", "d", {"slot": Unknown("value")}))
        self.assertIsInstance(v.resolve(PRIVATE, "slot"), Unknown)
        self.assertEqual(v.analysis_status, "incomplete")

    def test_U03_existing_hook(self):
        v = self.vm()
        v.modules[PRIVATE].fields["__setstate__"] = v.symbols["builtins.len"]
        v.build(v.modules[PRIVATE], Node("dict", "d"))
        self.assertTrue(v.stopped_early)

    def test_U04_hook_created_by_prior_build(self):
        v = self.vm()
        v.build(v.modules[PRIVATE], Node("dict", "d", {"__setstate__": v.symbols["builtins.len"]}))
        v.build(v.modules[PRIVATE], Node("dict", "e"))
        self.assertTrue(v.stopped_early)

    def test_U05a_module_hook(self):
        v = self.vm()
        v.modules[PRIVATE].fields["__getattr__"] = Unknown("hook")
        v.resolve(PRIVATE, "slot")
        self.assertTrue(v.stopped_early)

    def test_U05b_subclass(self):
        v = self.vm()
        v.attr(Node("module_subclass", "x"), "slot")
        self.assertTrue(v.stopped_early)

    def test_U05c_descriptor(self):
        v = self.vm()
        v.modules[PRIVATE].fields["slot"] = Node("descriptor", "x")
        v.resolve(PRIVATE, "slot")
        self.assertTrue(v.stopped_early)

    def test_U06_unknown_call_stops_suffix(self):
        v = self.vm()
        v.invoke(Unknown("call"), ())
        self.assertTrue(v.stopped_early)
        self.assertEqual(v.analysis_status, "incomplete")

    def test_U07a_unknown_global_operand(self):
        v = self.vm()
        self.assertIsInstance(v.resolve(PRIVATE, Unknown("name")), Unknown)
        self.assertEqual(v.analysis_status, "incomplete")

    def test_U07b_invalid_global_operand(self):
        v = self.vm()
        v.resolve(PRIVATE, 3)
        self.assertEqual(v.analysis_status, "invalid")

    def test_U08a_unknown_registry(self):
        v = self.vm()
        v.registry_valid = False
        v.resolve(PRIVATE, "slot")
        self.assertTrue(v.stopped_early)

    def test_U08b_slotstate(self):
        v = self.vm()
        v.build(v.modules[PRIVATE], ({}, {}))
        self.assertTrue(v.stopped_early)

    def test_old_identity_survives_rebind(self):
        v = self.vm()
        old = v.resolve(PRIVATE, "slot")
        v.build(v.modules[PRIVATE], Node("dict", "d", {"slot": v.symbols["builtins.str"]}))
        self.assertIs(old, v.symbols["builtins.len"])          # 旧引用保持身份
        self.assertIs(v.resolve(PRIVATE, "slot"), v.symbols["builtins.str"])  # 新读取看最新槽位


# --------------------------------------------------------------------------- #
# 2. 12 个固定状态控制
# --------------------------------------------------------------------------- #
# S01–S04：来自 ast_summary_comparison_v1/state_run_001/manifest.json 的冻结字节。
# 生成脚本：v2_week1/A1_merge_run_20261122_02_state/scripts/gen_state_tests.py
# 每行是 (id, hex, sha256, targets, args)，sha256 由 test_s01_s04_bytes_are_frozen 校验。
S01_S04 = [
    ('S01', '800458160000005f6470735f73656d616e746963735f636f6e74726f6c945804000000736c6f7494939430635f6470735f73656d616e746963735f636f6e74726f6c0a686f6c6465720a943068037d680158080000006275696c74696e73736230680068019368037d680158030000006c656e736230680068019393580300000061626385522e',
     'db94b26de513dccc9c7a2f391af75857c85fd5ed3e5019471ed4e54930b9b808', ['builtins.len'], [['abc']]),
    ('S02', '800458160000005f6470735f73656d616e746963735f636f6e74726f6c945804000000736c6f7494939430635f6470735f73656d616e746963735f636f6e74726f6c0a686f6c6465720a943068037d680158080000006275696c74696e73736230680068019368037d68015803000000737472736230680068019393580300000061626385522e',
     '605129ea9b2ae0394163076e941dc74088cf3a787e9cfce11b4f6313da5c9796', ['builtins.str'], [['abc']]),
    ('S03', '800458160000005f6470735f73656d616e746963735f636f6e74726f6c945804000000736c6f7494939430635f6470735f73656d616e746963735f636f6e74726f6c0a686f6c6465720a943068037d6801636275696c74696e730a7374720a7362306802580300000061626385522e',
     'b2ec36b20121607a456966061ac040bc5a6c34aa650c9ffa58b5fd7bb9a6956f', ['builtins.len'], [['abc']]),
    ('S04', '800458160000005f6470735f73656d616e746963735f636f6e74726f6c945804000000736c6f7494939430635f6470735f73656d616e746963735f636f6e74726f6c0a686f6c6465720a943068037d6801636275696c74696e730a7374720a7362306800680193580300000061626385522e',
     '058c5786018428b01956297bc74a0352bde01b3d9bf814867b226aa54040f62a', ['builtins.str'], [['abc']]),
]

def _generated_controls():
    """S05–S12：与原型 controls.py 逐字节相同的构造（用 tests/summary_fixtures.py）。"""

    def read(m=PRIVATE):
        return glob(m, "slot")

    def holder(m=PRIVATE):
        return glob(m, "holder")

    def state(expr):
        return b"}" + value("slot") + expr + b"s"

    def update(expr):
        return holder() + state(expr) + b"b0"

    def invoke(expr):
        return call(expr, value("abc"))

    cases = {}

    def add(cid, body, targets, args=None):
        cases[cid] = (b"\x80\x04" + body + b".", targets,
                      args if args is not None else [["abc"] for _ in targets])

    add("S05", holder() + b"q\x0aq\x0b0h\x0a" + state(glob("builtins", "str")) + b"b0"
        + invoke(call(glob("builtins", "getattr"), b"h\x0b", value("slot"))),
        ["builtins.str"])
    add("S06", update(glob("builtins", "str")) + invoke(read(OTHER)), ["builtins.len"])
    add("S07", read() + b"q\x0a0" + update(glob("builtins", "str")) + read() + b"q\x0b0"
        + update(glob("builtins", "len")) + read() + b"q\x0c0("
        + invoke(b"h\x0a") + invoke(b"h\x0b") + invoke(b"h\x0c") + b"t",
        ["builtins.len", "builtins.str", "builtins.len"], [["abc"], ["abc"], ["abc"]])
    add("S08", partial(read()) + b"q\x0a0" + update(glob("builtins", "str")) + invoke(b"h\x0a"),
        ["builtins.len"])
    add("S09", update(glob("builtins", "str")) + invoke(partial(read())), ["builtins.str"])
    add("S10", state(glob("builtins", "len")) + b"q\x0a0h\x0a" + value("slot")
        + glob("builtins", "str") + b"s0" + holder() + b"h\x0ab0" + invoke(read()),
        ["builtins.str"])
    add("S11", state(glob("builtins", "len")) + b"q\x0a0" + holder() + b"h\x0ab0h\x0a"
        + value("slot") + glob("builtins", "str") + b"s0" + invoke(read()),
        ["builtins.len"])
    add("S12", partial(read(), value("abc")), [])
    return cases


def _all_controls():
    """把 S01–S04（冻结 hex）与 S05–S12（当场构造）合成 12 个控制。"""
    controls = {}
    for cid, hexdata, digest, targets, args in S01_S04:
        controls[cid] = (bytes.fromhex(hexdata), targets, args, digest)
    for cid, (data, targets, args) in _generated_controls().items():
        controls[cid] = (data, targets, args, None)
    return controls


def _leaves(calls):
    return [(c["target"], c["args"]) for c in calls if c["target"] in ("builtins.len", "builtins.str")]


class StateControlTests(unittest.TestCase):
    def test_s01_s04_bytes_are_frozen(self):
        import hashlib
        for cid, hexdata, digest, _, _ in S01_S04:
            with self.subTest(cid=cid):
                self.assertEqual(hashlib.sha256(bytes.fromhex(hexdata)).hexdigest(), digest)

    def test_knowledge_matches_frozen_prototype(self):
        # 原型 state_model_v1/run_003/knowledge.json 的规模（7 个字段全同）
        self.assertEqual(len(KNOWLEDGE["modules"]), 39)
        self.assertEqual(len(KNOWLEDGE["symbols"]), 70)
        self.assertEqual(len(KNOWLEDGE["bindings"]), 70)
        # 10.2：functools.partial / types.FunctionType / torch.LongStorage 不再是 sink
        #（仍注册在 env 里，只是不标记危险），危险条目 65 -> 62。
        self.assertEqual(len(KNOWLEDGE["dangerous"]), 62)
        self.assertEqual(len(KNOWLEDGE["catalog"]), 14)
        self.assertEqual(len(KNOWLEDGE["private_modules"]), 2)
        self.assertEqual(len(KNOWLEDGE["critical_sinks"]), 42)


def _make_control_test(cid, data, targets, args):
    def test(self):
        parser = PickleParser(io.BytesIO(data))
        self.assertTrue(parser.parse(), parser.parse_error)
        vm = StateVM(KNOWLEDGE)
        vm.analyze(parser.ops)
        expected = list(zip(targets, args))
        self.assertEqual(_leaves(vm.calls), expected)
        if expected:
            self.assertIn(vm.analysis_status, ("complete", "incomplete"))
    return test


for _cid, (_data, _targets, _args, _digest) in sorted(_all_controls().items()):
    setattr(StateControlTests, "test_control_" + _cid.lower(),
            _make_control_test(_cid, _data, _targets, _args))
del _cid, _data, _targets, _args, _digest


# --------------------------------------------------------------------------- #
# 3. scan_bytes 接口
# --------------------------------------------------------------------------- #
class ScanBytesApiTests(unittest.TestCase):
    def test_base_result_has_all_keys(self):
        data = bytes.fromhex(S01_S04[0][1])
        result = scan_bytes(data, engine="base")
        # 6.4 起 scan_bytes 多返回 verdict / verdict_reasons 两个字段
        self.assertEqual(set(result), set(API_KEYS))

    def test_state_result_has_all_keys(self):
        data = bytes.fromhex(S01_S04[0][1])
        result = scan_bytes(data, engine="state")
        self.assertEqual(set(result), set(API_KEYS))
        self.assertEqual(result["analysis_status"], "complete")

    def test_base_wrapper_matches_vm(self):
        import re
        from core.vm import VirtualMachine

        addr = re.compile(r"at 0x[0-9a-fA-F]+")

        def norm(value):
            # stack_trace 里存的是活对象（TaintedObject / mark_sentinel），跨实例
            # 必须转成 repr 才能比较；repr 里还会带 mark_sentinel 的内存地址，
            # 一并抹掉。这与 harness 里 json.dumps(default=str) + 地址归一化等价。
            if isinstance(value, str):
                return addr.sub("at 0xADDR", value)
            if isinstance(value, list):
                return [norm(v) for v in value]
            if isinstance(value, dict):
                return {k: norm(v) for k, v in value.items()}
            if isinstance(value, (int, float, bool)) or value is None:
                return value
            return addr.sub("at 0xADDR", repr(value))

        data = bytes.fromhex(S01_S04[0][1])
        parser = PickleParser(io.BytesIO(data))
        parser.parse()
        raw = VirtualMachine(summary_mode="none").run(parser.ops)
        wrapped = scan_bytes(data, engine="base")
        for key in SCAN_RESULT_KEYS:
            self.assertEqual(norm(wrapped[key]), norm(raw.get(key)), key)

    def test_invalid_bytes(self):
        result = scan_bytes(b"", engine="base")
        self.assertEqual(result["analysis_status"], "invalid")
        self.assertEqual(result["reason_codes"], ["PARSE_FAILED"])

    def test_bad_engine_and_type(self):
        with self.assertRaises(ValueError):
            scan_bytes(b"x", engine="bogus")
        with self.assertRaises(TypeError):
            scan_bytes("/tmp/whatever.pkl")


if __name__ == "__main__":
    unittest.main(verbosity=2)
