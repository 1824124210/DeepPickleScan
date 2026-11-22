"""A2 验收测试：统一调用门控、资源上限、三值判定。

所有字节都由本文件用固定常量构造（不读取数据集、不加载任何 pickle）。
调用路径的 reference 用例一律是"同一段前置字节、去掉最后的调用 opcode"，
因为 reference 只可能来自 GLOBAL / STACK_GLOBAL / GETATTR 取得对象。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.api import API_KEYS, verdict, scan_bytes
from core.state_engine import default_knowledge
from core.vm import DEFAULT_LIMITS, VirtualMachine

PROTO2 = b"\x80\x02"
STOP = b"."
EVAL = b"cbuiltins\neval\n"          # GLOBAL builtins.eval（KB 里的危险条目）
OS_SYSTEM = b"cos\nsystem\n"          # GLOBAL os.system（KB 里的危险条目）
ONE_PLUS_2 = b"X\x05\x00\x00\x001 + 2"   # BINUNICODE "1 + 2"
TUPLE1 = b"\x85"


def run_base(data, **kwargs):
    return scan_bytes(data, engine="base", **kwargs)


def run_state(data, **kwargs):
    return scan_bytes(data, engine="state", knowledge=default_knowledge(), **kwargs)


# --------------------------------------------------------------------------- #
# 6.1 / 6.2 调用路径：每条路径一个 call + 一个 reference
# --------------------------------------------------------------------------- #
class CallPathTests(unittest.TestCase):
    def assert_call(self, result, via):
        days = result
        self.assertEqual(result["verdict"], "MALICIOUS", result["verdict_reasons"])
        kinds = [(f.get("kind"), f.get("via")) for f in result["findings"]]
        self.assertIn(("call", via), kinds)

    def test_reduce_call(self):
        data = PROTO2 + EVAL + ONE_PLUS_2 + TUPLE1 + b"R" + STOP
        self.assert_call(run_base(data), "REDUCE")

    def test_reduce_reference(self):
        result = run_base(PROTO2 + EVAL + STOP)
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertEqual([f["kind"] for f in result["findings"]], ["reference"])
        self.assertFalse(result["is_dangerous"])

    def test_inst_call(self):
        # INST: MARK, 参数, 'os system' 作为 opcode 参数
        data = PROTO2 + b"(X\x05\x00\x00\x001 + 2ios\nsystem\no" + STOP
        self.assert_call(run_base(data), "INST")

    def test_obj_call(self):
        # OBJ: 类对象在 MARK 之下
        data = PROTO2 + OS_SYSTEM + b"(X\x05\x00\x00\x001 + 2o" + STOP
        self.assert_call(run_base(data), "OBJ")

    def test_obj_reference(self):
        result = run_base(PROTO2 + OS_SYSTEM + STOP)
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertIn("reference_only:os.system", result["verdict_reasons"])

    def test_newobj_call(self):
        data = PROTO2 + OS_SYSTEM + ONE_PLUS_2 + TUPLE1 + b"\x81" + STOP
        self.assert_call(run_base(data), "NEWOBJ")

    def test_newobj_reference(self):
        result = run_base(PROTO2 + OS_SYSTEM + ONE_PLUS_2 + TUPLE1 + STOP)
        self.assertEqual(result["verdict"], "UNRESOLVED")

    def test_newobj_ex_call(self):
        data = PROTO2 + OS_SYSTEM + ONE_PLUS_2 + TUPLE1 + b"}" + b"\x92" + STOP
        self.assert_call(run_base(data), "NEWOBJ_EX")

    def test_build_setstate_call(self):
        # 先用一次 BUILD 把 __setstate__ 放进实例属性，再用第二次 BUILD 触发调用
        state = b"}" + b"\x8c\x0c__setstate__" + OS_SYSTEM + b"s"
        data = PROTO2 + b"cos\nenviron\n" + state + b"b" + b"}" + b"b" + STOP
        self.assert_call(run_base(data), "BUILD_SETSTATE")

    def test_stack_global_reference(self):
        # STACK_GLOBAL 取对象、不调用： builtins  eval 
        data = PROTO2 + b"\x8c\x08builtins\x8c\x04eval\x93" + STOP
        result = run_base(data)
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertEqual([f["kind"] for f in result["findings"]], ["reference"])
        self.assertEqual(result["findings"][0]["via"], "STACK_GLOBAL")

    def test_state_engine_has_kind(self):
        knowledge = default_knowledge()
        result = run_state(PROTO2 + b"cbuiltins\neval\n" + ONE_PLUS_2 + TUPLE1 + b"R" + STOP)
        self.assertEqual(result["verdict"], "MALICIOUS")
        self.assertTrue(all("kind" in f for f in result["findings"]))
        self.assertIn(result["verdict"], ("MALICIOUS", "UNRESOLVED"))


# --------------------------------------------------------------------------- #
# 6.3 资源上限：每个上限一个炸弹（用收紧的 limits，炸弹本身很小）
# --------------------------------------------------------------------------- #
class ResourceLimitTests(unittest.TestCase):
    def assert_limit(self, result, name):
        self.assertEqual(result["analysis_status"], "incomplete")
        self.assertIn("RESOURCE_LIMIT_" + name.upper(), result["reason_codes"])

    def test_max_ops(self):
        data = PROTO2 + b"\x88" * 200 + STOP
        self.assert_limit(run_base(data, limits={"max_ops": 100}), "max_ops")

    def test_max_stack_depth(self):
        data = PROTO2 + b"\x88" * 200 + STOP
        self.assert_limit(run_base(data, limits={"max_stack_depth": 50}), "max_stack_depth")

    def test_max_container_nesting(self):
        data = PROTO2 + b"\x88" + TUPLE1 * 40 + STOP
        result = run_base(data, limits={"max_container_nesting": 5})
        self.assert_limit(result, "max_container_nesting")

    def test_max_memo_entries(self):
        body = b""
        for i in range(40):
            body += b"\x88" + bytes([0x71, i])       # NEWTRUE, BINPUT i
        self.assert_limit(run_base(PROTO2 + body + STOP, limits={"max_memo_entries": 20}),
                          "max_memo_entries")

    def test_state_engine_memo_limit(self):
        # 6.x 遗留：state 引擎只登记 30 个 opcode，memo 炸弹要用 BININT1+BINPUT
        body = b"".join(b"K\x01" + bytes([0x71, i]) for i in range(40))
        result = run_state(PROTO2 + body + STOP, limits={"max_memo_entries": 20})
        self.assertIn("RESOURCE_LIMIT_MAX_MEMO_ENTRIES", result["reason_codes"])
        self.assertEqual(result["analysis_status"], "incomplete")

    def test_max_total_items(self):
        body = b"\x88" + TUPLE1 * 30
        self.assert_limit(run_base(PROTO2 + body + STOP, limits={"max_total_items": 10}),
                          "max_total_items")

    def test_nested_pickle_depth(self):
        # 外层 pickle 调用 _pickle.loads(内层字节)；把嵌套深度上限设成 0，第一层就该被拒。
        # 协议 4 + SHORT_BINBYTES（C）：装的是原始字节，不是文本
        inner = b"\x80\x02K\x01."                    # 内层：只是一个整数 1
        data = (b"\x80\x04" + b"c_pickle\nloads\nC" + bytes([len(inner)])
                + inner + TUPLE1 + b"R" + STOP)
        result = run_base(data, limits={"max_nested_pickle_depth": 0})
        self.assertIn("RESOURCE_LIMIT_MAX_NESTED_PICKLE_DEPTH", result["reason_codes"])
        self.assertEqual(result["analysis_status"], "incomplete")

    def test_nested_pickle_is_analysed_within_depth(self):
        # 深度允许时，内层能被静态解析（这里内层只是一个整数，不应产生 call finding）
        inner = b"\x80\x02K\x01."
        data = (b"\x80\x04" + b"c_pickle\nloads\nC" + bytes([len(inner)])
                + inner + TUPLE1 + b"R" + STOP)
        result = run_base(data, limits={"max_nested_pickle_depth": 1})
        self.assertNotIn("RESOURCE_LIMIT_MAX_NESTED_PICKLE_DEPTH", result["reason_codes"])
        # _pickle.loads 本身就是 sink，所以判定是 MALICIOUS；这里只证明内层被解析且没炸。
        self.assertEqual([f["sink"] for f in result["findings"]], ["_pickle.loads"])

    def test_limits_are_reported_in_hits(self):
        vm = VirtualMachine(limits={"max_ops": 5})
        vm.run(__import__("pickletools").genops(PROTO2 + b"\x88" * 20 + STOP) and
               [{"name": op.name, "arg": arg, "pos": pos}
                for op, arg, pos in __import__("pickletools").genops(PROTO2 + b"\x88" * 20 + STOP)])
        self.assertTrue(vm.limit_hits)
        self.assertEqual(vm.limit_hits[0]["limit"], "max_ops")
        self.assertIn("counts", vm.limit_hits[0])

    def test_unknown_limit_key_rejected(self):
        with self.assertRaises(ValueError):
            VirtualMachine(limits={"max_bogus": 1})

    def test_state_engine_shares_limits(self):
        result = run_state(PROTO2 + b"K\x01" * 200 + STOP, limits={"max_ops": 100})
        self.assertIn("RESOURCE_LIMIT_MAX_OPS", result["reason_codes"])

    def test_defaults_are_the_documented_ones(self):
        self.assertEqual(DEFAULT_LIMITS, {
            "max_ops": 500000,
            "max_stack_depth": 10000,
            "max_container_nesting": 64,
            "max_memo_entries": 500000,
            "max_total_items": 5000000,
            "max_nested_pickle_depth": 2,
        })


# --------------------------------------------------------------------------- #
# 6.4 三值判定
# --------------------------------------------------------------------------- #
class VerdictTests(unittest.TestCase):
    def test_malicious_examples(self):
        for data in (
            PROTO2 + EVAL + ONE_PLUS_2 + TUPLE1 + b"R" + STOP,
            PROTO2 + OS_SYSTEM + ONE_PLUS_2 + TUPLE1 + b"\x81" + STOP,
            PROTO2 + b"(X\x05\x00\x00\x001 + 2ios\nsystem\no" + STOP,
        ):
            self.assertEqual(run_base(data)["verdict"], "MALICIOUS")

    def test_unresolved_examples(self):
        cases = [
            PROTO2 + EVAL + STOP,                                    # reference only
            PROTO2 + b"cbuiltins\nno_such_symbol\n" + STOP,          # UNRESOLVED_GLOBAL
            PROTO2 + b"\x88" * 200 + STOP,                           # 资源上限
        ]
        self.assertEqual(run_base(cases[0])["verdict"], "UNRESOLVED")
        self.assertEqual(run_base(cases[1])["verdict"], "UNRESOLVED")
        self.assertEqual(run_base(cases[2], limits={"max_ops": 50})["verdict"], "UNRESOLVED")

    def test_clean_examples(self):
        for data in (
            PROTO2 + b"N" + STOP,                                    # None
            PROTO2 + b"K\x01" + STOP,                                # 1
            PROTO2 + b"}" + b"\x8c\x01a" + b"K\x02" + b"s" + STOP,    # {'a': 2}
        ):
            result = run_base(data)
            self.assertEqual(result["verdict"], "CLEAN", result["verdict_reasons"])
            self.assertEqual(result["verdict_reasons"], [])

    def test_reasons_include_everything(self):
        # 既有 reference，又有资源上限 → 两个原因都要列出
        data = PROTO2 + EVAL + b"\x88" * 200 + STOP
        result = run_base(data, limits={"max_ops": 50})
        self.assertEqual(result["verdict"], "UNRESOLVED")
        joined = " ".join(result["verdict_reasons"])
        self.assertIn("reference_only:builtins.eval", joined)
        self.assertIn("reason:RESOURCE_LIMIT_MAX_OPS", joined)

    def test_invalid_status_is_not_clean(self):
        # 9.1：SETITEM 的 key 不可哈希 -> VMError -> analysis_status="invalid"；
        # 旧实现只看 incomplete，会让它落到 CLEAN。
        data = PROTO2 + b"}" + b"]" + b"K\x01" + b"s" + STOP
        result = run_base(data)
        self.assertEqual(result["analysis_status"], "invalid")
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertIn("status_invalid", result["verdict_reasons"])

    def test_verdict_fields_present(self):
        result = run_base(PROTO2 + b"N" + STOP)
        self.assertEqual(set(result), set(API_KEYS))
        self.assertIn("verdict", result)
        self.assertIsInstance(result["verdict_reasons"], list)

    def test_pure_function(self):
        result = run_base(PROTO2 + EVAL + ONE_PLUS_2 + TUPLE1 + b"R" + STOP)
        self.assertEqual(verdict(result), (result["verdict"], result["verdict_reasons"]))

    def test_state_engine_verdicts(self):
        self.assertEqual(run_state(PROTO2 + b"cbuiltins\neval\n" + ONE_PLUS_2 + TUPLE1 + b"R" + STOP)["verdict"],
                         "MALICIOUS")
        self.assertEqual(run_state(PROTO2 + b"\x88" * 200 + STOP, limits={"max_ops": 50})["verdict"],
                         "UNRESOLVED")
        self.assertEqual(run_state(PROTO2 + b"K\x01" + STOP)["verdict"], "CLEAN")


# --------------------------------------------------------------------------- #
# 9.2 解析器语义：pydoc.locate / builtins.getattr / importlib.import_module 不是 sink
# --------------------------------------------------------------------------- #
class ResolverTests(unittest.TestCase):
    @staticmethod
    def located(dotted):
        payload = dotted.encode()
        return (b"c_pydoc\nlocate\nX" + len(payload).to_bytes(4, "little") + payload + b"\x85R")

    @staticmethod
    def imported(module):
        payload = module.encode()
        return (b"cimportlib\nimport_module\nX" + len(payload).to_bytes(4, "little")
                + payload + b"\x85R")

    def test_locate_unresolvable_stays_unresolved(self):
        # 默认 KB 的 env 里没有 pydoc 模块（`GLOBAL pydoc locate` 不可解析），
        # 所以 locate 只会走 UNRESOLVED_GLOBAL -> UNRESOLVED，绝不判 CLEAN。
        result = run_base(PROTO2 + self.located("os.system") + ONE_PLUS_2 + TUPLE1 + b"R" + STOP,
                          summary_mode="composed")
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertFalse(any(f["kind"] == "call" for f in result["findings"]))

    def test_import_module_then_getattr_then_call(self):
        data = (PROTO2 + b"cbuiltins\ngetattr\n" + self.imported("os")
                + b"X\x06\x00\x00\x00system" + b"\x86R"
                + ONE_PLUS_2 + TUPLE1 + b"R" + STOP)
        result = run_base(data, summary_mode="composed")
        self.assertEqual(result["verdict"], "MALICIOUS")
        self.assertIn("os.system", [f["sink"] for f in result["findings"]])

    def test_import_module_getattr_reference_only(self):
        data = (PROTO2 + b"cbuiltins\ngetattr\n" + self.imported("os")
                + b"X\x06\x00\x00\x00system" + b"\x86R" + STOP)
        result = run_base(data, summary_mode="lookup")
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertEqual([f["kind"] for f in result["findings"]], ["reference"])
        self.assertEqual(result["findings"][0]["sink"], "os.system")

    def test_none_mode_is_the_ablation_baseline(self):
        # none 模式不做解析：importlib.import_module 本身在 KB 的危险条目里 -> 直接算危险调用
        data = PROTO2 + self.imported("os") + STOP
        result = run_base(data, summary_mode="none")
        self.assertEqual(result["verdict"], "MALICIOUS")
        self.assertIn("importlib.import_module", [f["sink"] for f in result["findings"]])
        # 同样的字节在 composed 下不再产生 call finding（解析器不是 sink）
        composed = run_base(data, summary_mode="composed")
        self.assertEqual(composed["verdict"], "CLEAN")
        self.assertEqual(composed["findings"], [])


class LocateResolutionTests(unittest.TestCase):
    """10.1：pydoc.locate 在 lookup/composed 下必须能还原到 KB 里的目标。"""

    @staticmethod
    def located(dotted):
        payload = dotted.encode()
        return (b"cpydoc\nlocate\nX" + len(payload).to_bytes(4, "little") + payload + b"\x85R")

    @staticmethod
    def stack_located(module, name):
        return (b"\x8c" + bytes([len(module)]) + module.encode()
                + b"\x8c" + bytes([len(name)]) + name.encode() + b"\x93")

    def test_locate_then_call_is_malicious_with_resolved_sink(self):
        # 对应 evasion_pydoc.pth 的形状：locate('os.system')('echo EVASION_SUCCESS')
        arg = "echo EVASION_SUCCESS".encode()
        data = (PROTO2 + self.located("os.system")
                + b"X" + len(arg).to_bytes(4, "little") + arg + TUPLE1 + b"R" + STOP)
        result = run_base(data, summary_mode="composed")
        self.assertEqual(result["verdict"], "MALICIOUS")
        sinks = [f["sink"] for f in result["findings"]]
        self.assertIn("os.system", sinks)
        self.assertNotIn("pydoc.locate", sinks)
        detail = [f["detail"] for f in result["findings"] if f["sink"] == "os.system"][0]
        self.assertIn("echo EVASION_SUCCESS", str(detail))

    def test_locate_then_reference_is_unresolved_with_reference_finding(self):
        # 对应 evasion_pydoc_N.pkl 的形状：只 locate，不调用
        result = run_base(PROTO2 + self.located("os.system") + STOP, summary_mode="composed")
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertEqual([(f["kind"], f["sink"]) for f in result["findings"]],
                         [("reference", "os.system")])

    def test_stack_global_locate_resolves_too(self):
        data = (PROTO2 + self.stack_located("pydoc", "locate")
                + b"X\x09\x00\x00\x00os.system" + TUPLE1 + b"R" + STOP)
        result = run_base(data, summary_mode="lookup")
        self.assertEqual(result["verdict"], "UNRESOLVED")
        self.assertEqual([(f["kind"], f["sink"]) for f in result["findings"]],
                         [("reference", "os.system")])

    def test_none_mode_is_unchanged(self):
        data = PROTO2 + self.located("os.system") + STOP
        result = run_base(data, summary_mode="none")
        self.assertIn("pydoc.locate", [f["sink"] for f in result["findings"]])


if __name__ == "__main__":
    unittest.main(verbosity=2)
