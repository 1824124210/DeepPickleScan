import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.vm import VirtualMachine, VMError, TaintedObject, UnknownValue
from core.sim_env import MockObject


def op(name, arg=None, pos=0):
    return {"name": name, "arg": arg, "pos": pos}


class ContainerSemantics(unittest.TestCase):
    def test_list_produces_list(self):
        vm = VirtualMachine()
        vm.run([op("MARK"), op("BINUNICODE", "a"), op("BINUNICODE", "b"), op("LIST")])
        self.assertIsInstance(vm.stack[-1].value, list)
        self.assertEqual([x.value for x in vm.stack[-1].value], ["a", "b"])

    def test_ordered_dict_constructor_yields_dict(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "collections OrderedDict"), op("EMPTY_TUPLE"), op("REDUCE")])
        self.assertIsInstance(vm.stack[-1].value, dict)

    def test_empty_containers(self):
        vm = VirtualMachine()
        vm.run([op("EMPTY_DICT"), op("EMPTY_LIST"), op("EMPTY_TUPLE")])
        self.assertEqual([x.value for x in vm.stack], [{}, [], ()])
        self.assertEqual(vm.analysis_status, "complete")

    def test_setitem_atomic_on_unhashable_key(self):
        vm = VirtualMachine()
        before = [TaintedObject({}), TaintedObject({}), TaintedObject(1)]
        vm.stack = list(before)
        with self.assertRaises(VMError):
            vm.handle_setitem(None)
        self.assertEqual(vm.stack, before)  # 失败后栈不变

    def test_setitems_requires_mark_and_keeps_stack(self):
        vm = VirtualMachine()
        vm.stack = [TaintedObject({}), TaintedObject("k"), TaintedObject("v")]
        before = list(vm.stack)
        with self.assertRaises(VMError):
            vm.handle_setitems(None)
        self.assertEqual(vm.stack, before)

    def test_appends_preserves_identity_and_taint(self):
        vm = VirtualMachine()
        item = TaintedObject("x", is_tainted=True)
        vm.stack = [TaintedObject([]), vm.mark_sentinel, item]
        vm.handle_appends(None)
        stored = vm.stack[-1].value[0]
        self.assertIs(stored, item)
        self.assertTrue(vm.stack[-1].is_tainted)

    def test_mockobject_container_is_unmodeled_not_invalid(self):
        vm = VirtualMachine()
        vm.stack = [TaintedObject(MockObject("DotDict")), TaintedObject("k"), TaintedObject("v")]
        vm.handle_setitem(None)
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("CONTAINER_UNMODELED", vm.reason_codes)

    def test_setitem_preserves_value_identity(self):
        vm = VirtualMachine()
        value = TaintedObject("v", is_tainted=True)
        vm.stack = [TaintedObject({}), TaintedObject("k"), value]
        vm.handle_setitem(None)
        self.assertIs(vm.stack[-1].value["k"], value)
        self.assertTrue(vm.stack[-1].is_tainted)


class UnknownSemantics(unittest.TestCase):
    def test_get_missing_memo_is_explicit_unknown(self):
        vm = VirtualMachine()
        vm.run([op("GET", 7)])
        self.assertIsInstance(vm.stack[-1].value, UnknownValue)
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_MEMO", vm.reason_codes)

    def test_binpersid_keeps_pid_as_unknown(self):
        vm = VirtualMachine()
        vm.run([op("BININT", 42), op("BINPERSID")])
        self.assertIsInstance(vm.stack[-1].value, UnknownValue)
        self.assertEqual(vm.analysis_status, "incomplete")
        vm2 = VirtualMachine()
        vm2.stack = [TaintedObject(("storage", 1, 2))]
        vm2.handle_binpersid(None)
        unknown = vm2.stack[-1].value
        self.assertIsInstance(unknown, UnknownValue)
        self.assertIn("storage", unknown.detail)
        self.assertEqual(vm2.analysis_status, "incomplete")

    def test_build_on_string_is_incomplete_not_crash(self):
        vm = VirtualMachine()
        vm.stack = [TaintedObject("torch._utils"), TaintedObject({"_x": 1})]
        vm.handle_build(None)
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("BUILD_TARGET_UNRESOLVED", vm.reason_codes)
        self.assertEqual(vm.stack[-1].value, "torch._utils")


class StatusSemantics(unittest.TestCase):
    def test_proto_frame_are_explicit_noops(self):
        vm = VirtualMachine()
        vm.run([op("PROTO", 4), op("FRAME", 10)])
        self.assertEqual(vm.analysis_status, "complete")
        self.assertEqual(vm.scan_result["reason_codes"], [])

    def test_unresolved_global_marks_incomplete_but_sink_still_fires(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([
            op("GLOBAL", "subprocess Popen"),
            op("BINUNICODE", "x"),
            op("TUPLE1"),
            op("REDUCE"),
        ])
        self.assertTrue(vm.scan_result["is_dangerous"])
        self.assertEqual(vm.analysis_status, "incomplete")

    def test_finding_survives_later_error(self):
        vm = VirtualMachine()
        vm._add_finding("os.system", TaintedObject("id"))
        vm.stack = []
        vm.run([op("POP")])  # 栈空 -> invalid
        self.assertTrue(vm.scan_result["is_dangerous"])
        self.assertEqual(vm.analysis_status, "invalid")
        self.assertEqual(len(vm.scan_result["findings"]), 1)

    def test_handler_exception_marks_error_and_stops(self):
        class Boom(VirtualMachine):
            def handle_mark(self, arg):
                raise ValueError("boom")

        vm = Boom()
        vm.run([op("MARK"), op("MARK")])
        self.assertEqual(vm.analysis_status, "error")
        self.assertTrue(vm.scan_result["stopped_early"])

    def test_timeout_stops_scan(self):
        vm = VirtualMachine(timeout_s=1e-9)
        ops = [op("BININT", i, i) for i in range(1000)]
        vm.run(ops)
        self.assertEqual(vm.analysis_status, "timeout")
        self.assertIn("TIMEOUT", vm.scan_result["reason_codes"])

    def test_alarm_detail_with_mark_sentinel(self):
        vm = VirtualMachine()
        vm._add_finding("os.system", vm.mark_sentinel)
        self.assertEqual(vm.scan_result["detail"], "<MARK>")

    def test_memo_alias_identity(self):
        vm = VirtualMachine()
        obj = TaintedObject("x")
        vm.stack = [obj]
        vm.handle_binput(0)
        vm.stack = []
        vm.handle_binget(0)
        self.assertIs(vm.stack[-1], obj)

    def test_reason_codes_are_accumulated(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "torch._utils _rebuild_tensor")])
        self.assertIn("UNRESOLVED_GLOBAL", vm.scan_result["reason_codes"])
        vm.run([op("GLOBAL", "os system"), op("BINUNICODE", "id"), op("TUPLE1"), op("REDUCE")])
        self.assertIn("UNRESOLVED_GLOBAL", vm.scan_result["reason_codes"])
        self.assertIn("SINK_HIT", vm.scan_result["reason_codes"])


class StateResolutionSemantics(unittest.TestCase):
    def test_constructor_resolves_unknown(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "collections OrderedDict"), op("EMPTY_TUPLE"), op("REDUCE")])
        self.assertEqual(vm.analysis_status, "complete")
        self.assertNotIn("UNRESOLVED_GLOBAL", vm.reason_codes)
        self.assertIn("UNRESOLVED_GLOBAL", vm.resolved_reason_codes)
        self.assertIsInstance(vm.stack[-1].value, dict)

    def test_unsupported_constructor_args_keep_unknown(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "collections OrderedDict"), op("BININT1", 1), op("BININT1", 2),
                op("TUPLE2"), op("REDUCE")])
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_GLOBAL", vm.reason_codes)
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertEqual(vm.resolved_reason_codes, [])

    def test_other_unknown_keeps_file_incomplete(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "collections OrderedDict"), op("EMPTY_TUPLE"), op("REDUCE"),
                op("GLOBAL", "torch mystery")])
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_GLOBAL", vm.reason_codes)
        self.assertEqual(len(vm.pending_unknowns), 1)
        self.assertIn("UNRESOLVED_GLOBAL", vm.resolved_reason_codes)

    def test_danger_and_incomplete_preserved(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "posix system"), op("BINUNICODE", "id"), op("TUPLE1"), op("REDUCE")])
        self.assertTrue(vm.scan_result["is_dangerous"])
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertEqual(len(vm.findings), 1)
        self.assertIn("UNRESOLVED_GLOBAL", vm.reason_codes)

    def test_constructor_with_dict_arg_resolves(self):
        vm = VirtualMachine(use_kb=False)
        vm.run([op("GLOBAL", "collections OrderedDict"), op("EMPTY_DICT"), op("TUPLE1"), op("REDUCE")])
        self.assertEqual(vm.analysis_status, "complete")
        self.assertIsInstance(vm.stack[-1].value, dict)


if __name__ == "__main__":
    unittest.main()
