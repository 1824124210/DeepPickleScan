import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.vm import VirtualMachine, TaintedObject


def op(name, arg=None, pos=0):
    return {"name": name, "arg": arg, "pos": pos}


class OpaqueCallStatus(unittest.TestCase):
    def _opaque(self):
        return TaintedObject("unmodeled-return", opaque=True)

    def _reduce_on(self, vm, func, args="arg"):
        vm.stack = [func, TaintedObject(args)]
        vm.current_op = op("REDUCE", None, 17)
        vm.handle_reduce(None)

    def test_opaque_result_directly_used_as_callable_is_incomplete(self):
        vm = VirtualMachine()
        self._reduce_on(vm, self._opaque())
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertEqual(len(vm.pending_unknowns), 1)
        info = next(iter(vm.pending_unknowns.values()))
        self.assertEqual(info["opcode"], "REDUCE")
        self.assertEqual(info["pos"], 17)

    def test_opaque_result_through_memo_is_incomplete(self):
        vm = VirtualMachine()
        vm.stack = [self._opaque()]
        vm.handle_binput(0)
        vm.stack = []
        vm.handle_binget(0)
        vm.stack.append(TaintedObject("arg"))
        vm.current_op = op("REDUCE", None, 23)
        vm.handle_reduce(None)
        self.assertEqual(vm.analysis_status, "incomplete")
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertEqual(len(vm.pending_unknowns), 1)

    def test_resolved_ordinary_call_stays_complete(self):
        vm = VirtualMachine()
        vm.run([op("GLOBAL", "sys modules"), op("BINUNICODE", "abc"),
                op("TUPLE1"), op("REDUCE")])
        self.assertEqual(vm.analysis_status, "complete")
        self.assertNotIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertEqual(len(vm.pending_unknowns), 0)

    def test_existing_finding_survives_opaque_target_status(self):
        vm = VirtualMachine()
        vm._add_finding("os.system", TaintedObject("id"))
        self._reduce_on(vm, self._opaque())
        self.assertTrue(vm.scan_result["is_dangerous"])
        self.assertEqual(len(vm.findings), 1)
        self.assertEqual(vm.analysis_status, "incomplete")

    def test_other_pending_unknown_is_not_cleared(self):
        vm = VirtualMachine()
        old = vm._open_unknown("UNRESOLVED_GLOBAL", "missing-module")
        self._reduce_on(vm, self._opaque())
        self.assertIn(old, vm.pending_unknowns)
        self.assertIn("UNRESOLVED_GLOBAL", vm.reason_codes)
        self.assertIn("UNRESOLVED_CALL_TARGET", vm.reason_codes)
        self.assertEqual(len(vm.pending_unknowns), 2)


if __name__ == "__main__":
    unittest.main()
