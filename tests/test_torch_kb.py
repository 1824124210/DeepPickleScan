"""A4 的 torch 重建符号建模测试（全部 fixture 由程序当场构造）。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.api import scan_bytes

P2 = b"\x80\x02"
STOP = b"."
T1 = b"\x85"


def uni(s):
    b = s.encode()
    return b"X" + len(b).to_bytes(4, "little") + b


def glob_(mod, name):
    return ("c%s\n%s\n" % (mod, name)).encode()


def call_bytes(func, args):
    out = P2 + func + b"("
    for a in args:
        out += a
    return out + b"tR" + STOP


def scan(data, model_kb="torch", mode="composed"):
    return scan_bytes(data, engine="base", summary_mode=mode, model_kb=model_kb)


def pid_tuple(ok=True):
    """在栈上造出 pid 元组并执行 BINPERSID（不含 PROTO，便于嵌进别的调用里）。"""
    parts = [uni("storage"), glob_("torch", "FloatStorage"), uni("0"), uni("cpu"),
             b"K\x10" if ok else b"N"]
    return b"(" + b"".join(parts) + b"tQ"


def storage_pid(ok=True):
    return P2 + pid_tuple(ok) + b"."


class TorchKbTests(unittest.TestCase):
    def test_rebuild_tensor_v2_shape_ok_is_clean(self):
        data = call_bytes(glob_("torch._utils", "_rebuild_tensor_v2"),
                          [pid_tuple(), b"K\x00", b"(K\x02K\x02t", b"(K\x01K\x02t", b"\x89", b"}"])
        self.assertEqual(scan(data)["verdict"], "CLEAN")

    def test_rebuild_tensor_v2_wrong_shape_is_unresolved(self):
        data = call_bytes(glob_("torch._utils", "_rebuild_tensor_v2"), [pid_tuple()])
        self.assertEqual(scan(data)["verdict"], "UNRESOLVED")

    def test_pid_ok_is_clean(self):
        self.assertEqual(scan(storage_pid())["verdict"], "CLEAN")

    def test_pid_bad_shape_is_unresolved(self):
        self.assertEqual(scan(storage_pid(ok=False))["verdict"], "UNRESOLVED")

    def test_without_model_kb_pid_is_unresolved(self):
        self.assertEqual(scan(storage_pid(), model_kb=None)["verdict"], "UNRESOLVED")

    def test_load_from_bytes_benign_nested_is_clean(self):
        inner = b"\x80\x02K\x01."
        data = call_bytes(glob_("torch.storage", "_load_from_bytes"),
                          [b"B" + len(inner).to_bytes(4, "little") + inner])
        self.assertEqual(scan(data)["verdict"], "CLEAN")

    def test_load_from_bytes_with_dangerous_nested_is_malicious(self):
        inner = (b"\x80\x02" + glob_("os", "system") + uni("id") + T1 + b"R.")
        data = call_bytes(glob_("torch.storage", "_load_from_bytes"),
                          [b"B" + len(inner).to_bytes(4, "little") + inner])
        result = scan(data)
        self.assertEqual(result["verdict"], "MALICIOUS")
        self.assertIn("os.system", [f["sink"] for f in result["findings"]])

    def test_torch_global_does_not_cause_incomplete(self):
        data = P2 + glob_("torch", "Tensor") + STOP
        self.assertEqual(scan(data)["verdict"], "CLEAN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
