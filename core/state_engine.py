"""Identity-sensitive state engine (ported from ``state_model_v1/vm_model.py``).

支持域约定（评审请照此读本文件）
--------------------------------
``state_dispatch`` 只登记本引擎建模的 opcode；**遇到未登记的 opcode 一律停止，
并把状态记为 incomplete（``UNSUPPORTED_OPCODE``）**，不做"尽力而为"的继续执行。
这与 base 引擎相反（``core/vm.py`` 的 ``dispatch_table`` 遇到未登记 opcode 只记一条
reason 后继续）——这是本引擎的契约，不是 bug。

值模型
------
本引擎用自己的 ``Node`` / ``Unknown``（模块槽位、dict、callable、partial），
与 base 引擎的 ``TaintedObject`` / ``MockObject`` / ``UnknownValue`` 刻意不同；
两者以**独立类**并存，不改 base 的值模型（merge_plan C4）。dispatch 表也改名
（``state_dispatch``）以避免与父类同名属性互相覆盖（C3）。

"调用目标不可确定"的判定复用 ``core/vm.unresolvable_call_target``（C2），
不复制第二份规则。
"""
import time
from dataclasses import dataclass, field

from analysis.rules import SecurityPolicy
from .sim_env import MockObject, init_simulation_env
from .summaries import build_catalog, CATALOG_MODULES
from .vm import VMError, VirtualMachine, unresolvable_call_target

# 状态控制用的私有模块名（与原型 state_model_v1/controls.py 一致）
PRIVATE_MODULES = ("_dps_semantics_control", "_dps_semantics_other")

STATE_MODES = ("state", "none")

# 本引擎登记的 opcode（原型 vm_model.py 的 supported 列表，原样保留）
SUPPORTED_OPCODES = tuple(
    "PROTO FRAME SHORT_BINUNICODE BINUNICODE BININT BININT1 NONE MARK TUPLE TUPLE1 "
    "TUPLE2 TUPLE3 EMPTY_TUPLE EMPTY_DICT SETITEM SETITEMS MEMOIZE BINPUT BINGET POP "
    "DUP GLOBAL STACK_GLOBAL REDUCE BUILD STOP".split()
)


@dataclass(eq=False)
class Node:
    """一个带身份的值：module（槽位字典）/ dict / callable / partial / descriptor。"""

    kind: str
    id: str
    fields: dict = field(default_factory=dict)
    target: object = None
    args: tuple = ()
    unknown: bool = False
    depth: int = 0


@dataclass(frozen=True)
class Unknown:
    reason: str


def describe(x):
    """把 state 值渲染成可 JSON 的结构（与原型 describe 相同的形状）。"""
    if isinstance(x, Unknown):
        return {"unknown": x.reason}
    if isinstance(x, Node):
        if x.kind == "callable":
            return {"symbol": x.id}
        if x.kind == "partial":
            return {"bound": describe(x.target), "args": describe(x.args)}
        return {"kind": x.kind, "id": x.id, "unknown": x.unknown}
    if isinstance(x, (tuple, list)):
        return [describe(y) for y in x]
    return x


def default_knowledge(private_modules=PRIVATE_MODULES, summary_symbols=True):
    """由 base 引擎的知识库构造 state 引擎需要的 knowledge dict。

    与原型 ``prepare.py`` 的推导方式一致：binding 来自 ``init_simulation_env()``
    的模块属性，``dangerous`` = 标了 is_dangerous 或命中 ``SecurityPolicy.is_sink``
    的符号，``catalog`` 来自 ``core.summaries.build_catalog``。

    实测：本函数在合并后的仓库上得到的结果与原型 ``state_model_v1/run_003/
    knowledge.json`` 的 7 个字段**完全相同**（39 modules / 70 symbols / 70 bindings /
    65 dangerous / 14 catalog / 2 private_modules / 42 critical_sinks）。
    """
    env = init_simulation_env()
    if summary_symbols:
        builtins_env = env.get("builtins")
        if builtins_env is not None:
            for name in ("len", "str", "getattr"):
                builtins_env.attributes.setdefault(name, MockObject("builtins." + name))
    kb = sorted((module, name, obj.name, obj.is_dangerous)
                for module, mod in env.items() for name, obj in mod.attributes.items())
    private_modules = list(private_modules)
    return {
        "modules": sorted({m for m, _, _, _ in kb} | set(private_modules)),
        "symbols": sorted({c for _, _, c, _ in kb}),
        "bindings": [[m, n, c] for m, n, c, _ in kb],
        "dangerous": sorted({c for _, _, c, d in kb if d or SecurityPolicy.is_sink(c)}),
        "catalog": sorted(build_catalog(env, CATALOG_MODULES)),
        "private_modules": private_modules,
        "critical_sinks": sorted(SecurityPolicy.CRITICAL_SINKS),
    }


class StateVM(VirtualMachine):
    """对象身份 / 模块槽位敏感的状态机（独立引擎，不改 base 值模型）。"""

    def __init__(self, knowledge, mode="state", limits=None):
        if mode not in STATE_MODES:
            raise ValueError("mode must be one of %r" % (STATE_MODES,))
        super().__init__(use_kb=True, use_taint=False, timeout_s=5, summary_mode="none",
                         limits=limits)
        self.mode = mode
        self.calls = []
        self.reads = []
        self.writes = []
        self.events = []
        self.seq = 0
        self.modules = {m: Node("module", m) for m in knowledge["modules"]}
        self.symbols = {n: Node("callable", n) for n in knowledge["symbols"]}
        for module, name, canonical in knowledge["bindings"]:
            self.modules[module].fields[name] = self.symbols[canonical]
        for module in knowledge["private_modules"]:
            # 私有模块预置两个槽位：slot = len，holder = 该模块自身
            self.modules[module].fields.update(slot=self.symbols["builtins.len"],
                                               holder=self.modules[module])
        self.risk = set(knowledge["dangerous"])
        self.catalog = set(knowledge["catalog"])
        self.registry_valid = True
        self._depths = {}          # id(裸 tuple/list) -> 嵌套层数
        # dispatch 表改名（C3）：不与父类的 dispatch_table 同名。
        self.state_dispatch = {name: (lambda arg, _n=name: self.transfer(_n, arg))
                               for name in SUPPORTED_OPCODES}

    # ---------------- 资源上限：容器嵌套深度 ----------------

    def _depth_of(self, obj):
        if isinstance(obj, Node):
            return obj.depth
        return self._depths.get(id(obj), 0)

    def _track_items(self, items):
        """累加元素数、算出嵌套层数并写回（与 base 引擎的 _count_items 同一套上限）。"""
        depth = 0
        for item in items:
            d = self._depth_of(item)
            if d > depth:
                depth = d
        depth += 1
        self.item_count += len(items)
        if depth > self.max_depth_seen:
            self.max_depth_seen = depth
        if self.item_count > self.limits["max_total_items"]:
            self._resource_limit("max_total_items")
        if depth > self.limits["max_container_nesting"]:
            self._resource_limit("max_container_nesting")
        return depth

    def _annotate(self, value, depth):
        if isinstance(value, Node):
            value.depth = depth
        else:
            self._depths[id(value)] = depth
        return value

    # ---------------- 状态与失败 ----------------

    def _is_dangerous_target(self, target, name):
        """state 引擎的危险集合来自 knowledge["dangerous"]（与 base 的 KB 同源）。"""
        if name in self.risk:
            return True
        return super()._is_dangerous_target(target, name)

    def fail(self, reason, invalid=False):
        self.events.append({"reason": reason, "pos": (self.current_op or {}).get("pos")})
        self._mark("invalid" if invalid else "incomplete", reason)
        self.stopped_early = True
        return Unknown(reason)

    def unknown(self, reason):
        self.events.append({"reason": reason, "pos": (self.current_op or {}).get("pos")})
        self._mark("incomplete", reason)
        return Unknown(reason)

    # ---------------- 槽位读取 / 写入 ----------------

    def attr(self, mod, key):
        if not isinstance(mod, Node) or mod.kind != "module":
            return self.fail("UNMODELED_ATTRIBUTE")
        if mod.unknown or isinstance(key, Unknown):
            return self.unknown("UNKNOWN_ATTRIBUTE")
        if type(key) is not str:
            return self.fail("ATTRIBUTE_TYPE", True)
        if "." in key:
            return self.fail("DOTTED_NAME_UNSUPPORTED")
        if "__getattr__" in mod.fields:
            return self.fail("MODULE_HOOK")
        if key not in mod.fields:
            return self.fail("MISSING_ATTRIBUTE", True)
        val = mod.fields[key]
        if isinstance(val, Node) and val.kind == "descriptor":
            return self.fail("DESCRIPTOR")
        if isinstance(val, Unknown):
            self.unknown(val.reason)
        self.reads.append({"module": mod.id, "key": key, "value": describe(val),
                           "pos": (self.current_op or {}).get("pos")})
        return val

    def resolve(self, m, n):
        if not self.registry_valid:
            return self.fail("REGISTRY_UNKNOWN")
        if isinstance(m, Unknown) or isinstance(n, Unknown):
            return self.unknown("UNKNOWN_GLOBAL")
        if type(m) is not str or type(n) is not str:
            return self.fail("GLOBAL_TYPE", True)
        if m not in self.modules:
            return self.fail("UNMODELED_IMPORT")
        return self.attr(self.modules[m], n)

    def put_item(self, obj, key, val):
        if not isinstance(obj, Node) or obj.kind != "dict":
            return self.fail("UNKNOWN_WRITE_TARGET")
        if type(key) is not str:
            obj.unknown = True
            obj.fields.clear()
            return self.unknown("UNKNOWN_WRITE_KEY")
        obj.fields[key] = val

    def build(self, obj, state):
        if self.mode != "state":
            return self.fail("STATE_MODEL_DISABLED")
        if not isinstance(obj, Node) or obj.kind != "module" or obj.unknown:
            return self.fail("BUILD_TARGET")
        if "__setstate__" in obj.fields or "__getattr__" in obj.fields:
            return self.fail("CUSTOM_STATE_HOOK")
        if not isinstance(state, Node) or state.kind != "dict":
            return self.fail("BUILD_STATE_OR_SLOTS")
        if state.unknown:
            obj.fields.clear()
            obj.unknown = True
            return self.unknown("UNKNOWN_STATE_KEYS")
        for key, val in state.fields.items():
            obj.fields[key] = val
            self.writes.append({"module": obj.id, "key": key, "value": describe(val),
                                "pos": (self.current_op or {}).get("pos")})

    # ---------------- 调用 ----------------

    @staticmethod
    def _indeterminate_target(obj):
        """state 值模型里的"不确定"：Unknown，或被标了 unknown 的 Node。"""
        if isinstance(obj, Unknown):
            return True
        return isinstance(obj, Node) and obj.unknown

    def invoke(self, t, args):
        if not isinstance(args, tuple):
            return self.fail("ARGUMENT_TUPLE", True)
        if isinstance(t, Node) and t.kind == "partial":
            args = t.args + args
            t = t.target
        # C2：调用目标不可确定时，按 a4b 的同一个规则记 UNRESOLVED_CALL_TARGET。
        if unresolvable_call_target(t, extra_probe=self._indeterminate_target):
            op = self.current_op or {}
            self._open_unknown("UNRESOLVED_CALL_TARGET",
                               "undetermined call target; pos=%s value=%r" % (op.get("pos"), t))
        name = t.id if isinstance(t, Node) and t.kind == "callable" else None
        self.calls.append({"target": name, "args": describe(args),
                           "pos": (self.current_op or {}).get("pos")})
        if name is not None:
            # 6.1/C2：state 引擎的调用也走同一个门控；危险集合由下面的覆写接入。
            self._on_call(name, args, via="REDUCE")
        if name == "builtins.getattr" and len(args) == 2:
            return self.attr(*args)
        if name in ("builtins.len", "builtins.str") and len(args) == 1 and type(args[0]) is str:
            return len(args[0]) if name == "builtins.len" else args[0]
        if self.mode != "none":
            if name == "pydoc.locate" and len(args) == 1 and type(args[0]) is str \
                    and args[0] in self.catalog:
                return self.resolve(*args[0].rsplit(".", 1))
            if name == "importlib.import_module" and args == ("builtins",):
                return self.modules["builtins"]
            if name == "functools.partial" and args and isinstance(args[0], Node) \
                    and args[0].kind in ("callable", "partial"):
                target = args[0]
                bound = args[1:]
                if target.kind == "partial":
                    bound = target.args + bound
                    target = target.target
                self.seq += 1
                return Node("partial", "p" + str(self.seq), target=target, args=bound)
        return self.fail("UNMODELED_CALL_EFFECT")

    # ---------------- opcode 语义 ----------------

    def transfer(self, n, a):
        s = self.stack
        if n in ("PROTO", "FRAME"):
            return
        if n in ("SHORT_BINUNICODE", "BINUNICODE", "BININT", "BININT1"):
            s.append(a)
        elif n == "NONE":
            s.append(None)
        elif n == "MARK":
            s.append(self.mark_sentinel)
        elif n == "TUPLE":
            i = len(s) - 1 - s[::-1].index(self.mark_sentinel)
            vals = tuple(s[i + 1:])
            del s[i:]
            s.append(self._annotate(vals, self._track_items(vals)))
        elif n == "EMPTY_TUPLE":
            s.append(())
        elif n in ("TUPLE1", "TUPLE2", "TUPLE3"):
            k = int(n[-1])
            vals = tuple(s[-k:])
            del s[-k:]
            s.append(self._annotate(vals, self._track_items(vals)))
        elif n == "EMPTY_DICT":
            self.seq += 1
            s.append(Node("dict", "d" + str(self.seq),
                          depth=self._track_items(())))
        elif n == "SETITEM":
            val = s.pop()
            key = s.pop()
            self.put_item(s[-1], key, val)
            if isinstance(s[-1], Node):
                self._track_items((key, val))
        elif n == "SETITEMS":
            i = len(s) - 1 - s[::-1].index(self.mark_sentinel)
            pairs = s[i + 1:]
            obj = s[i - 1]
            del s[i:]
            if len(pairs) % 2:
                return self.fail("DICT_PAIRS", True)
            for j in range(0, len(pairs), 2):
                self.put_item(obj, pairs[j], pairs[j + 1])
        elif n == "MEMOIZE":
            self.memo[len(self.memo)] = s[-1]
        elif n == "BINPUT":
            self.memo[a] = s[-1]
        elif n == "BINGET":
            s.append(self.memo[a])
        elif n == "POP":
            s.pop()
        elif n == "DUP":
            s.append(s[-1])
        elif n == "GLOBAL":
            s.append(self.resolve(*a.split(" ", 1)))
        elif n == "STACK_GLOBAL":
            key = s.pop()
            mod = s.pop()
            s.append(self.resolve(mod, key))
        elif n == "BUILD":
            state = s.pop()
            self.build(s[-1], state)
        elif n == "REDUCE":
            args = s.pop()
            target = s.pop()
            s.append(self.invoke(target, args))
        elif n == "STOP":
            self.stopped_early = True

    # ---------------- 运行 ----------------

    def run(self, ops):
        """与父类同样的外层循环，但用 ``state_dispatch`` 和"未登记即停"的契约。"""
        self.op_history = []
        self.stack_trace = []
        if self.timeout_s:
            self.deadline = time.monotonic() + self.timeout_s
        for op in ops:
            self.op_count += 1
            if self.op_count > self.limits["max_ops"]:
                self._resource_limit("max_ops")
                break
            if self.deadline is not None and time.monotonic() > self.deadline:
                self._mark("timeout", "TIMEOUT", "per-file timeout reached")
                self.stopped_early = True
                break
            self.current_op = op
            name = op.get("name")
            before = [repr(x) for x in self.stack[-5:]]
            handler = self.state_dispatch.get(name)
            if handler is None:
                # 支持域约定：未登记 opcode 一律停止（不"尽力而为"）。
                if name not in self.unsupported_opcodes:
                    self.unsupported_opcodes.append(name)
                self.fail("UNSUPPORTED_OPCODE")
                break
            try:
                handler(op.get("arg"))
            except VMError as exc:
                self._mark("invalid", "VM_INVALID_STATE", "%s: %s" % (name, exc))
                self.stopped_early = True
            except Exception as exc:  # noqa: BLE001 - 状态必须被记录
                self._mark("error", "HANDLER_EXCEPTION", "%s: %r" % (name, exc))
                self.stopped_early = True
            after = [repr(x) for x in self.stack[-5:]]
            self.op_history.append(name)
            self.stack_trace.append({"opcode": name, "arg": op.get("arg"),
                                     "before_stack": before, "after_stack": after})
            if len(self.stack) > self.max_stack_seen:
                self.max_stack_seen = len(self.stack)
            if not self.stopped_early and self._check_limits():
                self.op_history.append("LIMIT:" + self.limit_hits[-1]["limit"])
                break
            if self.stopped_early:
                break
        self._finalize()
        self.scan_result["op_history"] = self.op_history
        self.scan_result["stack_trace"] = self.stack_trace
        self.scan_result["taint_chain_log"] = self.taint_chain_log
        return self.scan_result

    def analyze(self, ops):
        """返回状态引擎的结构化结果（calls/reads/writes/events/memo/status/...）。"""
        result = self.run(ops)
        return {
            "calls": self.calls,
            "reads": self.reads,
            "writes": self.writes,
            "events": self.events,
            "return": describe(self.stack[-1]) if self.stack else None,
            "memo": {str(k): describe(v) for k, v in self.memo.items()},
            "status": result["analysis_status"],
            "findings": result["findings"],
            "prediction": bool(result["findings"]),
        }
