# core/vm.py (V3.0 - 状态化语义版)
import time
from .sim_env import init_simulation_env, MockObject
from .summaries import Bound, SUMMARY_MODES, build_catalog, summarize
from analysis.rules import SecurityPolicy


class VMError(Exception):
    """VM 状态错误：由 handler 主动抛出，run() 负责记录并终止后续指令。"""


class UnknownValue:
    """显式未知值。不得伪装成已知对象或普通字符串。"""

    def __init__(self, kind, detail):
        self.kind = kind
        self.detail = detail

    def __repr__(self):
        return "<UNKNOWN %s: %s>" % (self.kind, self.detail)


class TaintedObject:
    def __init__(self, value, is_tainted=True, source_info="Unknown", resolution="resolved",
                 opaque=False, unknown_id=None, depth=0):
        self.value = value
        self.is_tainted = is_tainted
        self.source_info = source_info
        self.resolution = resolution
        self.opaque = opaque
        self.unknown_id = unknown_id
        self.depth = depth          # 容器嵌套层数（6.3 的资源上限用）
        self.taint_chain = []

    def __repr__(self):
        tag = "[T]" if self.is_tainted else "[C]"
        val_str = repr(self.value)
        if len(val_str) > 50:
            val_str = val_str[:50] + "..."
        return f"{tag} {val_str}"


# 6.3 资源上限默认值。取值依据见 A2_run_20261123_01/limits_defaults.md：
# 目标是在不放走正常 torch 模型（state_dict 打包，通常 < 5 万 opcode、栈深 < 200、
# memo < 5 万条、容器 < 10 层）的前提下，拦住"指数级增长的 opcode/栈/容器"炸弹。
DEFAULT_LIMITS = {
    "max_ops": 500000,
    "max_stack_depth": 10000,
    "max_container_nesting": 64,
    "max_memo_entries": 500000,
    "max_total_items": 5000000,
    "max_nested_pickle_depth": 2,
}

# 允许"嵌套 pickle 递归"的目标（只做静态解析，不加载）
NESTED_PICKLE_TARGETS = ("pickle.loads", "_pickle.loads", "cPickle.loads",
                         "pickle.load", "_pickle.load")


from .torch_kb import (is_benign_global, is_known_call, is_nested_pickle_call,
                       rebuild_arity_ok)

# 9.2 解析器：它们本身不是 sink，返回值才是目标对象。
RESOLVERS = ("pydoc.locate", "builtins.getattr", "__builtin__.getattr",
             "importlib.import_module", "builtins.__import__", "__builtin__.__import__")


def unresolvable_call_target(obj, extra_probe=None):
    """True when a REDUCE target cannot be pinned to a concrete object (a4b rule).

    base 值模型：``UnknownValue``、包着 ``UnknownValue`` 的 ``TaintedObject``、
    或带 ``opaque`` 标记的 ``TaintedObject``。``extra_probe`` 让另一种值模型
    （state 引擎的 ``Unknown`` / 未解析 ``Node``）把自己的"不确定"情形接进来，
    规则只写这一份，不复制粘贴。
    """
    if isinstance(obj, UnknownValue):
        return True
    if isinstance(obj, TaintedObject):
        if isinstance(obj.value, UnknownValue):
            return True
        if bool(getattr(obj, "opaque", False)):
            return True
    if extra_probe is not None and extra_probe(obj):
        return True
    return False


class VirtualMachine:
    _STATUS_ORDER = {"complete": 0, "incomplete": 1, "invalid": 2, "error": 3, "timeout": 4}

    def __init__(self, use_kb=True, use_taint=False, timeout_s=None, summary_mode="none",
                 limits=None, model_kb=None):
        if summary_mode not in SUMMARY_MODES:
            raise ValueError("summary_mode must be one of %r" % (SUMMARY_MODES,))
        self.stack = []
        self.memo = {}
        self.use_kb = use_kb
        self.use_taint = use_taint
        self.timeout_s = timeout_s
        self.deadline = None

        self.env = init_simulation_env() if use_kb else {}
        # 有限返回摘要（默认 none：不改变合并前的任何行为）。
        # 只有 lookup/composed 才补 builtins.len/str/getattr 这三个符号，
        # 否则 none 模式的 KB 会变、状态判定也会跟着变。
        self.summary_mode = summary_mode
        self.summary_catalog = {}
        self.call_log = []
        if summary_mode != "none" and use_kb:
            builtins_env = self.env.get("builtins")
            if builtins_env is not None:
                for name in ("len", "str", "getattr"):
                    builtins_env.attributes.setdefault(name, MockObject("builtins." + name))
            self.summary_catalog = build_catalog(self.env)

        self.mark_sentinel = object()
        self.scan_result = {
            "is_dangerous": False, "sink": None, "detail": None,
            "reason_code": None, "unsupported_module": None, "unsupported_op": None,
            "reason_codes": [], "analysis_status": "complete",
            "findings": [], "unknowns": [], "stopped_early": False,
        }

        self.taint_chain_log = []

        # 诊断与状态
        self.reason_events = []
        self.unsupported_modules = []
        self.unsupported_opcodes = []
        self.sink_object_pushed = False
        # 6.1 统一调用门控的记账
        self.called_targets = set()      # 被真正调用过的目标名
        self.dangerous_refs = []         # [(name, via, pos)] 只取得、未调用的危险对象
        self.call_via_counts = {}        # via -> 次数（审计用）
        self.reason_codes = []
        self.reason_details = []
        self.findings = []
        self.unknowns = []
        self.analysis_status = "complete"
        self.status_detail = None
        self.stopped_early = False
        self.current_op = None

        # 显式未解决项：只有被证明解决时才解除；诊断历史单独保存
        # 9.3：model_kb="torch" 打开 torch 重建符号的建模（默认 None，不影响旧配置）
        if model_kb not in (None, "torch"):
            raise ValueError("model_kb must be None or 'torch'")
        self.model_kb = model_kb

        # 6.3 资源上限（None 表示用默认值；可传 dict 覆盖任意项）
        self.limits = dict(DEFAULT_LIMITS)
        if limits:
            unknown = set(limits) - set(DEFAULT_LIMITS)
            if unknown:
                raise ValueError("unknown limits: %r" % (sorted(unknown),))
            self.limits.update(limits)
        self.op_count = 0
        self.item_count = 0
        self.nested_depth = 0
        self.max_stack_seen = 0
        self.max_depth_seen = 0
        self.limit_hits = []

        self.pending_unknowns = {}
        self.resolved_unknowns = []
        self.resolved_reason_codes = []
        self.blocking = {}
        self.unknown_seq = 0

        self.dispatch_table = {
            'PROTO': self.handle_noop,
            'FRAME': self.handle_noop,
            'GLOBAL': self.handle_global,
            'STACK_GLOBAL': self.handle_stack_global,
            'BINUNICODE': self.handle_tainted_data,
            'SHORT_BINUNICODE': self.handle_tainted_data,
            'SHORT_BINSTRING': self.handle_tainted_data,
            'BINSTRING': self.handle_tainted_data,
            'UNICODE': self.handle_tainted_data,
            'STRING': self.handle_tainted_data,
            'BININT': self.handle_clean_data,
            'BININT1': self.handle_clean_data,
            'BININT2': self.handle_clean_data,
            'INT': self.handle_clean_data,
            'LONG': self.handle_clean_data,
            'LONG1': self.handle_long1,
            'LONG4': self.handle_long1,
            'BINFLOAT': self.handle_float,
            'FLOAT': self.handle_float,
            'LONG_BINPUT': self.handle_long_binput,
            'LONG_BINGET': self.handle_long_binget,
            'BINPERSID': self.handle_binpersid,
            'NONE': self.handle_clean_data,
            'BINPUT': self.handle_binput,
            'BINGET': self.handle_binget,
            'MEMOIZE': self.handle_memoize,
            'POP': self.handle_pop,
            'POP_MARK': self.handle_pop_mark,
            'DUP': self.handle_dup,
            'MARK': self.handle_mark,
            'TUPLE': self.handle_tuple_variable,
            'TUPLE1': lambda a: self.handle_tuple_fixed(1),
            'TUPLE2': lambda a: self.handle_tuple_fixed(2),
            'TUPLE3': lambda a: self.handle_tuple_fixed(3),
            'LIST': self.handle_list,
            'DICT': self.handle_dict,
            'EMPTY_DICT': self.handle_empty_dict,
            'EMPTY_LIST': self.handle_empty_list,
            'EMPTY_TUPLE': self.handle_empty_tuple,
            'NEWTRUE': self.handle_newtrue,
            'NEWFALSE': self.handle_newfalse,
            'BINBYTES': self.handle_tainted_bytes,
            'SHORT_BINBYTES': self.handle_tainted_bytes,
            'NEWOBJ': self.handle_newobj,
            'NEWOBJ_EX': self.handle_newobj_ex,
            'OBJ': self.handle_obj,
            'BUILD': self.handle_build,
            'SETITEM': self.handle_setitem,
            'SETITEMS': self.handle_setitems,
            'APPEND': self.handle_append,
            'APPENDS': self.handle_appends,
            'INST': self.handle_inst,
            'GET': self.handle_get,
            'PUT': self.handle_put,
            'REDUCE': self.handle_reduce,
            'STOP': self.handle_stop,
        }

    # ================= 运行与状态 =================

    def run(self, ops):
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
            before_stack = list(self.stack[-5:])
            handler = self.dispatch_table.get(op.get('name'))
            if handler is None:
                self.unsupported_opcodes.append(op.get('name'))
                self._mark("incomplete", "UNSUPPORTED_OPCODE", str(op.get('name')))
            else:
                try:
                    handler(op.get('arg'))
                except VMError as exc:
                    self._mark("invalid", "VM_INVALID_STATE", "%s: %s" % (op.get('name'), exc))
                    self.stopped_early = True
                except Exception as exc:  # noqa: BLE001 - 状态必须被记录，不能静默
                    self._mark("error", "HANDLER_EXCEPTION", "%s: %r" % (op.get('name'), exc))
                    self.stopped_early = True

            after_stack = list(self.stack[-5:])
            self.op_history.append(op.get('name'))
            self.stack_trace.append({
                "opcode": op.get('name'),
                "arg": op.get('arg'),
                "before_stack": before_stack,
                "after_stack": after_stack,
            })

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

    def _record_reason(self, code, detail=None):
        if code not in self.reason_codes:
            self.reason_codes.append(code)
            self.reason_details.append({"code": code, "detail": detail})
        self.reason_events.append(code)

    def _record_kb_miss(self, module_name):
        if module_name:
            self.unsupported_modules.append(str(module_name))

    def _recompute_status(self):
        if not self.blocking:
            self.analysis_status = "complete"
            return
        worst = "complete"
        for status in self.blocking.values():
            if self._STATUS_ORDER[status] > self._STATUS_ORDER[worst]:
                worst = status
        self.analysis_status = worst

    def _mark(self, status, code, detail=None):
        if code:
            current = self.blocking.get(code)
            if current is None or self._STATUS_ORDER[status] > self._STATUS_ORDER[current]:
                self.blocking[code] = status
            self._record_reason(code, detail)
        elif self._STATUS_ORDER[status] > self._STATUS_ORDER[self.analysis_status]:
            self.analysis_status = status
        if detail:
            self.status_detail = detail
            if len(self.unknowns) < 200:
                self.unknowns.append({"status": status, "code": code, "detail": str(detail)[:300]})
        self._recompute_status()

    def _open_unknown(self, code, detail):
        self.unknown_seq += 1
        token = "u%d" % self.unknown_seq
        op = self.current_op or {}
        self.pending_unknowns[token] = {
            "code": code, "detail": str(detail), "opcode": op.get("name"), "pos": op.get("pos"),
        }
        self.blocking[code] = "incomplete"
        self._record_reason(code, detail)
        if len(self.unknowns) < 200:
            self.unknowns.append({"status": "incomplete", "code": code, "detail": str(detail)[:300]})
        self._recompute_status()
        return token

    def _resolve_unknown(self, token, how):
        info = self.pending_unknowns.pop(token, None)
        if info is None:
            return False
        self.resolved_unknowns.append({
            "code": info["code"], "detail": info["detail"], "opcode": info["opcode"],
            "pos": info["pos"], "resolved_by": how,
        })
        if not any(item["code"] == info["code"] for item in self.pending_unknowns.values()):
            self.blocking.pop(info["code"], None)
            if info["code"] in self.reason_codes:
                self.reason_codes.remove(info["code"])
            if info["code"] not in self.resolved_reason_codes:
                self.resolved_reason_codes.append(info["code"])
        self._recompute_status()
        return True

    def _resource_limit(self, name):
        """超限：记 reason_code 与触发时的计数/偏移，立即停止，状态 incomplete。"""
        op = self.current_op or {}
        detail = ("limit=%s=%s op_count=%d stack_depth=%d memo=%d items=%d depth=%d "
                  "nested=%d opcode=%s pos=%s"
                  % (name, self.limits.get(name), self.op_count, len(self.stack), len(self.memo),
                     self.item_count, self.max_depth_seen, self.nested_depth,
                     op.get("name"), op.get("pos")))
        self.limit_hits.append({"limit": name, "detail": detail,
                                "opcode": op.get("name"), "pos": op.get("pos"),
                                "counts": {"ops": self.op_count, "stack": len(self.stack),
                                           "memo": len(self.memo), "items": self.item_count,
                                           "depth": self.max_depth_seen,
                                           "nested": self.nested_depth}})
        self._mark("incomplete", "RESOURCE_LIMIT_" + name.upper(), detail)
        self.stopped_early = True
        return True

    def _check_limits(self):
        """在每条 opcode 之后调用；返回 True 表示已触发上限并停止。"""
        if len(self.stack) > self.limits["max_stack_depth"]:
            return self._resource_limit("max_stack_depth")
        if len(self.memo) > self.limits["max_memo_entries"]:
            return self._resource_limit("max_memo_entries")
        return False

    def _count_items(self, n_items, depth=None):
        """累加元素计数并检查容器嵌套；返回容器自身的 depth。"""
        self.item_count += n_items
        depth = 1 if depth is None else depth
        if depth > self.max_depth_seen:
            self.max_depth_seen = depth
        if self.item_count > self.limits["max_total_items"]:
            self._resource_limit("max_total_items")
        if depth > self.limits["max_container_nesting"]:
            self._resource_limit("max_container_nesting")
        return depth

    @staticmethod
    def _items_depth(items):
        depth = 0
        for item in items:
            d = getattr(item, 'depth', 0)
            if d > depth:
                depth = d
        return depth + 1

    def _add_finding(self, sink, args, opcode=None, pos=None, kind="call", via=None):
        """记录一个危险目标。

        kind="call"      ：还原出对危险目标的实际调用（会置 is_dangerous）；
        kind="reference" ：只取得了危险对象、没有调用它（fail-closed：仍要记，但不置
                           is_dangerous，避免把"仅引用"误算成检出）。
        """
        if kind not in ("call", "reference"):
            raise VMError("unknown finding kind: %r" % (kind,))
        detail = self._safe_detail(args)
        source = getattr(args, 'source_info', None) if hasattr(args, 'source_info') else None
        self.findings.append({
            "type": "dangerous_call" if kind == "call" else "dangerous_reference",
            "kind": kind,
            "sink": str(sink),
            "detail": detail,
            "opcode": opcode if opcode is not None else (self.current_op or {}).get('name'),
            "pos": pos if pos is not None else (self.current_op or {}).get('pos'),
            "arg_source": source,
            "via": via,
        })
        if kind == "call":
            self.scan_result["is_dangerous"] = True
            if self.scan_result["sink"] is None:
                self.scan_result["sink"] = str(sink)
                self.scan_result["detail"] = detail
            self._record_reason("SINK_HIT", str(sink))
        else:
            self._record_reason("REFERENCE_ONLY", str(sink))
        return self.findings[-1]

    def _torch_call(self, name, args_raw):
        """torch 重建调用：已知识别符按形状判定；形状不符 -> fail-closed。"""
        if not is_known_call(name):
            return False
        n = len(args_raw) if isinstance(args_raw, tuple) else 1
        if is_nested_pickle_call(name, n):
            payload = self._unwrap(args_raw[0]) if isinstance(args_raw, tuple) else None
            if self._nested_is_clean(payload):
                self.stack.append(TaintedObject(MockObject("torch.storage", is_dangerous=False),
                                                is_tainted=False,
                                                source_info="torch_kb:_load_from_bytes"))
            else:
                self._mark("incomplete", "UNRESOLVED_CALL_TARGET", name)
                self.stack.append(TaintedObject(UnknownValue("load_from_bytes", name),
                                                is_tainted=True, opaque=True,
                                                resolution="unresolved"))
            return True
        if rebuild_arity_ok(name, n):
            self.stack.append(TaintedObject(MockObject("torch.Tensor", is_dangerous=False),
                                            is_tainted=False, source_info="torch_kb:" + name))
            return True
        # 已知的 torch 重建入口，但实参形状与 torch 源码签名不符
        self._mark("incomplete", "TORCH_REBUILD_SHAPE_MISMATCH", name)
        self.stack.append(TaintedObject(UnknownValue("torch_rebuild", name), is_tainted=True,
                                        opaque=True, resolution="unresolved"))
        return True

    def _nested_is_clean(self, payload):
        """对嵌套 pickle 做静态扫描；只有 CLEAN 且无 finding 才返回 True。"""
        if not isinstance(payload, (bytes, bytearray)):
            return False
        if self.nested_depth >= self.limits["max_nested_pickle_depth"]:
            self._resource_limit("max_nested_pickle_depth")
            return False
        import io as _io
        from .parser import PickleParser
        parser = PickleParser(_io.BytesIO(bytes(payload)))
        if not parser.parse():
            self._mark("incomplete", "NESTED_PICKLE_UNPARSED", parser.parse_error)
            return False
        inner = VirtualMachine(use_kb=self.use_kb, use_taint=self.use_taint, timeout_s=None,
                               summary_mode=self.summary_mode, limits=self.limits,
                               model_kb=self.model_kb)
        inner.nested_depth = self.nested_depth + 1
        res = inner.run(parser.ops)
        for finding in res.get("findings", []):
            self.findings.append(dict(finding, via="NESTED_PICKLE"))
            if finding.get("kind") == "call":
                self.scan_result["is_dangerous"] = True
        self.limit_hits.extend(inner.limit_hits)
        if inner.findings or res.get("analysis_status") != "complete":
            return False
        return True

    def _is_resolver(self, target_func):
        """9.2：这个调用是不是"解析器"（把字符串/属性还原成目标对象）。"""
        name = target_func.name if isinstance(target_func, MockObject) else str(target_func)
        return name in RESOLVERS

    def _is_dangerous_target(self, target, name):
        """单个函数决定"这个目标算不算危险"；state 引擎通过覆写它接入自己的 risk 集合。"""
        if hasattr(target, 'is_dangerous') and target.is_dangerous:
            return True
        return SecurityPolicy.is_sink(name)

    def _on_call(self, target, args, kwargs=None, via=None, finding_args=None):
        """**唯一的调用门控**：任何会产生调用的 opcode 都必须走这里。

        sink 判定只在这里做一次；``via`` 标出调用来自哪个 opcode
        （REDUCE / INST / OBJ / NEWOBJ / NEWOBJ_EX / BUILD_SETSTATE / NESTED_PICKLE）。
        返回 True 表示该目标被判定为危险 sink。
        """
        # 记账用规范名（MockObject 的 str() 会带 [DANGER] 前缀，不能当键）；
        # finding 的 sink 字段仍用 str()，保持旧输出不变。
        name = target.name if isinstance(target, MockObject) else str(target)
        self.called_targets.add(name)
        self.call_via_counts[via] = self.call_via_counts.get(via, 0) + 1
        is_sink = self._is_dangerous_target(target, name)
        # 嵌套 pickle 的静态探针与 sink 判定无关：pickle.loads 自己就是 sink，
        # 但它的字节参数仍要按 max_nested_pickle_depth 解析。
        self._probe_nested_pickle(target, args, via=via)
        if not is_sink:
            return False
        payload = args if finding_args is None else finding_args
        if not self.use_taint or getattr(args, 'is_tainted', False):
            self._add_finding(name, payload, kind="call", via=via)
        else:
            self._record_reason("TAINT_BLOCKED", name)
        return True

    def _probe_nested_pickle(self, target, args, via=None):
        """对 pickle.loads 家族做**静态**的嵌套解析（不加载），受嵌套深度上限约束。

        超过 ``max_nested_pickle_depth`` 时报 RESOURCE_LIMIT_NESTED_PICKLE_DEPTH。
        """
        name = target.name if isinstance(target, MockObject) else str(target)
        if name not in NESTED_PICKLE_TARGETS:
            return
        payload = self._unwrap(args)
        if isinstance(payload, tuple) and len(payload) == 1:
            payload = self._unwrap(payload[0])
        if not isinstance(payload, (bytes, bytearray)):
            return
        if self.nested_depth >= self.limits["max_nested_pickle_depth"]:
            self._resource_limit("max_nested_pickle_depth")
            return
        from .parser import PickleParser
        import io as _io
        parser = PickleParser(_io.BytesIO(bytes(payload)))
        if not parser.parse():
            self._mark("incomplete", "NESTED_PICKLE_UNPARSED", parser.parse_error)
            return
        inner = VirtualMachine(use_kb=self.use_kb, use_taint=self.use_taint,
                               timeout_s=None, summary_mode=self.summary_mode,
                               limits=self.limits)
        inner.nested_depth = self.nested_depth + 1
        res = inner.run(parser.ops)
        self.item_count += inner.item_count
        self.op_count += inner.op_count
        if inner.limit_hits:
            for hit in inner.limit_hits:
                self.limit_hits.append(hit)
            self.stopped_early = True
            self._mark("incomplete", "RESOURCE_LIMIT_MAX_NESTED_PICKLE_DEPTH",
                       "inner hit %s" % inner.limit_hits[-1]["limit"])
            return
        for finding in res.get("findings", []):
            self.findings.append(dict(finding, via="NESTED_PICKLE"))
            if finding.get("kind") == "call":
                self.scan_result["is_dangerous"] = True
        if res.get("analysis_status") != "complete":
            self._mark("incomplete", "NESTED_PICKLE_INCOMPLETE",
                       "inner status=%s" % res.get("analysis_status"))

    def _remember_reference(self, name, via, dangerous):
        """记录"取得了一个危险对象"；是否真的只是引用，在 _finalize 里判定。"""
        if not dangerous:
            return
        self.dangerous_refs.append((str(name), via, (self.current_op or {}).get('pos')))


    def _safe_detail(self, obj):
        if obj is self.mark_sentinel:
            return "<MARK>"
        value = getattr(obj, 'value', obj)
        if isinstance(value, UnknownValue):
            return repr(value)
        try:
            text = str(value)
        except Exception:  # noqa: BLE001
            text = "<unprintable %s>" % type(value).__name__
        return text.replace("\n", " ")[:200]

    def _require(self, n, where):
        if len(self.stack) < n:
            raise VMError("%s requires %d stack item(s), got %d" % (where, n, len(self.stack)))

    def _has_mark(self):
        return any(x is self.mark_sentinel for x in self.stack)

    def _pop_mark_items(self, where):
        if not self._has_mark():
            raise VMError("%s requires MARK" % where)
        items = []
        while self.stack:
            item = self.stack.pop()
            if item is self.mark_sentinel:
                break
            items.insert(0, item)
        return items

    @staticmethod
    def _unwrap(obj):
        return obj.value if isinstance(obj, TaintedObject) else obj

    @staticmethod
    def _describe_summary(value):
        """Render a value for the call log (same shape as the prototype)."""
        value = VirtualMachine._unwrap(value)
        if isinstance(value, Bound):
            return {"bound": VirtualMachine._describe_summary(value.target),
                    "args": [VirtualMachine._describe_summary(x) for x in value.args]}
        if isinstance(value, MockObject):
            return {"symbol": value.name}
        if isinstance(value, UnknownValue):
            return {"unknown": value.kind}
        if isinstance(value, (tuple, list)):
            return [VirtualMachine._describe_summary(x) for x in value]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return {"type": type(value).__name__}

    def _apply_summary(self, target_func, args_raw):
        """Try the finite return summaries; return (modeled, replacement)."""
        if self.summary_mode == "none":
            return False, None
        # 逐个元素剥掉 TaintedObject 外壳（原型里是 raw(args[0]) 的等价做法）：
        # 摘要只认具体的 str / MockObject / Bound，不认包装层。
        if isinstance(args_raw, tuple):
            args = tuple(self._unwrap(item) for item in args_raw)
        else:
            args = args_raw
        return summarize(self.summary_mode, target_func, args, self.env, self.summary_catalog)

    @staticmethod
    def _is_opaque(obj):
        value = obj.value if isinstance(obj, TaintedObject) else obj
        if isinstance(value, UnknownValue):
            return True
        return bool(getattr(obj, 'opaque', False))

    @classmethod
    def _is_unmodeled_container(cls, obj):
        value = obj.value if isinstance(obj, TaintedObject) else obj
        return cls._is_opaque(obj) or isinstance(value, MockObject)

    def _push_attr(self, attr):
        if isinstance(attr, TaintedObject):
            self.stack.append(attr)
        else:
            self.stack.append(TaintedObject(attr, is_tainted=False))

    def _memo_get(self, key, where):
        name = str(key)
        if name in self.memo:
            self.stack.append(self.memo[name])
            return
        unknown = UnknownValue("memo_missing", "memo[%s] at %s" % (name, where))
        self.stack.append(TaintedObject(unknown, is_tainted=True, source_info="UNRESOLVED"))
        self._mark("incomplete", "UNRESOLVED_MEMO", "memo[%s]" % name)

    def _finalize(self):
        # 6.1：只取得、没有被调用过的危险对象 → kind=reference（fail-closed，不置 is_dangerous）。
        for ref_name, ref_via, ref_pos in self.dangerous_refs:
            if ref_name in self.called_targets:
                continue
            self._add_finding(ref_name, None, kind="reference", via=ref_via, pos=ref_pos)
        self.scan_result["reason_codes"] = list(self.reason_codes)
        self.scan_result["reason_codes"] = list(self.reason_codes)
        self.scan_result["reason_details"] = list(self.reason_details)
        self.scan_result["analysis_status"] = self.analysis_status
        self.scan_result["status_detail"] = self.status_detail
        self.scan_result["findings"] = list(self.findings)
        self.scan_result["unknowns"] = list(self.unknowns)
        self.scan_result["pending_unknowns"] = list(self.pending_unknowns.values())
        self.scan_result["resolved_unknowns"] = list(self.resolved_unknowns)
        self.scan_result["resolved_reason_codes"] = list(self.resolved_reason_codes)
        self.scan_result["stopped_early"] = self.stopped_early
        self.scan_result["reason_code"] = self.reason_codes[0] if self.reason_codes else None
        self.scan_result["unsupported_module"] = self.unsupported_modules[0] if self.unsupported_modules else None
        self.scan_result["unsupported_op"] = self.unsupported_opcodes[0] if self.unsupported_opcodes else None

    # ================= 基础指令 =================

    def handle_noop(self, arg):
        pass

    def handle_tainted_data(self, arg):
        self.stack.append(TaintedObject(arg, is_tainted=True, source_info="PickleInput"))

    def handle_clean_data(self, arg):
        self.stack.append(TaintedObject(arg, is_tainted=False))

    def handle_memoize(self, arg):
        self._require(1, "MEMOIZE")
        self.memo[str(len(self.memo))] = self.stack[-1]

    def handle_binput(self, arg):
        self._require(1, "BINPUT")
        self.memo[str(arg)] = self.stack[-1]

    def handle_long_binput(self, arg):
        self._require(1, "LONG_BINPUT")
        self.memo[str(arg)] = self.stack[-1]

    def handle_binget(self, arg):
        self._memo_get(arg, "BINGET")

    def handle_long_binget(self, arg):
        self._memo_get(arg, "LONG_BINGET")

    def handle_put(self, arg):
        self._require(1, "PUT")
        self.memo[str(arg)] = self.stack[-1]

    def handle_get(self, arg):
        self._memo_get(arg, "GET")

    # ================= GLOBAL / REDUCE =================

    def handle_stack_global(self, arg):
        self._require(2, "STACK_GLOBAL")
        name_obj = self.stack.pop()
        module_obj = self.stack.pop()
        name_val = self._unwrap(name_obj)
        module_val = self._unwrap(module_obj)

        if self.use_kb and module_val in self.env:
            mod_obj = self.env[module_val]
            if name_val in mod_obj.attributes:
                obj = mod_obj.attributes[name_val]
                self._push_attr(obj)
                if getattr(obj, 'is_dangerous', False):
                    self.sink_object_pushed = True
                    # 6.1：先记"取得"，是否只引用由 _finalize 判定。
                    self._remember_reference(getattr(obj, 'name', name_val), "STACK_GLOBAL", True)
                return

        self._record_kb_miss(module_val)
        func_name = f"{module_val}.{name_val}"
        if self.model_kb == "torch" and is_benign_global(func_name):
            self.stack.append(TaintedObject(MockObject(func_name, is_dangerous=False),
                                            is_tainted=False, source_info="torch_kb"))
            return
        token = self._open_unknown("UNRESOLVED_GLOBAL", func_name)
        self.stack.append(TaintedObject(func_name, is_tainted=False, resolution="unresolved", unknown_id=token))

    def handle_global(self, arg):
        if isinstance(arg, str):
            if '\n' in arg:
                module, name = arg.split('\n', 1)
            elif ' ' in arg:
                module, name = arg.split(' ', 1)
            else:
                module, name = None, arg
        else:
            module, name = None, str(arg)
        module = module.strip() if module else None
        name = name.strip() if name else None

        if self.use_kb and module in self.env:
            mod_obj = self.env[module]
            if name in mod_obj.attributes:
                obj = mod_obj.attributes[name]
                self._push_attr(obj)
                if getattr(obj, 'is_dangerous', False):
                    self.sink_object_pushed = True
                    self._remember_reference(getattr(obj, 'name', name), "GLOBAL", True)
                return

        if module is not None:
            self._record_kb_miss(module)
        func_name = f"{module}.{name}" if module else name
        if self.model_kb == "torch" and is_benign_global(func_name):
            self.stack.append(TaintedObject(MockObject(func_name, is_dangerous=False),
                                            is_tainted=False, source_info="torch_kb"))
            return
        token = self._open_unknown("UNRESOLVED_GLOBAL", func_name)
        self.stack.append(TaintedObject(func_name, is_tainted=False, resolution="unresolved", unknown_id=token))

    _SAFE_CTORS = {
        'collections.OrderedDict': dict,
        'collections.defaultdict': dict,
        'collections.Counter': dict,
        'builtins.dict': dict,
        '__builtin__.dict': dict,
        'builtins.list': list,
        '__builtin__.list': list,
        'builtins.tuple': tuple,
        '__builtin__.tuple': tuple,
        'builtins.set': set,
        '__builtin__.set': set,
    }

    def _try_construct(self, target_func, args_obj):
        # 10.3：MockObject 的 str() 带 [Mock]/[DANGER] 前缀，查表必须用规范名
        target_name = (target_func.name if isinstance(target_func, MockObject)
                       else str(target_func))
        factory = self._SAFE_CTORS.get(target_name)
        if factory is None:
            return None
        raw = self._unwrap(args_obj)
        if isinstance(raw, tuple):
            raw_args = [self._unwrap(x) for x in raw]
        elif raw is None:
            raw_args = []
        else:
            raw_args = [raw]
        try:
            if not raw_args:
                value = factory()
            elif len(raw_args) == 1 and isinstance(raw_args[0], dict):
                value = factory(raw_args[0])
            else:
                value = factory(*raw_args)
        except Exception:
            return None
        return TaintedObject(value, is_tainted=False)

    def _is_opaque_callable_target(self, obj):
        """a4b 规则，见模块级 ``unresolvable_call_target``（与 state 引擎共用）。"""
        return unresolvable_call_target(obj)

    def handle_reduce(self, arg):
        self._require(2, "REDUCE")
        args_obj = self.stack.pop()
        func_obj = self.stack.pop()
        target_func = func_obj.value if hasattr(func_obj, 'value') else func_obj
        args_raw = self._unwrap(args_obj)

        # 9.3：model_kb="torch" 时，torch 的重建函数按实参形状建模成良性调用。
        if self.model_kb == "torch" and isinstance(target_func, MockObject):
            if self._torch_call(target_func.name, args_raw):
                return

        # composed 模式：把 partial 已绑定的位置参数补到本次参数之前（与原型一致）。
        if (self.summary_mode == "composed" and isinstance(target_func, Bound)
                and isinstance(args_raw, tuple)):
            args_raw = target_func.args + args_raw
            target_func = target_func.target
            args_obj = TaintedObject(args_raw, is_tainted=getattr(args_obj, 'is_tainted', False),
                                     source_info="partial-args")
            func_obj = TaintedObject(target_func, is_tainted=False,
                                     source_info="partial-target")

        unresolved = (getattr(func_obj, 'resolution', 'resolved') == 'unresolved'
                      or isinstance(target_func, UnknownValue))
        self.call_log.append({
            "pos": (self.current_op or {}).get("pos"),
            "target": target_func.name if isinstance(target_func, MockObject) else None,
            "args": self._describe_summary(args_raw),
        })
        opaque_token = None
        if self._is_opaque_callable_target(func_obj):
            op = self.current_op or {}
            detail = ("opaque return used as call target; opcode=%s pos=%s source=%s value=%r"
                      % (op.get("name"), op.get("pos"),
                         getattr(func_obj, "source_info", "Unknown"),
                         getattr(func_obj, "value", func_obj)))
            opaque_token = self._open_unknown("UNRESOLVED_CALL_TARGET", detail)

        if hasattr(args_obj, 'is_tainted') and args_obj.is_tainted:
            source = getattr(args_obj, 'source_info', 'unknown')
            arg_str = str(getattr(args_obj, 'value', args_obj))
            if len(arg_str) > 200:
                arg_str = arg_str[:200] + "..."
            self.taint_chain_log.append({
                "step": "REDUCE",
                "func": str(target_func),
                "tainted_arg": arg_str,
                "source": source,
            })

        # 返回摘要先算：9.2 起解析器（locate/getattr/import_module/__import__）
        # 在 lookup/composed 模式下不是 sink，它们只负责把目标对象还原出来。
        modeled, replacement = self._apply_summary(target_func, args_raw)
        resolver = modeled and self._is_resolver(target_func)

        # 6.1：唯一的调用门控，sink 判定只在这里做一次。
        if resolver:
            # 解析器本身被调用了，但它不是 sink：记进 called_targets 以免
            # _finalize 把它的 GLOBAL 引用误报成 reference finding。
            self.called_targets.add(target_func.name if isinstance(target_func, MockObject)
                                    else str(target_func))
            is_sink = False
        else:
            is_sink = self._on_call(target_func, args_obj, via="REDUCE")

        if is_sink:
            pass  # finding 已由 _on_call 记录（kind=call）
        else:
            self._record_reason("REDUCE_NON_SINK", str(target_func))
            if not modeled:
                constructed = self._try_construct(target_func, args_obj)
                if constructed is not None:
                    token = getattr(func_obj, "unknown_id", None)
                    if token is not None:
                        self._resolve_unknown(token, "constructor:%s" % str(target_func))
                    self.stack.append(constructed)
                    return
                if unresolved:
                    self._mark("incomplete", "UNRESOLVED_CALL_TARGET", str(target_func))

        if modeled:
            name = target_func.name if isinstance(target_func, MockObject) else str(target_func)
            if replacement is not None:
                # 摘要成功：撤下 a4b 为 opaque 目标登记的 unknown，避免"假 incomplete"。
                if opaque_token is not None:
                    self._resolve_unknown(opaque_token, "summary:%s" % name)
                # 9.2：还原出来的目标如果本身危险，先记"取得"；之后被调用时由门控
                # 覆盖（called_targets 命中后 _finalize 不会重复报 reference）。
                resolved_name = getattr(replacement, 'name', None)
                if getattr(replacement, 'is_dangerous', False) and isinstance(resolved_name, str):
                    self._remember_reference(resolved_name, "SUMMARY:%s" % name, True)
                self.stack.append(TaintedObject(replacement, is_tainted=True,
                                                source_info="summary:" + name))
            else:
                # 9.2：解析器还原不了 -> 明确的"未解析调用目标"，不放行。
                token = self._open_unknown(
                    "UNRESOLVED_CALL_TARGET" if resolver else "SUMMARY_PRECONDITION_UNMET", name)
                self.stack.append(TaintedObject(UnknownValue("summary", name), is_tainted=True,
                                                opaque=True, resolution="unresolved",
                                                unknown_id=token))
            return

        func_str = str(target_func)
        if "getattr" in func_str:
            arg_value = self._unwrap(args_obj)
            if isinstance(arg_value, tuple) and len(arg_value) >= 2:
                self.do_getattr(args_obj)
                return

        self.stack.append(TaintedObject(f"Result({func_str})", is_tainted=True, opaque=True))

    def do_getattr(self, args_obj):
        if not self.use_kb:
            self.stack.append(TaintedObject(UnknownValue("getattr", "KB disabled"), is_tainted=True))
            return
        items = self._unwrap(args_obj)
        if not isinstance(items, tuple) or len(items) < 2:
            self.stack.append(TaintedObject(UnknownValue("getattr", "malformed args"), is_tainted=True))
            self._mark("incomplete", "GETATTR_UNRESOLVED", "malformed args")
            return
        target_val = self._unwrap(items[0])
        attr_val = self._unwrap(items[1])
        if isinstance(target_val, MockObject) and attr_val in target_val.attributes:
            obj = target_val.attributes[attr_val]
            self._push_attr(obj)
            if getattr(obj, 'is_dangerous', False):
                self._remember_reference(getattr(obj, 'name', attr_val), "GETATTR", True)
            return
        if isinstance(target_val, UnknownValue):
            self.stack.append(TaintedObject(UnknownValue("getattr", repr(target_val)), is_tainted=True))
            self._mark("incomplete", "GETATTR_UNRESOLVED", repr(target_val))
            return
        self.stack.append(TaintedObject(UnknownValue("getattr", "%r.%r" % (target_val, attr_val)), is_tainted=True))
        self._mark("incomplete", "GETATTR_UNRESOLVED", "%r.%r" % (target_val, attr_val))

    # ================= 容器与对象 =================

    def handle_empty_dict(self, arg):
        self.stack.append(TaintedObject({}, is_tainted=False,
                                        depth=self._count_items(0, 1)))


    def handle_empty_list(self, arg):
        self.stack.append(TaintedObject([], is_tainted=False,
                                        depth=self._count_items(0, 1)))


    def handle_empty_tuple(self, arg):
        self.stack.append(TaintedObject((), is_tainted=False,
                                        depth=self._count_items(0, 1)))


    def handle_newtrue(self, arg):
        self.stack.append(TaintedObject(True, is_tainted=False))

    def handle_newfalse(self, arg):
        self.stack.append(TaintedObject(False, is_tainted=False))

    def handle_tainted_bytes(self, arg):
        self.stack.append(TaintedObject(arg, is_tainted=True, source_info="PickleInput"))

    def handle_long1(self, arg):
        if isinstance(arg, (bytes, bytearray)):
            value = int.from_bytes(arg, 'little', signed=True)
        else:
            value = int(arg)
        self.stack.append(TaintedObject(value, is_tainted=False))

    def handle_float(self, arg):
        self.stack.append(TaintedObject(float(arg), is_tainted=False))

    def handle_binpersid(self, arg):
        self._require(1, "BINPERSID")
        pid_obj = self.stack.pop()
        if self.model_kb == "torch":
            from .torch_kb import pid_ok
            pid_value = self._unwrap(pid_obj)
            if isinstance(pid_value, tuple):
                pid_value = tuple(self._unwrap(x) for x in pid_value)
            if pid_ok(pid_value):
                self.stack.append(TaintedObject(MockObject("torch.storage", is_dangerous=False),
                                                is_tainted=False, source_info="torch_kb:pid"))
                return
        pid = pid_obj
        detail = self._safe_detail(pid)
        self.stack.append(TaintedObject(UnknownValue("persistent_id", detail), is_tainted=True,
                                        source_info="BINPERSID"))
        self._mark("incomplete", "PERSISTENT_ID_UNRESOLVED", detail)

    def handle_append(self, arg):
        self._require(2, "APPEND")
        item = self.stack.pop()
        container = self.stack.pop()
        value = self._unwrap(container)
        if self._is_unmodeled_container(container):
            self._mark("incomplete", "CONTAINER_UNMODELED", "APPEND")
            self.stack.append(container)
            return
        if not isinstance(value, list):
            raise VMError("APPEND target is not a list")
        value.append(item)
        if getattr(item, 'is_tainted', False):
            container.is_tainted = True
        container.depth = self._count_items(1, max(getattr(container, 'depth', 0),
                                                   getattr(item, 'depth', 0) + 1))
        self.stack.append(container)


    def _mark_index(self, where):
        if not self._has_mark():
            raise VMError("%s requires MARK" % where)
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index] is self.mark_sentinel:
                return index
        raise VMError("%s requires MARK" % where)

    def handle_appends(self, arg):
        index = self._mark_index("APPENDS")
        if index < 1:
            raise VMError("APPENDS requires a container below MARK")
        container = self.stack[index - 1]
        value = self._unwrap(container)
        if self._is_unmodeled_container(container):
            self._mark("incomplete", "CONTAINER_UNMODELED", "APPENDS")
            self.stack = self.stack[:index - 1] + [container]
            return
        if not isinstance(value, list):
            raise VMError("APPENDS target is not a list")
        items = self.stack[index + 1:]
        value.extend(items)
        if any(getattr(i, 'is_tainted', False) for i in items):
            container.is_tainted = True
        container.depth = self._count_items(len(items), max(getattr(container, 'depth', 0),
                                                           self._items_depth(items)))
        self.stack = self.stack[:index - 1] + [container]


    def handle_setitem(self, arg):
        self._require(3, "SETITEM")
        container = self.stack[-3]
        key_obj = self.stack[-2]
        val_obj = self.stack[-1]
        mapping = self._unwrap(container)
        if self._is_unmodeled_container(container):
            self._mark("incomplete", "CONTAINER_UNMODELED", "SETITEM")
            self.stack.pop(); self.stack.pop(); self.stack.pop()
            self.stack.append(container)
            return
        if not isinstance(mapping, dict):
            raise VMError("SETITEM target is not a dict")
        key = self._unwrap(key_obj)
        try:
            hash(key)
        except TypeError:
            raise VMError("SETITEM key is unhashable: %r" % (type(key).__name__,))
        self.stack.pop()
        self.stack.pop()
        self.stack.pop()
        mapping[key] = val_obj
        if getattr(val_obj, 'is_tainted', False):
            container.is_tainted = True
        container.depth = self._count_items(1, max(getattr(container, 'depth', 0),
                                                   getattr(val_obj, 'depth', 0) + 1))
        self.stack.append(container)


    def handle_setitems(self, arg):
        index = self._mark_index("SETITEMS")
        if index < 1:
            raise VMError("SETITEMS requires a container below MARK")
        container = self.stack[index - 1]
        mapping = self._unwrap(container)
        if self._is_unmodeled_container(container):
            self._mark("incomplete", "CONTAINER_UNMODELED", "SETITEMS")
            self.stack = self.stack[:index - 1] + [container]
            return
        if not isinstance(mapping, dict):
            raise VMError("SETITEMS target is not a dict")
        items = self.stack[index + 1:]
        if len(items) % 2 != 0:
            raise VMError("SETITEMS requires key/value pairs")
        pairs = []
        for cursor in range(0, len(items), 2):
            key = self._unwrap(items[cursor])
            try:
                hash(key)
            except TypeError:
                raise VMError("SETITEMS key is unhashable: %r" % (type(key).__name__,))
            pairs.append((key, items[cursor + 1]))
        for key, value in pairs:
            mapping[key] = value
            if getattr(value, 'is_tainted', False):
                container.is_tainted = True
        container.depth = self._count_items(len(items), max(getattr(container, 'depth', 0),
                                                           self._items_depth(items)))
        self.stack = self.stack[:index - 1] + [container]


    def handle_newobj(self, arg):
        self._require(2, "NEWOBJ")
        args_obj = self.stack.pop()
        cls_obj = self.stack.pop()
        cls = self._unwrap(cls_obj)
        # 6.1：NEWOBJ 等价于 cls(*args)，走同一个门控。
        self._on_call(cls, args_obj, via="NEWOBJ")
        if isinstance(cls, MockObject):
            instance = MockObject(cls.name, is_dangerous=cls.is_dangerous)
        elif isinstance(cls, str):
            instance = MockObject(cls)
        elif isinstance(cls, UnknownValue):
            instance = UnknownValue("newobj", repr(cls))
            self._mark("incomplete", "NEWOBJ_UNRESOLVED", repr(cls))
        else:
            instance = cls
        self.stack.append(TaintedObject(instance,
                                        is_tainted=getattr(args_obj, 'is_tainted', False),
                                        source_info="NEWOBJ"))


    def _apply_state(self, instance, state):
        if isinstance(state, tuple) and len(state) == 2:
            for part in state:
                if isinstance(part, dict):
                    self._apply_state(instance, part)
            return
        if not isinstance(state, dict):
            self._mark("incomplete", "BUILD_STATE_UNRESOLVED", type(state).__name__)
            return
        if isinstance(instance, MockObject):
            # 6.1：对象带 __setstate__ 时，BUILD 实际会调用它。
            setstate = instance.attributes.get('__setstate__')
            if setstate is not None:
                self._on_call(setstate, TaintedObject(state, is_tainted=True),
                              via="BUILD_SETSTATE")
            for key, value in state.items():
                instance.attributes[str(key)] = value
        elif isinstance(instance, dict):
            instance.update(state)
        else:
            self._mark("incomplete", "BUILD_TARGET_UNRESOLVED", type(instance).__name__)


    def handle_build(self, arg):
        self._require(2, "BUILD")
        state_obj = self.stack.pop()
        obj_obj = self.stack[-1]
        instance = self._unwrap(obj_obj)
        state = self._unwrap(state_obj)
        self._apply_state(instance, state)

    def handle_inst(self, arg):
        items = self._pop_mark_items("INST")
        if isinstance(arg, str):
            parts = arg.replace('\n', ' ').split()
            module = parts[0] if len(parts) >= 2 else None
            name = parts[1] if len(parts) >= 2 else (parts[0] if parts else arg)
        else:
            module, name = None, str(arg)
        target = None
        if self.use_kb and module in self.env:
            mod_obj = self.env[module]
            if name in mod_obj.attributes:
                target = mod_obj.attributes[name]
        func_name = f"{module}.{name}" if module else name
        args_obj = TaintedObject(tuple(items),
                                 is_tainted=any(getattr(i, 'is_tainted', False) for i in items))
        # 6.1：INST 也是一次调用，走同一个门控；finding 的 detail 仍沿用第一个实参（保持旧输出）。
        if self._on_call(target if target is not None else func_name, args_obj, via="INST",
                         finding_args=items[0] if items else TaintedObject(None)):
            self.stack.append(TaintedObject(f"Result({func_name})", is_tainted=True, opaque=True))
            return
        if target is None:
            self._mark("incomplete", "UNRESOLVED_GLOBAL", func_name)
        self.stack.append(TaintedObject(f"Result({func_name})", is_tainted=True, opaque=True))


    def handle_obj(self, arg):
        """协议 1 的 OBJ：类对象已在栈上（MARK 之下），语义与 INST 一致。

        6.2：与 INST 的唯一区别是目标来自栈而不是 opcode 参数；调用仍走同一个门控。
        """
        items = self._pop_mark_items("OBJ")
        self._require(1, "OBJ")
        cls_obj = self.stack.pop()
        target = self._unwrap(cls_obj)
        func_name = str(target)
        args_obj = TaintedObject(tuple(items),
                                 is_tainted=any(getattr(i, 'is_tainted', False) for i in items))
        if self._on_call(target, args_obj, via="OBJ",
                         finding_args=items[0] if items else TaintedObject(None)):
            self.stack.append(TaintedObject(f"Result({func_name})", is_tainted=True, opaque=True))
            return
        if isinstance(target, UnknownValue):
            self._mark("incomplete", "UNRESOLVED_GLOBAL", func_name)
        self.stack.append(TaintedObject(f"Result({func_name})", is_tainted=True, opaque=True))

    def handle_newobj_ex(self, arg):
        """协议 4 的 NEWOBJ_EX：栈上是 (cls, args, kwargs)，调用 cls(*args, **kwargs)。"""
        self._require(3, "NEWOBJ_EX")
        kwargs_obj = self.stack.pop()
        args_obj = self.stack.pop()
        cls_obj = self.stack.pop()
        cls = self._unwrap(cls_obj)
        self._on_call(cls, args_obj, via="NEWOBJ_EX")
        if isinstance(cls, MockObject):
            instance = MockObject(cls.name, is_dangerous=cls.is_dangerous)
        elif isinstance(cls, str):
            instance = MockObject(cls)
        elif isinstance(cls, UnknownValue):
            instance = UnknownValue("newobj_ex", repr(cls))
            self._mark("incomplete", "NEWOBJ_UNRESOLVED", repr(cls))
        else:
            instance = cls
        self.stack.append(TaintedObject(instance,
                                        is_tainted=getattr(args_obj, 'is_tainted', False),
                                        source_info="NEWOBJ_EX"))

    # ================= 栈指令 =================

    def handle_mark(self, arg):
        self.stack.append(self.mark_sentinel)

    def handle_pop(self, arg):
        self._require(1, "POP")
        self.stack.pop()

    def handle_pop_mark(self, arg):
        if not self._has_mark():
            raise VMError("POP_MARK requires MARK")
        while self.stack:
            if self.stack.pop() is self.mark_sentinel:
                break

    def handle_dup(self, arg):
        self._require(1, "DUP")
        self.stack.append(self.stack[-1])

    def handle_tuple_variable(self, arg):
        items = self._pop_mark_items("TUPLE")
        is_tainted = any(getattr(i, 'is_tainted', False) for i in items)
        depth = self._count_items(len(items), self._items_depth(items))
        self.stack.append(TaintedObject(tuple(items), is_tainted=is_tainted, depth=depth))


    def handle_tuple_fixed(self, count):
        self._require(count, "TUPLE%d" % count)
        items = [self.stack.pop() for _ in range(count)][::-1]
        is_tainted = any(getattr(i, 'is_tainted', False) for i in items)
        source = "Unknown"
        if is_tainted:
            for i in items:
                if getattr(i, 'is_tainted', False):
                    source = getattr(i, 'source_info', 'Unknown')
                    break
        depth = self._count_items(len(items), self._items_depth(items))
        self.stack.append(TaintedObject(tuple(items), is_tainted=is_tainted, source_info=source,
                                        depth=depth))


    def handle_list(self, arg):
        items = self._pop_mark_items("LIST")
        depth = self._count_items(len(items), self._items_depth(items))
        self.stack.append(TaintedObject(list(items),
                                        is_tainted=any(getattr(i, 'is_tainted', False) for i in items),
                                        depth=depth))


    def handle_dict(self, arg):
        index = self._mark_index("DICT")
        items = self.stack[index + 1:]
        if len(items) % 2 != 0:
            raise VMError("DICT requires key/value pairs")
        mapping = {}
        for cursor in range(0, len(items), 2):
            key = self._unwrap(items[cursor])
            try:
                hash(key)
            except TypeError:
                raise VMError("DICT key is unhashable: %r" % (type(key).__name__,))
            mapping[key] = items[cursor + 1]
        depth = self._count_items(len(items), self._items_depth(items))
        self.stack = self.stack[:index]
        self.stack.append(TaintedObject(mapping, is_tainted=False, depth=depth))


    def handle_stop(self, arg):
        pass

    # ================= 兼容旧接口 =================

    def trigger_alarm(self, func_name, args):
        """兼容旧接口：显式要求记一次报警（不是 opcode 调用路径）。"""
        self._on_call(func_name, args, via="TRIGGER_ALARM")
