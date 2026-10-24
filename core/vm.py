# core/vm.py (V2.0 - 集成消融实验开关版)

from .sim_env import init_simulation_env, MockObject
from analysis.rules import SecurityPolicy

class TaintedObject:
    def __init__(self, value, is_tainted=True, source_info="Unknown"):
        self.value = value
        self.is_tainted = is_tainted
        self.source_info = source_info
        self.taint_chain = []   # 新增：记录传播历史

    def __repr__(self):
        tag = "[T]" if self.is_tainted else "[C]"
        val_str = repr(self.value)
        if len(val_str) > 50: val_str = val_str[:50] + "..."
        return f"{tag} {val_str}"

class VirtualMachine:
    def __init__(self, use_kb=True, use_taint=False):
        """
        :param use_kb: 是否启用模拟环境知识库 (Knowledge Base)
        :param use_taint: 是否启用污点分析策略 (Taint Analysis)
        """
        self.stack = []
        self.memo = {}
        self.use_kb = use_kb
        self.use_taint = use_taint
        
        # 如果不启用知识库，则初始化为空环境
        self.env = init_simulation_env() if use_kb else {} 
        
        self.mark_sentinel = object()
        self.scan_result = {"is_dangerous": False, "sink": None, "detail": None,
                            "reason_code": None, "unsupported_module": None, "unsupported_op": None}

        # 新增：记录污点传播路径
        self.taint_chain_log = []

        # [Phase2 诊断] 仅记录，不参与任何判定
        self.reason_events = []
        self.unsupported_modules = []
        self.unsupported_opcodes = []
        self.sink_object_pushed = False

        self.dispatch_table = {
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
            'BUILD': self.handle_build,
            'SETITEM': self.handle_setitem,
            'SETITEMS': self.handle_setitems,
            'APPEND': self.handle_append,
            'APPENDS': self.handle_appends,
            'INST': self.handle_inst,
            'GET': self.handle_get,
            'PUT': self.handle_put,
            'REDUCE': self.handle_reduce,
            'STOP': self.handle_stop
        }

    def run(self, ops):

        self.op_history = []          # 新增：记录所有执行过的opcode
        self.stack_trace = []         # 新增：记录关键栈变化

        for op in ops:

            # 记录执行前栈顶
            before_stack = list(self.stack[-5:])  # 只保留最后5个，避免太长

            handler = self.dispatch_table.get(op['name'])
            if handler is None:
                self.unsupported_opcodes.append(op['name'])
                self._record_reason("UNSUPPORTED_OPCODE")
            if handler:
                try:
                    handler(op['arg'])
                except:
                    self._record_reason("EXCEPTION")

            # 记录执行后栈顶
            after_stack = list(self.stack[-5:])

            # 只记录发生了变化的步骤，或者直接全记
            self.op_history.append(op['name'])
            self.stack_trace.append({
                "opcode": op['name'],
                "arg": op.get('arg'),
                "before_stack": before_stack,
                "after_stack": after_stack,
            })
            
            if self.scan_result["is_dangerous"]:
                break

        self._finalize_reason()

        # 把新记录加进返回结果
        self.scan_result["op_history"] = self.op_history
        self.scan_result["stack_trace"] = self.stack_trace
        self.scan_result["taint_chain_log"] = self.taint_chain_log
        return self.scan_result



    # ================= 指令处理逻辑 =================

    def handle_tainted_data(self, arg):
        # 始终标记外部输入为 tainted
        self.stack.append(TaintedObject(arg, is_tainted=True, source_info="PickleInput"))

    def handle_clean_data(self, arg):
        self.stack.append(TaintedObject(arg, is_tainted=False))

    def handle_memoize(self, arg):
        if self.stack:
            idx = len(self.memo)
            self.memo[str(idx)] = self.stack[-1]

    def handle_binput(self, arg):
        if self.stack: self.memo[str(arg)] = self.stack[-1]

    def handle_binget(self, arg):
        key = str(arg)
        if key in self.memo: self.stack.append(self.memo[key])
        else: self.stack.append(TaintedObject("Unresolved_Memo", is_tainted=True))

    def handle_stack_global(self, arg):
        if len(self.stack) < 2: return
        name_obj = self.stack.pop()
        module_obj = self.stack.pop()
        name_val = name_obj.value if hasattr(name_obj, 'value') else str(name_obj)
        module_val = module_obj.value if hasattr(module_obj, 'value') else str(module_obj)

        # 消融实验点：如果关闭 KB，则直接作为字符串处理，不进行对象映射
        if self.use_kb and module_val in self.env:
            mod_obj = self.env[module_val]
            if name_val in mod_obj.attributes:
                self.stack.append(TaintedObject(mod_obj.attributes[name_val], is_tainted=False))
                if getattr(self.stack[-1].value, 'is_dangerous', False):
                    self.sink_object_pushed = True
                return

        self._record_kb_miss(module_val)

        func_name = f"{module_val}.{name_val}"
        self.stack.append(TaintedObject(func_name, is_tainted=False))

    def handle_global(self, arg):
        if isinstance(arg, str):
            if '\n' in arg: module, name = arg.split('\n', 1)
            elif ' ' in arg: module, name = arg.split(' ', 1)
            else: module, name = None, arg
        else: module, name = None, str(arg)
        module, name = (module.strip() if module else None), (name.strip() if name else None)

        # 消融实验点：检查是否启用知识库进行语义解析
        if self.use_kb and module in self.env:
            mod_obj = self.env[module]
            if name in mod_obj.attributes:
                self.stack.append(TaintedObject(mod_obj.attributes[name], is_tainted=False))
                if getattr(self.stack[-1].value, 'is_dangerous', False):
                    self.sink_object_pushed = True
                return

        if module is not None:
            self._record_kb_miss(module)

        func_name = f"{module}.{name}" if module else name
        self.stack.append(TaintedObject(func_name, is_tainted=False))

    def handle_reduce(self, arg):
        if len(self.stack) < 2:
            self._record_reason("STACK_UNDERFLOW")
            return
        args_obj = self.stack.pop()
        func_obj = self.stack.pop()
        target_func = func_obj.value if hasattr(func_obj, 'value') else func_obj


        # ===== 新增：记录污点传播 =====
        if hasattr(args_obj, 'is_tainted') and args_obj.is_tainted:
            # 尽量提取来源信息
            source = getattr(args_obj, 'source_info', 'unknown')
            # 提取参数值的字符串表示（可能很长，截断一下）
            arg_str = str(getattr(args_obj, 'value', args_obj))
            if len(arg_str) > 200:
                arg_str = arg_str[:200] + "..."
            # 记录一条完整路径
            self.taint_chain_log.append({
                "step": "REDUCE",
                "func": str(target_func),
                "tainted_arg": arg_str,
                "source": source
            })
    # ===== 新增结束 =====

        
        # 判断是否命中危险函数 (Sink)
        is_sink = False
        if hasattr(target_func, 'is_dangerous') and target_func.is_dangerous:
            is_sink = True
        elif SecurityPolicy.is_sink(str(target_func)):
            is_sink = True

        if is_sink:
            # 消融实验核心逻辑：
            # 1. 如果不启用污点分析 (not self.use_taint)，则只要是高危函数就报警（模拟 Keyword 方法）
            # 2. 如果启用污点分析，则必须满足“高危函数 + 参数受控 (is_tainted)”才报警
            if not self.use_taint or args_obj.is_tainted:
                self.trigger_alarm(str(target_func), args_obj)
                return

        if is_sink and self.use_taint and not args_obj.is_tainted:
            self._record_reason("TAINT_BLOCKED")

        if not is_sink:
            self._record_reason("REDUCE_NON_SINK")

        # 反射模拟逻辑：仅在启用 KB 时更有意义，但作为基础语义保留
        func_str = str(target_func)
        if "getattr" in func_str and isinstance(args_obj.value, tuple) and len(args_obj.value) >= 2:
            self.do_getattr(args_obj)
            return

        self.stack.append(TaintedObject(f"Result({func_str})", is_tainted=True))

    def do_getattr(self, args_obj):
        # 只有在启用 KB 且反射目标在知识库中时，才能精准还原语义
        if not self.use_kb:
            self.stack.append(TaintedObject("Result(getattr)", is_tainted=True))
            return
        try:
            target, attr = args_obj.value[0], args_obj.value[1]
            target_val = target.value if hasattr(target, 'value') else target
            attr_val = attr.value if hasattr(attr, 'value') else attr
            if isinstance(target_val, MockObject) and attr_val in target_val.attributes:
                self.stack.append(TaintedObject(target_val.attributes[attr_val], is_tainted=False))
                return
        except:
            pass
        self.stack.append(TaintedObject("Result(getattr)", is_tainted=True))

    # ===== Pickle 容器与对象指令 =====
    def _pop_mark_items(self):
        items = []
        while self.stack:
            item = self.stack.pop()
            if item is self.mark_sentinel:
                break
            items.insert(0, item)
        return items

    def handle_empty_dict(self, arg):
        self.stack.append(TaintedObject({}, is_tainted=False))

    def handle_empty_list(self, arg):
        self.stack.append(TaintedObject([], is_tainted=False))

    def handle_empty_tuple(self, arg):
        self.stack.append(TaintedObject((), is_tainted=False))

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

    def handle_long_binput(self, arg):
        if self.stack:
            self.memo[str(arg)] = self.stack[-1]

    def handle_long_binget(self, arg):
        key = str(arg)
        if key in self.memo:
            self.stack.append(self.memo[key])
        else:
            self.stack.append(TaintedObject("Unresolved_Memo", is_tainted=True))

    def handle_binpersid(self, arg):
        if self.stack:
            self.stack.pop()
        self.stack.append(TaintedObject("PersistentStorage", is_tainted=True, source_info="BINPERSID"))

    def handle_put(self, arg):
        if self.stack:
            self.memo[str(arg)] = self.stack[-1]

    def handle_get(self, arg):
        key = str(arg)
        if key in self.memo:
            self.stack.append(self.memo[key])
        else:
            self.stack.append(TaintedObject("Unresolved_Memo", is_tainted=True))

    def handle_append(self, arg):
        if len(self.stack) < 2:
            return
        item = self.stack.pop()
        container = self.stack.pop()
        value = container.value if hasattr(container, 'value') else container
        if isinstance(value, list):
            value.append(item)
        self.stack.append(container)

    def handle_appends(self, arg):
        items = self._pop_mark_items()
        if not self.stack:
            return
        container = self.stack.pop()
        value = container.value if hasattr(container, 'value') else container
        if isinstance(value, list):
            value.extend(items)
        self.stack.append(container)

    def handle_setitem(self, arg):
        if len(self.stack) < 3:
            return
        item_value = self.stack.pop()
        item_key = self.stack.pop()
        container = self.stack.pop()
        mapping = container.value if hasattr(container, 'value') else container
        if isinstance(mapping, dict):
            key = item_key.value if hasattr(item_key, 'value') else item_key
            mapping[key] = item_value.value if hasattr(item_value, 'value') else item_value
        self.stack.append(container)

    def handle_setitems(self, arg):
        items = self._pop_mark_items()
        if not self.stack:
            return
        container = self.stack.pop()
        mapping = container.value if hasattr(container, 'value') else container
        if isinstance(mapping, dict):
            for index in range(0, len(items) - 1, 2):
                key_obj = items[index]
                val_obj = items[index + 1]
                key = key_obj.value if hasattr(key_obj, 'value') else key_obj
                mapping[key] = val_obj.value if hasattr(val_obj, 'value') else val_obj
        self.stack.append(container)

    def handle_newobj(self, arg):
        if len(self.stack) < 2:
            return
        args_obj = self.stack.pop()
        cls_obj = self.stack.pop()
        cls = cls_obj.value if hasattr(cls_obj, 'value') else cls_obj
        if isinstance(cls, MockObject):
            instance = MockObject(cls.name, is_dangerous=cls.is_dangerous)
        elif isinstance(cls, str):
            instance = MockObject(cls)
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
            return
        if isinstance(instance, MockObject):
            for key, value in state.items():
                instance.attributes[str(key)] = value
        elif isinstance(instance, dict):
            instance.update(state)

    def handle_build(self, arg):
        if len(self.stack) < 2:
            return
        state_obj = self.stack.pop()
        obj_obj = self.stack[-1]
        instance = obj_obj.value if hasattr(obj_obj, 'value') else obj_obj
        state = state_obj.value if hasattr(state_obj, 'value') else state_obj
        self._apply_state(instance, state)

    def handle_inst(self, arg):
        arg_items = self._pop_mark_items()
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
        is_sink = False
        if isinstance(target, MockObject) and target.is_dangerous:
            is_sink = True
        elif SecurityPolicy.is_sink(func_name):
            is_sink = True
        if is_sink:
            self.trigger_alarm(func_name, arg_items[0] if arg_items else TaintedObject(None))
            return
        self.stack.append(TaintedObject(f"Result({func_name})", is_tainted=True))

    # ===== [Phase2 诊断] 仅记录，不参与判定 =====
    _VALUE_PRODUCING_OPS = {
        "EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE", "SHORT_BINBYTES", "BINBYTES",
        "NEWTRUE", "NEWFALSE", "NEWOBJ", "BUILD", "SETITEM", "SETITEMS",
        "APPEND", "APPENDS", "INST", "OBJ",
    }

    def _record_reason(self, code):
        self.reason_events.append(code)

    def _record_kb_miss(self, module_name):
        if module_name:
            self.unsupported_modules.append(str(module_name))

    def _first_unsupported_op(self):
        for name in self.unsupported_opcodes:
            if name in self._VALUE_PRODUCING_OPS:
                return name
        return self.unsupported_opcodes[0] if self.unsupported_opcodes else None

    def _finalize_reason(self):
        if self.scan_result.get("is_dangerous"):
            code = "SINK_HIT"
        elif "EXCEPTION" in self.reason_events:
            code = "EXCEPTION"
        elif "STACK_UNDERFLOW" in self.reason_events:
            code = "STACK_UNDERFLOW"
        elif "REDUCE_NON_SINK" in self.reason_events:
            code = "REDUCE_NON_SINK"
        elif "TAINT_BLOCKED" in self.reason_events:
            code = "TAINT_BLOCKED"
        elif self.unsupported_modules:
            code = "KB_MISS"
        elif self.unsupported_opcodes:
            code = "UNSUPPORTED_OPCODE"
        else:
            code = None
        self.scan_result["reason_code"] = code
        self.scan_result["unsupported_module"] = self.unsupported_modules[0] if self.unsupported_modules else None
        self.scan_result["unsupported_op"] = self._first_unsupported_op()

    # ===== [Phase2 诊断] 结束 =====

    def trigger_alarm(self, func_name, args):
        self.scan_result["is_dangerous"] = True
        self.scan_result["sink"] = func_name
        try: arg_str = str(args.value).replace('\n', ' ')[:100]
        except: arg_str = "Unknown"
        self.scan_result["detail"] = arg_str

    def handle_mark(self, arg): self.stack.append(self.mark_sentinel)
    def handle_pop(self, arg):
        if self.stack: self.stack.pop()
    def handle_pop_mark(self, arg):
        while self.stack:
            if self.stack.pop() is self.mark_sentinel: break
    def handle_tuple_variable(self, arg):
        items = []
        while self.stack:
            item = self.stack.pop()
            if item is self.mark_sentinel: break
            items.insert(0, item)
        is_tainted = any(i.is_tainted for i in items if isinstance(i, TaintedObject))
        self.stack.append(TaintedObject(tuple(items), is_tainted=is_tainted))
    def handle_tuple_fixed(self, count):
        items = [self.stack.pop() for _ in range(count) if self.stack][::-1]
        is_tainted = any(i.is_tainted for i in items if isinstance(i, TaintedObject))

        # 新增：尝试提取子元素的来源
        source = "Unknown"
        if is_tainted:
            for i in items:
                if isinstance(i, TaintedObject) and i.is_tainted:
                    source = getattr(i, 'source_info', 'Unknown')
                    break

        self.stack.append(TaintedObject(tuple(items), is_tainted=is_tainted, source_info=source))
    def handle_list(self, arg): self.handle_tuple_variable(arg)
    def handle_dict(self, arg):
        self.handle_pop_mark(arg)
        self.stack.append(TaintedObject("Dict_Result", is_tainted=True))
    def handle_stop(self, arg): pass
    def handle_dup(self, arg):
        if self.stack: self.stack.append(self.stack[-1])
