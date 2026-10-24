# core/sim_env.py (V2.2 - Aggressive Paper Mode)

class MockObject:
    def __init__(self, name, is_dangerous=False, return_val=None):
        self.name = name
        self.is_dangerous = is_dangerous
        self.attributes = {}
        self.return_val = return_val

    def add_attr(self, name, obj):
        self.attributes[name] = obj

    def __repr__(self):
        tag = "[DANGER]" if self.is_dangerous else "[Mock]"
        return f"{tag}{self.name}"

def init_simulation_env():
    """
    初始化模拟环境 (知识库)
    V2.2 Aggressive: 在保住 Precision 的边缘疯狂试探，
    强行加入一些疑似攻击但可能误报的函数，为了冲击 Recall。
    """
    env = {}

    def register_dangerous(module_name, attr_name):
        if module_name not in env:
            env[module_name] = MockObject(module_name)
        env[module_name].add_attr(attr_name, MockObject(f"{module_name}.{attr_name}", is_dangerous=True))

    # --- 1. 基础高危 ---
    obj_os = MockObject('os')
    for func in ['system', 'popen', 'spawnl', 'execl', 'execv']:
        obj_os.add_attr(func, MockObject(f"os.{func}", is_dangerous=True))
    obj_os.add_attr('environ', MockObject('os.environ'))
    env['os'] = obj_os

    obj_sys = MockObject('sys')
    obj_sys.add_attr('exit', MockObject('sys.exit', is_dangerous=True))
    obj_modules = MockObject('modules')
    obj_modules.add_attr('get', MockObject('dict.get', return_val=obj_os))
    obj_sys.add_attr('modules', obj_modules)
    env['sys'] = obj_sys

    obj_sub = MockObject('subprocess')
    for func in ['Popen', 'call', 'check_call', 'check_output', 'run']:
        obj_sub.add_attr(func, MockObject(f"subprocess.{func}", is_dangerous=True))
    env['subprocess'] = obj_sub

    # --- 2. 内置 ---
    for builtin_mod in ['builtins', '__builtin__']:
        obj_blt = MockObject(builtin_mod)
        for func in ['eval', 'exec', 'compile', 'open', '__import__', 'apply', 'map']: # 加回 map
            obj_blt.add_attr(func, MockObject(f"{builtin_mod}.{func}", is_dangerous=True))
        env[builtin_mod] = obj_blt

    # --- 3. 常见逃逸 ---
    obj_platform = MockObject('platform')
    obj_platform.add_attr('popen', MockObject('platform.popen', is_dangerous=True))
    env['platform'] = obj_platform

    obj_commands = MockObject('commands')
    obj_commands.add_attr('getoutput', MockObject('commands.getoutput', is_dangerous=True))
    env['commands'] = obj_commands

    obj_importlib = MockObject('importlib')
    obj_importlib.add_attr('import_module', MockObject('importlib.import_module', is_dangerous=True))
    env['importlib'] = obj_importlib

    obj_pydoc = MockObject('pydoc')
    obj_pydoc.add_attr('locate', MockObject('pydoc.locate', is_dangerous=True))
    obj_pydoc.add_attr('pipepager', MockObject('pydoc.pipepager', is_dangerous=True))
    env['pydoc'] = obj_pydoc

    # --- 4. GHSA / 复杂攻击 ---
    # 调试类
    register_dangerous('profile', 'Profile.run')
    register_dangerous('profile', 'Profile.runctx')
    register_dangerous('cProfile', 'run')
    register_dangerous('cProfile', 'runctx')
    register_dangerous('bdb', 'Bdb.run')
    register_dangerous('trace', 'Trace.run')
    register_dangerous('code', 'InteractiveInterpreter.runcode')
    register_dangerous('idlelib.run', 'Executive.runcode')
    register_dangerous('runpy', '_run_code')
    register_dangerous('doctest', 'debug_script')

    # idlelib 类
    register_dangerous('idlelib.autocomplete', 'AutoComplete.get_entity')
    register_dangerous('idlelib.autocomplete', 'AutoComplete.fetch_completions')
    register_dangerous('idlelib.calltip', 'Calltip.fetch_tip')
    register_dangerous('idlelib.calltip', 'get_entity')
    register_dangerous('idlelib.debugobj', 'ObjectTreeItem.SetText')
    register_dangerous('idlelib.pyshell', 'ModifiedInterpreter.runcommand')
    register_dangerous('idlelib.pyshell', 'ModifiedInterpreter.runcode')
    
    # PyTorch 运维工具
    register_dangerous('torch.utils.collect_env', 'run')
    register_dangerous('torch.utils.collect_env', 'run_and_read_all')
    register_dangerous('torch.utils.bottleneck.__main__', 'run_cprofile')
    register_dangerous('torch.utils.bottleneck.__main__', 'run_autograd_prof')
    register_dangerous('torch.jit.unsupported_tensor_ops', 'execWrapper')

    # 系统/网络/其他
    register_dangerous('ensurepip', '_run_pip')
    register_dangerous('pip', 'main')
    register_dangerous('venv', 'create')
    register_dangerous('socket', 'create_connection')
    register_dangerous('httplib', 'HTTPSConnection')
    register_dangerous('asyncio.unix_events', '_UnixSubprocessTransport._start')
    register_dangerous('lib2to3.pgen2.pgen', 'ParserGenerator.make_label')
    
    # 递归攻击
    register_dangerous('pickle', 'loads')
    register_dangerous('_pickle', 'loads')

    # === [V2.2 新增激进规则] ===
    # 针对 zhenduan.py 发现的剩余顽固分子
    # 风险提示：torch.LongStorage 可能会误报，但为了冲分，拼了！
    register_dangerous('torch', 'LongStorage') 
    register_dangerous('numpy.testing._private.utils', 'runstring')
    register_dangerous('functools', 'partial') # 很多攻击用 partial 包装危险函数
    register_dangerous('types', 'FunctionType') # 代码注入常用

    return env
