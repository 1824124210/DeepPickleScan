"""Finite library-call return summaries for the pickletools stack machine.

Ported from the isolated prototype ``fixed_knowledge_v1/recovery_vm.py``
(see ``v2_week1/A1_inventory_20261122/prototypes.md``).  This module only
describes *values*; it never imports or calls the summarised targets.

Supported summaries (mode):

* ``lookup``   -- ``pydoc.locate(<dotted path>)`` resolves against a fixed
  catalog built from the modelled modules.
* ``composed`` -- additionally ``importlib.import_module("builtins")`` and
  ``functools.partial(<callable>, *args)`` (positional binding only).

The catalog covers **every module the knowledge base models** (not just the
prototype's four): ``pydoc.locate`` resolves a dotted path against the same
``env`` the stack machine uses, so ``locate("os.system")`` yields the modelled
``os.system`` object.  Nothing is imported or called -- the catalog is a plain
``{dotted path: MockObject}`` map.
"""
from dataclasses import dataclass

from .sim_env import MockObject

SUMMARY_MODES = ("none", "lookup", "composed")

CATALOG_MODULES = ("builtins", "pydoc", "functools", "importlib")


@dataclass(frozen=True)
class Bound:
    """A partially applied target: ``target`` plus already-bound positional args."""

    target: object
    args: tuple


def build_catalog(env, modules=None):
    """Map ``"<module>.<attr>"`` -> modelled object for every modelled module.

    10.1：原来只覆盖 ``CATALOG_MODULES`` 里的四个模块，导致 ``pydoc.locate("os.system")``
    解析失败（replacement=None -> UNRESOLVED_CALL_TARGET）。locate 在运行时是按点分路径
    查模块属性的，所以这里应当与 ``env`` 同源。
    """
    catalog = {}
    items = ((m, env.get(m)) for m in modules) if modules else (env or {}).items()
    for module, mod in items:
        if not isinstance(mod, MockObject):
            continue
        for name, obj in mod.attributes.items():
            catalog["%s.%s" % (module, name)] = obj
    return catalog


def summarize(mode, target, args, env, catalog):
    """Return ``(modeled, replacement)`` for one REDUCE.

    ``modeled`` means the target is one of the finite summaries this mode
    models.  ``replacement`` is the value to put on the stack; ``None`` means
    the summary applies but its precondition was not met (the caller records
    ``SUMMARY_PRECONDITION_UNMET``).
    """
    if not isinstance(target, MockObject):
        return False, None
    name = target.name

    if mode in ("lookup", "composed") and name == "pydoc.locate":
        if len(args) == 1 and isinstance(args[0], str):
            return True, catalog.get(args[0])
        return True, None

    # 9.2：importlib.import_module / builtins.__import__ 也是解析器
    # （lookup 与 composed 都开；none 模式保持历史行为）。
    if mode in ("lookup", "composed") and name in ("importlib.import_module",
                                                   "builtins.__import__",
                                                   "__builtin__.__import__"):
        if args and isinstance(args[0], str):
            module = env.get(args[0])
            if module is not None:
                return True, module
        return True, None

    # 9.2：builtins.getattr 作为解析器（第一实参可以是模块对象或模块名）
    if mode in ("lookup", "composed") and name in ("builtins.getattr", "__builtin__.getattr"):
        if len(args) == 2:
            container, attr = args
            if not isinstance(container, MockObject) and isinstance(container, str):
                container = env.get(container)
            if isinstance(container, MockObject) and isinstance(attr, str):
                if attr in container.attributes:
                    return True, container.attributes[attr]
        return True, None

    if mode == "composed" and name == "functools.partial":
        if not args:
            return True, None
        base = args[0]
        if isinstance(base, Bound):
            return True, Bound(base.target, base.args + tuple(args[1:]))
        if isinstance(base, MockObject) and base.name in catalog:
            return True, Bound(base, tuple(args[1:]))
        return True, None

    return False, None
