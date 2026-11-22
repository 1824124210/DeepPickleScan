"""Finite library-call return summaries for the pickletools stack machine.

Ported from the isolated prototype ``fixed_knowledge_v1/recovery_vm.py``
(see ``v2_week1/A1_inventory_20261122/prototypes.md``).  This module only
describes *values*; it never imports or calls the summarised targets.

Supported summaries (mode):

* ``lookup``   -- ``pydoc.locate(<dotted path>)`` resolves against a fixed
  catalog built from the modelled modules.
* ``composed`` -- additionally ``importlib.import_module("builtins")`` and
  ``functools.partial(<callable>, *args)`` (positional binding only).

The catalog is built from the same four modelled modules as the prototype
(``builtins``/``pydoc``/``functools``/``importlib``) so that the knowledge
available to every mode stays declarative and reviewable.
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


def build_catalog(env):
    """Map ``"<module>.<attr>"`` -> modelled object for the catalogued modules."""
    catalog = {}
    for module in CATALOG_MODULES:
        mod = env.get(module)
        if mod is None:
            continue
        for name, obj in mod.attributes.items():
            catalog[module + "." + name] = obj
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

    if mode == "composed" and name == "importlib.import_module":
        if len(args) == 1 and args[0] == "builtins":
            return True, env.get("builtins")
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
