__all__ = ["addrs", "xml"]
try:
    from ._version import __version__
except ImportError:
    __version__ = "0.0.0"

import sys
from types import ModuleType


def _wrap_dir_impl(mod: ModuleType, /):
    wrapped = _DirImpl(mod.__name__)
    vars(wrapped).update(vars(mod))
    sys.modules[mod.__name__] = wrapped
    return wrapped


class _DirImpl(ModuleType):
    def __setattr__(self, name, value, /):
        if (
            isinstance(value, ModuleType)
            and not isinstance(value, _DirImpl)
            and value.__name__ == f"{self.__name__}.{name}"
        ):
            value = _wrap_dir_impl(value)
        return super().__setattr__(name, value)

    def __dir__(self, /):
        attrs = "__module__", "__name__"
        out = set()
        for k, v in vars(self).items():
            if k[:2] == "__" == k[-2:]:
                out.add(k)
                if k == "__all__":
                    out.update(v)
                continue
            is_toplevel = None
            for attr in attrs:
                try:
                    if (getattr(v, attr) or "").startswith(self.__name__):
                        out.add(k)
                        break
                    else:
                        is_toplevel = False
                except AttributeError:
                    is_toplevel = (
                        True
                        if is_toplevel is None
                        else True and is_toplevel
                    )
            else:
                if is_toplevel:
                    out.add(k)
        return sorted(out)


def __getattr__(name, /):
    if name in __all__:
        from importlib import import_module

        import_module(f".{name}", __name__)
        submodule = sys.modules[f"{__name__}.{name}"]
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, submodule)


sys.modules[__name__] = _DirImpl(__name__)
vars(sys.modules[__name__]).update(globals())
