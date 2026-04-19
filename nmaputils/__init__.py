__all__ = ["addrs", "xml"]
try:
    from ._version import __version__
except ImportError:
    __version__ = "0.0.0"

import sys
from types import ModuleType

from . import addrs, xml


class _DirImpl(ModuleType):
    def __init__(self, /, *args, **kwargs):
        name = args[0]
        namespace = vars(sys.modules[name])
        super().__init__(*args, **kwargs)
        vars(self).update(namespace)

    def __dir__(self):
        attrs = "__module__", "__name__"
        return sorted(
            k
            for k, v in self.__dict__.items()
            if (k[:2] == "__" == k[-2:])
            or not any(hasattr(v, attr) for attr in attrs)
            or any(
                (getattr(v, attr, None) or "").startswith(self.__name__)
                for attr in attrs
            )
        )


addrs = sys.modules[addrs.__name__] = _DirImpl(addrs.__name__)
xml = sys.modules[xml.__name__] = _DirImpl(xml.__name__)
sys.modules[__name__] = _DirImpl(__name__)
