__all__ = [
    "collapse_ports",
    "expand_ports",
    "parse_xml",
    "PORT_PROTOCOL",
    "PortState",
    "PORT_STATE",
]
import operator as op
import sys
from collections import defaultdict
from collections.abc import Callable, Set
from enum import IntFlag, auto
from functools import reduce
from os import PathLike
from types import MappingProxyType as mappingproxy
from typing import (
    IO,
    Any,
    Iterable,
    Iterator,
    Literal,
    Optional,
    Self,
    SupportsInt,
    TypedDict,
    Union,
    Unpack,
    overload,
)

import regex as re
from lxml import etree as ET

from .addrs import collapse_addrs

# nmap has 6 port states:
# 1. open: actively accepts connections
# 2. closed: accessible but no active service listening
# 3. filtered: cannot determine if open; probes are not reaching the port
# 4. unfiltered: accessible but indeterminate if open or closed
# 5. open|filtered: scans where opens ports do not give a response
# 6. closed|filtered: exclusive to IP ID idle scan


class PortState(IntFlag):
    OPEN = auto()
    CLOSED = auto()
    FILTERED = auto()


PORT_STATE = mappingproxy(
    {
        "open": PortState.OPEN,
        "closed": PortState.CLOSED,
        "filtered": PortState.FILTERED,
        "unfiltered": PortState.OPEN | PortState.CLOSED,
        "open|filtered": PortState.OPEN | PortState.FILTERED,
        "closed|filtered": PortState.CLOSED | PortState.FILTERED,
    }
)

PORT_PROTOCOL = mappingproxy({"tcp": "T", "udp": "U", "sctp": "S", "ip": "P"})


def expand_ports(expr: str, /) -> list[int]:
    out = set()
    for s in expr.split(","):
        start, sep, stop = s.rpartition("-")
        if sep:
            r = range(int(start), int(stop) + 1)
            if r.start < 0 or r.stop > 0xFFFF + 1:
                raise ValueError("not all values in range [0, 65535]")
            out.update(r)
        else:
            x = int(stop)
            if not 0 <= x <= 0xFFFF:
                raise ValueError(f"value not in range [0, 65535]: {x}")
            out.add(x)
    return sorted(out)


def collapse_ports(iterable: Iterable[int], /) -> str:
    values = sorted(iterable)
    if not values:
        # 0 is ephemeral port, and wouldn't get hit by nmap scans
        # retval is falsy but valid port expr
        return "0"
    start = prev = values[0]
    end = values[-1]
    if start < 0 or end > 0xFFFF:
        raise ValueError("not all values in range [0, 65535]")
    ranges = []
    for x in values[1:]:
        if x == prev:
            continue
        elif x == prev + 1:
            prev = x
        else:
            ranges.append((start, prev))
            start = prev = x
    ranges.append((start, prev))
    return ",".join(
        (
            f"{i}"
            if i == j
            else "{i}-{j}".format(
                i=("" if i <= 1 else i),
                j=("" if j == 0xFFFF else j),
            )
        )
        for i, j in ranges
    )


class _WildcardMatcher:
    _sub_stars = re.compile(r"[*]+").sub

    def __init__(self, *patterns: str):
        patterns = tuple(dict.fromkeys(self._sub_stars("*", p) for p in patterns))
        segments_dict = {}
        for p in patterns:
            [*segments] = filter(None, p.split("*"))
            tail = segments.pop() if p[-1] != "*" and segments else ""
            segments_dict[p] = tuple(segments), tail
        self._patterns = patterns
        self._segments_dict = segments_dict

    def __call__(self, s: str, /) -> bool:
        return any(self._is_match(pattern, s) for pattern in self._patterns)

    @property
    def patterns(self) -> tuple[str, ...]:
        return self._patterns

    @property
    def segments_dict(self) -> mappingproxy[str, tuple[tuple[str, ...], str]]:
        return mappingproxy(self._segments_dict)

    def _is_match(self, pattern: str, s: str, /) -> bool:
        segments, tail = self._segments_dict[pattern]
        if not (segments or tail):
            return pattern in {"*", s}
        if pattern[0] != "*":
            if not segments:
                return pattern == s
            [head, *segments] = segments
            if not s.startswith(head):
                return False
            start = len(head)
        else:
            start = 0
        for sub in segments:
            idx = s.find(sub, start)
            if not ~idx:
                break
            start = idx + len(sub)
        else:
            return s.endswith(tail) and len(s) - len(tail) >= start
        return False


class _IntCmpMatcher:
    _expr_re = re.compile(r"(!(?![=]))?\s*((?:[<>]=?|!=))?\s*(-?\d+)")
    _expr_chain_re = re.compile(_expr_re.pattern + r"\s*(&&\s*(?R))?")

    def __init__(self, *exprs: str):
        cmp_dict = {
            # rich comparisons flipped for converse relation
            # self < other == other > self
            "<": "__gt__",
            ">": "__lt__",
            "<=": "__ge__",
            ">=": "__le__",
            "!=": "__ne__",
            None: "__eq__",
        }

        # base test is always False
        # reached if all tests before it (if any) were also False
        tests = [lambda *_: False]

        for expr in exprs:
            m = self._expr_chain_re.fullmatch(expr)
            if m is None:
                raise ValueError(
                    "invalid expression syntax: "
                    "expected expr like ([ ! ][ <>[=] | != ] NUM [ && EXPR ]), "
                    f"got {expr!r}"
                )
            neg, op, num, chain = m[1:]
            f = getattr(int(num), cmp_dict[op])
            if neg:
                f = lambda *args, _=f: not _(*args)
            if chain:
                for m in self._expr_re.finditer(chain[2:].lstrip()):
                    neg, op, num = m[1:]
                    fx = getattr(int(num), cmp_dict[op])
                    if neg:
                        fx = lambda *args, _=fx: not _(*args)
                    f = lambda *args, _=f, __=fx: _(*args) and __(*args)
            # pop from tests stack to avoid nonlocal references
            # test funcs will be stored in __kwdefaults__
            tests.append(lambda *args, _=f, __=tests.pop(): _(*args) or __(*args))
        self._f = tests.pop()

    def __call__(self, x: Union[str, bytes, SupportsInt]) -> bool:
        return self._f(int(x))


class _XPathBuilder:
    def __init__(self, name: str, /):
        if not isinstance(name, str):
            raise TypeError
        self.name = name
        self._attrib: dict[str, Optional[Set[str]]] = {}
        self._subelements: dict[str, Self] = {}

    def __str__(self):
        s = self.name
        for attr, xs in self._attrib.items():
            if xs is None:
                attr_expr = f"@{attr}"
            else:
                attr_expr = " or ".join(f"@{attr}={x!r}" for x in xs)
            s += "[%s]" % attr_expr
        for subelement in self._subelements.values():
            s += "[%s]" % str(subelement)
        return s

    def __getitem__(self, name: str, /):
        try:
            return self._subelements[name]
        except Exception as e:
            e.__suppress_context__ = True
            raise

    def __contains__(self, value: str, /):
        return value in self._subelements

    def keys(self):
        return self._subelements.keys()

    def add_subelement(self, name: str, /) -> Self:
        return self._subelements.setdefault(name, self.__class__(name))

    @overload
    def get_subelement[_T](
        self, name: str, default: _T = ..., /
    ) -> Union[Self, _T]: ...

    @overload
    def get_subelement(self, name: str, default=None, /) -> Optional[Self]: ...

    def get_subelement(self, name: str, default=None, /):
        return self._subelements.get(name, default)

    def add_attrs(self, *args: str, **kwargs: Optional[Union[str, Set[str]]]):
        type_err = lambda typ, val: TypeError(
            "expected {type}, got {val.__class__.__name__!r} instead".format(
                type=getattr(typ, "__name__", typ), val=val
            )
        )
        attrib: dict[str, Optional[Set[str]]] = {}
        for x in args:
            if not isinstance(x, str):
                raise type_err(str, x)
            attrib.setdefault(x)
        for k, v in kwargs.items():
            if isinstance(v, str):
                v = {v}
            elif v is not None and not isinstance(v, Set):
                raise type_err(str | Set[str] | None, v)
            attrib[k] = v
        self._attrib |= attrib

    @property
    def attrib(self):
        return mappingproxy(self._attrib)

    @property
    def subelements(self) -> tuple[Self, ...]:
        return tuple(self._subelements.values())


type _NestedDict[_KT, _VT] = defaultdict[_KT, defaultdict[_KT, _VT]]


class _ParseXmlKwargsDict(TypedDict, total=False):
    protocol: Iterable[str]
    state: Iterable[str]
    reason: Iterable[str]
    reason_ttl: Iterable[str]
    service: Iterable[str]
    extraports: bool


def parse_xml(
    fp: Union[str, bytes, PathLike[Any], IO[Any]],
    **kwargs: Unpack[_ParseXmlKwargsDict],
) -> dict[str, dict[str, frozenset[int]]]:
    # TypedDict with total=False stores keys in __optional_keys__
    if not kwargs.keys() <= _ParseXmlKwargsDict.__optional_keys__:
        invalid = kwargs.keys() - _ParseXmlKwargsDict.__optional_keys__
        raise ValueError(f"unexpected keyword arguments: {invalid}")
    protocols: Set[str]
    states: Set[str]
    # for (protocols, states):
    # in kwargs -> validate set is subset of expected values
    # not in kwargs -> KeyError -> use default set
    try:
        protocols = set(kwargs["protocol"])
    except KeyError:
        protocols = PORT_PROTOCOL.keys()
    else:
        if not protocols <= PORT_PROTOCOL.keys():
            invalid = protocols - PORT_PROTOCOL.keys()
            raise ValueError(f"invalid values for 'protocol': {invalid}")
    try:
        states = set(kwargs["state"])
    except KeyError:
        states = PORT_STATE.keys() - {"closed"}
    else:
        if not states <= PORT_STATE.keys():
            invalid = states - PORT_STATE.keys()
            raise ValueError(f"invalid values for 'state': {invalid}")
    if not (protocols and states):
        return {}

    tree = ET.parse(fp)
    root = tree.getroot()

    host_xpath = _XPathBuilder("host")
    host_xpath.add_subelement("address")
    ports_list_xpath = host_xpath.add_subelement("ports")
    port_xpath = ports_list_xpath.add_subelement("port")
    port_xpath.add_attrs(protocol=protocols)
    port_state_xpath = port_xpath.add_subelement("state")
    port_state_xpath.add_attrs(state=states)

    def add_matching_port_attrs(
        elname: str,
        attr_name: str,
        patterns: Iterable[str],
        factory: Callable[..., Callable[[str], bool]],
        xpath_builder: Optional[_XPathBuilder] = None,
    ):
        if xpath_builder is None:
            xpath_builder = port_xpath
        xpath = "host[address]/ports/"
        if xpath_builder.name != "ports":
            xpath += f"{xpath_builder.name}/"
        xpath += f"{elname}/@{attr_name}"
        subelement = xpath_builder.get_subelement(elname)
        if subelement is None:
            subelement = xpath_builder.add_subelement(elname)
        matcher = factory(*patterns)
        matched: list[str] = [x for x in root.xpath(xpath) if matcher(x)]
        if not matched:
            raise ValueError("match list empty")
        subelement.add_attrs(**{attr_name: set(matched)})

    for elname, attr_name, key, factory in [
        ("state", "reason", None, _WildcardMatcher),
        ("state", "reason_ttl", None, _IntCmpMatcher),
        ("service", "name", "service", _WildcardMatcher),
    ]:
        patterns: Optional[Iterable[str]] = kwargs.get(key or attr_name)
        if patterns is None:
            continue
        try:
            add_matching_port_attrs(elname, attr_name, patterns, factory)
        except ValueError as e:
            if "match list empty" in str(e):
                return {}
            raise
    d: _NestedDict[str, set[int]] = defaultdict(lambda: defaultdict(set))
    port_xpath_s = str(port_xpath)
    for host in root.xpath(str(host_xpath)):
        addr = host.xpath("string(address/@addr)")
        for port in host.xpath(f"ports/{port_xpath_s}"):
            d[addr][port.attrib["protocol"]].add(int(port.attrib["portid"]))
    if kwargs.keys().isdisjoint(
        {"reason_ttl", "service"}  # attrs n/a for extraports; skip if supplied
    ) and kwargs.get("extraports"):
        host_xpath2 = _XPathBuilder("host")
        port_list_xpath2 = host_xpath2.add_subelement("ports")
        try:
            working_xpath = port_list_xpath2
            for elname, attr_name in [
                ("extraports", "state"),
                ("extrareasons", "reason"),
            ]:
                if attr_name in kwargs:
                    add_matching_port_attrs(
                        elname,
                        attr_name,
                        kwargs[attr_name],
                        _WildcardMatcher,
                        working_xpath,
                    )
                    working_xpath = working_xpath[elname]
                else:
                    working_xpath = working_xpath.add_subelement(elname)
            add_matching_port_attrs(
                "extrareasons",
                "proto",
                protocols,
                _WildcardMatcher,
                port_list_xpath2["extraports"],
            )
        except ValueError as e:
            if "match list empty" not in str(e):
                raise
        else:
            extraports_xpath_s = str(port_list_xpath2["extraports"])
            for host in root.xpath(str(host_xpath2)):
                addr = host.xpath("string(address/@addr)")
                for er in host.xpath(f"ports/{extraports_xpath_s}/extrareasons"):
                    d[addr][er.attrib["proto"]].update(expand_ports(er.attrib["ports"]))
    return {
        addr: {proto: frozenset(ports) for proto, ports in proto_d.items()}
        for addr, proto_d in d.items()
    }


def parse_args():
    import argparse

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        argument_default=argparse.SUPPRESS,
        description="collapse nmap XML scan results into (port,host) expression pairs",
    )
    parser.add_argument(
        dest="files",
        nargs="*",
        metavar="FILE",
        type=argparse.FileType("r"),
        default=[sys.stdin],
        help="nmap scan results (file, xml) (default: stdin)",
    )
    parser.add_argument(
        "-0",
        "--null",
        dest="sep",
        const=("\0" * 3),
        action="store_const",
        help="separate output items with null character instead of whitespace",
    )
    parser.add_argument(
        "-x",
        "--extraports",
        dest="extraports",
        action="store_true",
        help="check the 'extraports' subelement for additional matches",
    )

    csv = lambda s: filter(None, s.split(","))

    matcher_help = lambda *tags, action, attr=None: (
        "include if {attr} {action} %(metavar)s{tags}".format(
            tags=((" (%s)" % ", ".join(tags)) if tags else ""),
            attr=(attr or "%(dest)s"),
            action=action,
        )
    )
    wildcard_matcher_help = lambda **kw: matcher_help(
        "comma-separated",
        "allow-wildcard",
        action="like",
        **kw,
    )
    int_cmp_matcher_help = lambda **kw: matcher_help(
        "comma-separated",
        "allow-cmp-eval",
        action="equals/satisfies",
        **kw,
    )

    proto_opts = parser.add_argument_group("protocol options")

    for k, v in sorted(PORT_PROTOCOL.items(), key=lambda x: x[1]):
        proto_opts.add_argument(
            f"-{v}",
            f"--{k}",
            dest="protocol",
            const=k,
            action="append_const",
            help=f"include if %(dest)s={k!r}",
        )
    proto_opts.add_argument(
        "--prefix",
        metavar="WHEN",
        choices=("never", "always", "auto"),
        default="auto",
        help="""\
        when to prepend '[PSTU]:' prefix in generated port expressions.
        choices=(%(choices)s) (default: %(default)s)
        never: do not add prefixes, collapse ports into a single expression.
        always: add prefixes.
        auto: add prefixes, except when tcp is the only protocol.""",
    )

    portstate_opts = parser.add_argument_group("port state options")

    portstate_mask_group = portstate_opts.add_mutually_exclusive_group()
    portstate_mask_group.add_argument(
        "-c",
        "--complement",
        dest="state_mask",
        action="store_false",
        help="include the complement of the given port states, eg. '-c --closed' => {'open','filtered','open|filtered'}",
    )
    portstate_mask_group.add_argument(
        "--exact",
        dest="state_mask",
        action="store_true",
        help="""\
        include only the exact given port states.
        otherwise, also includes ambiguous states, eg. '--filtered' => {'filtered','open|filtered','closed|filtered'}""",
    )

    for state, value in PORT_STATE.items():
        portstate_opts.add_argument(
            f"--{state.replace("|", "-")}",
            dest="state",
            const=value,
            action="append_const",
            help=f"include if %(dest)s={state!r}",
        )

    def portstate_csv(s: str, /):
        wildcard_match = _WildcardMatcher(*csv(s))
        for k, v in PORT_STATE.items():
            if wildcard_match(k):
                yield v

    portstate_opts.add_argument(
        "--state",
        dest="state_fromstr",
        metavar="STATE",
        type=portstate_csv,
        action="extend",
        help=wildcard_matcher_help(attr="state"),
    )

    portstate_opts.add_argument(
        "--reason",
        dest="reason",
        metavar="REASON",
        type=csv,
        action="extend",
        help=wildcard_matcher_help(),
    )
    portstate_opts.add_argument(
        "--reason-ttl",
        dest="reason_ttl",
        metavar="EXPR",
        type=csv,
        action="extend",
        help=int_cmp_matcher_help(),
    )

    for opts_group, default in [
        (proto_opts, "all"),
        (portstate_opts, "state!='closed'"),
    ]:
        d = vars(opts_group)
        title = d["title"].rsplit(maxsplit=1)[0]
        d["description"] = f"include only the specified {title}(s) (default: {default})"

    svc_opts = parser.add_argument_group("service options")
    svc_opts.add_argument(
        "--service",
        dest="service",
        metavar="NAME",
        type=csv,
        action="extend",
        help=wildcard_matcher_help(),
    )
    parser.set_defaults(sep=("\t", "\n", "\n"))
    ns = parser.parse_args()
    if hasattr(ns, "state"):
        ns.state = set(ns.state)
    if hasattr(ns, "state_fromstr"):
        fromstr = ns.__dict__.pop("state_fromstr")
        fromstr = {v for v in PORT_STATE.values() if v in fromstr}
        try:
            getattr(ns, "state").update(fromstr)
        except AttributeError:
            setattr(ns, "state", fromstr)
    try:
        state = getattr(ns, "state")
    except AttributeError:
        if hasattr(ns, "state_mask"):
            del ns.state_mask
    else:
        if hasattr(ns, "state_mask"):
            # ns.state_mask was explicitly set ('--exact' or '--complement')
            # '--exact' => ns.state_mask is True
            # '--complement' => ns.state_mask is False
            if ns.state_mask:
                ns.state = {k for k, v in PORT_STATE.items() if v in state}
            else:
                complement = reduce(op.or_, PortState)
                complement ^= reduce(op.or_, ns.state)
                ns.state = {k for k, v in PORT_STATE.items() if v in complement}
            del ns.state_mask
        else:
            # include ambiguous states
            ns.state = {k for k, v in PORT_STATE.items() if any(x in v for x in state)}
    return ns


def main():
    args = vars(parse_args())
    ifs, sep, end = args.pop("sep")

    # bit for port expression '[PSTU]:' prefix
    useprefix = {"never": 0, "always": 1, "auto": -1}[args.pop("prefix")]

    port_groups = defaultdict(set)
    files = args.pop("files")
    n = len(files)
    for file in files:
        for addr, ports_d in parse_xml(file, **args).items():
            port_groups[frozenset(ports_d.items())].add(addr)
    out = defaultdict(set)
    for port_items, addrs in port_groups.items():
        out[frozenset(addrs)].update(port_items)
    out_pairs = []
    sent = {}
    for addrs, port_items in sorted(out.items(), key=lambda x: x[0], reverse=True):
        if n > 1:
            sent_iter = iter(sent.items())
            while port_items:
                # deduplication loop for ports already emitted for host in superset
                # out.items() is already sorted; supersets occur before subsets
                try:
                    # proto dict of what we've already processed
                    # where their addrs is strict superset of our addrs
                    superset_protos = next(
                        protos for xs, protos in sent_iter if xs > addrs
                    )
                except StopIteration:
                    break
                else:
                    port_items_mut = set(port_items)
                    for proto, ports in port_items:
                        if proto not in superset_protos:
                            continue
                        superset_ports = superset_protos[proto]
                        if ports & superset_ports:
                            # our ports intersect with superset ports
                            # remove current item from mutable working set
                            port_items_mut.discard((proto, ports))
                            # assign `ports` to difference
                            ports -= superset_ports
                            if not ports:
                                continue
                            port_items_mut.add((proto, ports))
                    if port_items != port_items_mut:
                        # save working set if something changed
                        port_items = frozenset(port_items_mut)
            if not port_items:
                continue
            sent[addrs] = dict(port_items)
        if len(port_items) == 1:
            proto, ports = next(iter(port_items))
            port_expr = collapse_ports(ports)
            if useprefix and (~useprefix or proto != "tcp"):
                port_expr = f"{PORT_PROTOCOL[proto]}:{port_expr}"
        elif useprefix:
            port_expr = ",".join(
                f"{PORT_PROTOCOL[proto]}:{collapse_ports(ports)}"
                for proto, ports in port_items
            )
        else:
            # reduce(set.__or__, Iterable[set]) -> union of all sets
            all_ports = reduce(op.or_, (ports for _, ports in port_items))
            port_expr = collapse_ports(all_ports)
        out_pairs.extend((port_expr, addr_expr) for addr_expr in collapse_addrs(addrs))
    if out_pairs:

        def safe_emit(s: str, /):
            if not s:
                raise ValueError
            if s[0] == "-":
                return "0" + s
            return s

        print(*(ifs.join(map(safe_emit, x)) for x in out_pairs[::-1]), sep=sep, end=end)


if __name__ == "__main__":
    sys.exit(main())
