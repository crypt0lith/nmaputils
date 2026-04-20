__all__ = [
    "collapse_addrs",
    "collapse_octet",
    "expand_addrs",
    "int_to_ipv4",
    "int_to_octets",
    "ipv4_to_int",
    "octets_to_int",
    "parse_addr",
    "parse_octet",
]
import itertools as it
import operator as op
import sys
from collections import defaultdict
from collections.abc import Callable
from functools import lru_cache, partial, reduce
from typing import (
    Hashable,
    Iterable,
    Iterator,
    MutableSequence,
    Optional,
    Sequence,
)

import regex as re


def _named_groups(**patterns: str):
    return {k: f"(?P<{k}>{v})" for k, v in patterns.items()}


@lru_cache(maxsize=1)
def _ipv4_re():
    u8 = r"25[0-5]|2[0-4]\d|1?\d{1,2}"
    rangelike = r"-|(?&u8)"
    octet = r"(?&u8)(?:-(?&u8)?)?|(?&u8)?-(?&u8)?"
    octet_expr = r"(?&octet)(?:,(?&octet))*"
    ipv4_re = "(?(DEFINE)%s)" % "".join(
        dict.values(
            _named_groups(
                u8=u8, rangelike=rangelike, octet=octet, octet_expr=octet_expr
            )
        )
    )
    full_rangelike = r"(?&rangelike)(?:\.(?&rangelike)){3}"
    expr = r"(?&octet_expr)(?:\.(?&octet_expr)){3}"
    cidr = r"(?&u8)(?:\.(?&u8)){3}/(?&u8)"
    ipv4_re += "|".join(
        v
        for _, v in sorted(
            dict.items(
                _named_groups(
                    cidr=cidr,
                    full_rangelike=full_rangelike,
                    expr=expr,
                )
            ),
            key=lambda kv: ["cidr", "full_rangelike", "expr"].index(kv[0]),
        )
    )
    return re.compile(ipv4_re)


_subnet_like: Callable[[str], Optional[re.Match]] = getattr(
    re.compile(r"(?:(?:\d{1,3}(?:-\d{,3})?|\d{,3}-\d{,3})\.){3}\d{,3}-\d{,3}"),
    "fullmatch",
)
_norm_full_octet: Callable[[str], str] = partial(
    re.compile(r"(?<=[.,]|^)(?|0(-)255|0(-\d{,3})|(\d{,3}-)255)(?=[.,]|$)").sub,
    op.itemgetter(1),
)

type TupleOf4[_T] = tuple[_T, _T, _T, _T]


def _parse_as_cidr(s: str, /) -> str:
    octets = []
    for octet in s.split("."):
        start, sep, stop = octet.rpartition("-")
        if sep:
            i = int(start) if start else 0
            j = int(stop) if stop else 0xFF
            # function is private so we do not check if i > j here
            # we assume caller passed a valid addr expr
        else:
            i = j = int(stop)
        octets.append((i, j))
    count = 1
    for i, j in octets:
        count *= (j + 1) - i
    if count & (count - 1):
        # bad if count is not a power of 2
        raise ValueError("not a valid subnet")
    prefix = 32 - (count - 1).bit_length()
    network = "{}.{}.{}.{}".format(*(i for i, _ in octets))
    return f"{network}/{prefix}"


def parse_octet(s: str, /) -> list[int]:
    """return a sorted list of values from the given octet string

    the returned list contains all unique values which the
    given octet string would expand to
    """
    xs = set[int]()
    for x in s.split(","):
        start, sep, stop = x.rpartition("-")
        if sep:
            i = int(start) if start else 0
            j = int(stop) if stop else 0xFF
            if i > j:
                # nmap fails in this case
                # so we make it illegal
                raise ValueError(f"received backwards range: {x!r}")
            xs.update(range(i, j + 1))
        else:
            xs.add(int(stop))
    return sorted(xs)


def parse_addr(s: str, /) -> Iterator[int]:
    """return an iterator of IPv4 addresses for a given nmap address expression

    the iterator yields all IPv4 addresses (integer form) that the nmap
    address expression would expand to

    see also:
        int_to_ipv4: convert an IPv4 address integer to a string
    """
    m = _ipv4_re().fullmatch(s)
    if m is None:
        raise ValueError(f"not an ipv4 address: {s!r}")
    elif m["cidr"] is not None:
        addr, _, prefix = s.rpartition("/")
        ip_int = ipv4_to_int(addr)
        mask = ((1 << 32) - 1) ^ ((1 << (32 - int(prefix))) - 1)
        network_ip = ip_int & mask
        broadcast_ip = ip_int | (~mask & 0xFFFFFFFF)
        yield from range(network_ip, broadcast_ip + 1)
    else:
        if m["full_rangelike"] is not None:
            o1, o2, o3, o4 = (
                [int(x)] if x != "-" else range(0xFF + 1) for x in s.split(".")
            )
        else:
            o1, o2, o3, o4 = map(parse_octet, s.split("."))
        yield from map(octets_to_int, it.product(o1, o2, o3, o4))


def octets_to_int(octets: Iterable[int], /):
    """return an IPv4 address (integer form) from the given octets

    example:
        >>> from nmaputils.addrs import octets_to_int
        >>>
        >>> octets_to_int([127, 0, 0, 1])
        2130706433
    """
    o1, o2, o3, o4 = octets
    return (o1 << 24) | (o2 << 16) | (o3 << 8) | o4


def int_to_octets(x: int, /) -> TupleOf4[int]:
    return (x >> 24) & 0xFF, (x >> 16) & 0xFF, (x >> 8) & 0xFF, x & 0xFF


def ipv4_to_int(addr: str) -> int:
    return octets_to_int(map(int, addr.split(".")))


def int_to_ipv4(x: int, /) -> str:
    o1, o2, o3, o4 = int_to_octets(x)
    return f"{o1}.{o2}.{o3}.{o4}"


def expand_addrs(addrs: Iterable[str], /) -> Iterator[str]:
    """return an iterator of IPv4 addresses from an iterable of nmap address expressions

    the iterator yields all unique IPv4 addresses that the given address expressions
    would expand to
    """
    if isinstance(addrs, str):
        addrs = [addrs]
    seen = set()
    for addr in addrs:
        for ip in parse_addr(addr):
            if ip in seen:
                continue
            yield int_to_ipv4(ip)
            seen.add(ip)


def collapse_octet(values: Iterable[int], /) -> str:
    """return an octet string from an iterable of all values in the octet"""
    values = sorted(values)
    if not values:
        raise ValueError("empty list")
    start = prev = values[0]
    end = values[-1]
    if start < 0 or end > 0xFF:
        raise ValueError("not all values in range [0, 255]")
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
    return ",".join(f"{i}" if i == j else f"{i}-{j}" for i, j in ranges)


def _recursivedict():
    return defaultdict(_recursivedict)


def collapse_addrs(addrs: Iterable[str], /) -> Iterator[str]:
    """return an iterator of nmap address expressions from the given iterable

    the iterator yields all unique, non-overlapping nmap address expressions
    which would cumulatively reproduce the given input after expansion
    """
    octet_tree = _recursivedict()

    def populate(octets: list[int]):
        if len(octets) != 4:
            raise ValueError
        subd = octet_tree
        for o in octets:
            subd = subd[o]

    for addr in addrs:
        try:
            [*octets] = map(int, addr.split("."))
        except ValueError:
            try:
                for ex_addr in expand_addrs(addr):
                    [*octets] = map(int, ex_addr.split("."))
                    populate(octets)
            except ValueError as err:
                # error caused by failure to parse during expansion
                # suppress context so traceback clearly reflects that
                err.__suppress_context__ = True
                raise
        else:
            populate(octets)
    for expr in _collate_exprs(_prune_octets(octet_tree)):
        if not expr:
            continue
        expr = _norm_full_octet(expr)
        if _subnet_like(expr):
            # expr is contiguous and has addr range in fourth octet
            # attempt to convert to cidr notation
            try:
                yield _parse_as_cidr(expr)
            except ValueError:
                pass
            else:
                continue
        yield expr


def _prune_octets(obj: dict | str, /) -> dict | str:
    if isinstance(obj, dict):
        if d := {k: _prune_octets(v) for k, v in obj.items()}:
            unique = None
            for v in d.values():
                if v == {}:
                    continue
                elif isinstance(v, str):
                    if unique is not None:
                        break
                    unique = v
                else:
                    break
            else:
                out = collapse_octet(d)
                if unique is not None:
                    out += f".{unique}"
                return out
            return d
    return obj


def _collate_exprs(obj: dict | str, /) -> Iterator[str]:
    if isinstance(obj, dict):

        def freeze(x: dict | str) -> frozenset[tuple[str, Hashable]] | str:
            if isinstance(x, str):
                return x
            return frozenset((kx, freeze(vx)) for kx, vx in x.items())

        groups = dict[object, tuple[list[int], dict | str]]()
        for k, v in obj.items():
            groups.setdefault(freeze(v), ([], v))[0].append(k)
        for keys, v in groups.values():
            k = collapse_octet(keys)
            for s in _collate_exprs(v):
                yield f"{k}.{s}"
    else:
        yield f"{obj}"


def parse_args():
    import argparse

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "expand nmap-style address expressions to concrete ipv4 addresses"
        ),
    )
    parser.add_argument(
        dest="files",
        metavar="FILE",
        type=argparse.FileType("r"),
        nargs="*",
        default=[sys.stdin],
    )
    parser.add_argument(
        "-r",
        "--collapse",
        dest="func",
        action="store_const",
        const=collapse_addrs,
        help="collapse ipv4 addresses to nmap address expressions (reverse mode)",
    )
    parser.set_defaults(func=expand_addrs)
    return parser.parse_args()


def main():
    ns = parse_args()
    try:
        for out_lines in it.batched(
            ns.func(line for file in ns.files for line in map(str.rstrip, file)),
            0xFFF,
        ):
            print(*out_lines, sep="\n")
    except BrokenPipeError:
        # don't make it a big deal when `| head` or something like that
        sys.stderr.close()


if __name__ == "__main__":
    sys.exit(main())
