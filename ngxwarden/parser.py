"""Parser konfigurasi NGINX yang aman dan sadar-``include``.

Alur utama:
1. Kumpulkan berkas konfigurasi dari target + direktif ``include`` (rekursif).
2. Parse tiap berkas dengan ``crossplane``; bila gagal, gunakan parser
   fallback minimal yang menghasilkan AST berbentuk sama.
3. Gabungkan AST dengan mengganti node ``include`` memakai isi berkas yang
   di-include, sambil memberi anotasi ``file`` pada setiap node.

Parser ini **read-only**: tidak pernah menulis, mengubah, atau menjalankan
konfigurasi NGINX. Semua kegagalan dikumpulkan di ``ParsedConfig.errors`` agar
pemindaian tetap dapat dilanjutkan.
"""

from __future__ import annotations

import glob
import importlib.metadata
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

try:  # pragma: no cover - bergantung lingkungan
    import crossplane
except ImportError:  # pragma: no cover
    crossplane = None


MAX_FILES = 512
MAX_FILE_SIZE = 4 * 1024 * 1024  # 4 MiB per berkas
MAX_INCLUDE_DEPTH = 32

_INCLUDE_RE = re.compile(r"^\s*include\s+([^;]+);", re.IGNORECASE)
_TOKEN_RE = re.compile(
    r"""
    (?P<space>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<double>"(?:\\.|[^"\\])*")
  | (?P<single>'(?:\\.|[^'\\])*')
  | (?P<lbrace>\{)
  | (?P<rbrace>\})
  | (?P<semi>;)
  | (?P<word>[^\s;{}#]+)
    """,
    re.VERBOSE,
)


class ScanError(RuntimeError):
    """Kesalahan fatal sebelum pemeriksaan dapat dijalankan."""


@dataclass
class ParsedConfig:
    target: str
    files: list[str] = field(default_factory=list)
    statements: list[dict[str, Any]] = field(default_factory=list)
    parser: str = "none"
    fallback_used: bool = False
    crossplane_version: Optional[str] = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "parser": self.parser,
            "fallback_used": self.fallback_used,
            "crossplane_version": self.crossplane_version,
            "files": self.files,
            "errors": self.errors,
        }


def crossplane_version() -> Optional[str]:
    if crossplane is None:
        return None
    try:
        return importlib.metadata.version("crossplane")
    except importlib.metadata.PackageNotFoundError:
        return getattr(crossplane, "__version__", None)


def collect_config_files(
    target: str,
    extra_patterns: Optional[list[str]] = None,
    *,
    errors: Optional[list[str]] = None,
) -> list[str]:
    """Kumpulkan target dan seluruh berkas yang di-``include`` (rekursif)."""
    if errors is None:
        errors = []

    target = os.path.abspath(os.path.expanduser(target))
    files: list[str] = []
    seen: set[str] = set()
    queue: list[str] = [target]

    def add(path: str) -> bool:
        absolute = os.path.abspath(path)
        if absolute in seen:
            return False
        if len(files) >= MAX_FILES:
            errors.append(f"Batas maksimum {MAX_FILES} berkas konfigurasi tercapai; sebagian include dilewati.")
            return False
        seen.add(absolute)
        files.append(absolute)
        return True

    add(target)
    index = 0
    while index < len(queue):
        current = queue[index]
        index += 1
        try:
            if os.path.getsize(current) > MAX_FILE_SIZE:
                errors.append(f"Berkas terlalu besar dan dilewati: {current}")
                continue
            with open(current, "r", encoding="utf-8", errors="ignore") as handle:
                for raw_line in handle:
                    code = raw_line.split("#", 1)[0].strip()
                    if not code:
                        continue
                    match = _INCLUDE_RE.match(code)
                    if not match:
                        continue
                    pattern = match.group(1).strip().strip('"').strip("'")
                    if not os.path.isabs(pattern):
                        pattern = os.path.join(os.path.dirname(current), pattern)
                    for hit in sorted(glob.glob(pattern)):
                        if os.path.isfile(hit) and add(hit):
                            queue.append(os.path.abspath(hit))
        except OSError as exc:
            errors.append(f"Tidak dapat membaca {current}: {exc}")

    base_dir = os.path.dirname(target)
    for pattern in extra_patterns or []:
        pattern = os.path.expanduser(pattern)
        if not os.path.isabs(pattern):
            pattern = os.path.join(base_dir, pattern)
        for hit in sorted(glob.glob(pattern)):
            if os.path.isfile(hit) and add(hit):
                queue.append(os.path.abspath(hit))

    return files


def _annotate(nodes: list[dict[str, Any]], file_path: str) -> None:
    for node in nodes:
        node.setdefault("file", file_path)
        block = node.get("block")
        if isinstance(block, list):
            _annotate(block, file_path)


def _crossplane_parse_file(file_path: str) -> tuple[Optional[list[dict[str, Any]]], list[str]]:
    if crossplane is None:
        return None, ["crossplane tidak terpasang"]
    try:
        payload = crossplane.parse(
            file_path,
            combine=False,
            check_ctx=False,
            check_args=False,
            catch_errors=True,
        )
    except Exception as exc:  # crossplane dapat melempar error tak terduga
        return None, [f"crossplane gagal mem-parse {file_path}: {exc}"]

    if payload.get("status") != "ok":
        messages = payload.get("errors") or []
        return None, [f"crossplane: {msg}" for msg in messages] or [
            f"crossplane mengembalikan status {payload.get('status')!r} untuk {file_path}"
        ]

    configs = payload.get("config") or []
    target_abs = os.path.abspath(file_path)
    selected = next(
        (cfg for cfg in configs if os.path.abspath(cfg.get("file", "")) == target_abs),
        configs[0] if configs else None,
    )
    if not selected or not isinstance(selected.get("parsed"), list):
        return None, [f"crossplane tidak menghasilkan AST untuk {file_path}"]

    return selected["parsed"], []


@dataclass
class _Token:
    value: str
    kind: str
    line: int


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    line = 1
    for match in _TOKEN_RE.finditer(text):
        kind = match.lastgroup or "word"
        value = match.group(0)
        if kind == "space":
            line += value.count("\n")
            continue
        if kind == "comment":
            continue
        if kind in ("double", "single"):
            tokens.append(_Token(value[1:-1], "string", line))
        else:
            tokens.append(_Token(value, kind, line))
        line += value.count("\n")
    return tokens


def _make_node(
    args: list[str],
    line: int,
    file_path: str,
    block: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    node: dict[str, Any] = {
        "file": file_path,
        "directive": args[0],
        "line": line,
        "args": args[1:],
    }
    if block is not None:
        node["block"] = block
    return node


def _parse_tokens(
    tokens: list[_Token],
    position: int,
    file_path: str,
    depth: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    nodes: list[dict[str, Any]] = []
    args: list[str] = []
    start_line = 0

    while position < len(tokens):
        token = tokens[position]

        if token.kind == "rbrace":
            return nodes, position

        if token.kind == "semi":
            if args:
                nodes.append(_make_node(args, start_line, file_path))
                args = []
            position += 1
            continue

        if token.kind == "lbrace":
            if args:
                block, position = _parse_tokens(tokens, position + 1, file_path, depth + 1)
                nodes.append(_make_node(args, start_line, file_path, block))
                if position < len(tokens) and tokens[position].kind == "rbrace":
                    position += 1
                args = []
            else:
                position += 1
            continue

        if not args:
            start_line = token.line
        args.append(token.value)
        position += 1

    if args:
        nodes.append(_make_node(args, start_line, file_path))
    return nodes, position


def _fallback_parse_file(file_path: str, errors: list[str]) -> Optional[list[dict[str, Any]]]:
    try:
        if os.path.getsize(file_path) > MAX_FILE_SIZE:
            errors.append(f"Berkas terlalu besar untuk parser fallback: {file_path}")
            return None
        with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
    except OSError as exc:
        errors.append(f"Fallback tidak dapat membaca {file_path}: {exc}")
        return None

    nodes, _ = _parse_tokens(_tokenize(text), 0, file_path)
    _annotate(nodes, file_path)
    return nodes


def _parse_single_file(
    file_path: str,
    stats: dict[str, Any],
    errors: list[str],
) -> list[dict[str, Any]]:
    parsed, parse_errors = _crossplane_parse_file(file_path)
    if parsed is not None:
        _annotate(parsed, file_path)
        stats["crossplane"] += 1
        return parsed

    stats["fallback"] += 1
    stats["crossplane_errors"].extend(parse_errors)
    fallback = _fallback_parse_file(file_path, errors)
    if fallback is None:
        return []
    return fallback


def _expand_includes(
    nodes: list[dict[str, Any]],
    *,
    stack: list[str],
    stats: dict[str, Any],
    errors: list[str],
    depth: int = 0,
) -> list[dict[str, Any]]:
    if depth > MAX_INCLUDE_DEPTH:
        errors.append("Kedalaman include melebihi batas; ekspansi dihentikan.")
        return nodes

    expanded: list[dict[str, Any]] = []
    for node in nodes:
        block = node.get("block")
        if isinstance(block, list):
            node["block"] = _expand_includes(
                block,
                stack=stack,
                stats=stats,
                errors=errors,
                depth=depth + 1,
            )

        if str(node.get("directive", "")).lower() != "include" or not node.get("args"):
            expanded.append(node)
            continue

        pattern = str(node["args"][0]).strip().strip('"').strip("'")
        base_dir = os.path.dirname(str(node.get("file") or stack[-1]))
        if not os.path.isabs(pattern):
            pattern = os.path.join(base_dir, pattern)

        matches = [hit for hit in sorted(glob.glob(pattern)) if os.path.isfile(hit)]
        if not matches:
            errors.append(f"Include tidak menemukan berkas: {pattern}")
            continue

        for hit in matches:
            absolute = os.path.abspath(hit)
            if absolute in stack:
                errors.append(f"Siklus include terdeteksi dan dilewati: {absolute}")
                continue
            if len(stack) >= MAX_INCLUDE_DEPTH:
                errors.append("Batas kedalaman include tercapai; sebagian include dilewati.")
                break
            stats["expanded_files"].add(absolute)
            child_nodes = _parse_single_file(absolute, stats, errors)
            expanded.extend(
                _expand_includes(
                    child_nodes,
                    stack=stack + [absolute],
                    stats=stats,
                    errors=errors,
                    depth=depth + 1,
                )
            )
    return expanded


def parse_target(
    target: str,
    extra_patterns: Optional[list[str]] = None,
) -> ParsedConfig:
    """Parse ``target`` beserta seluruh include, dengan fallback aman."""
    target_abs = os.path.abspath(os.path.expanduser(target))
    if not os.path.exists(target_abs):
        raise ScanError(f"Target tidak ditemukan: {target_abs}")
    if not os.path.isfile(target_abs):
        raise ScanError(f"Target bukan berkas reguler: {target_abs}")

    errors: list[str] = []
    files = collect_config_files(target_abs, extra_patterns, errors=errors)

    stats: dict[str, Any] = {
        "crossplane": 0,
        "fallback": 0,
        "crossplane_errors": [],
        "expanded_files": set(),
    }

    main_nodes = _parse_single_file(target_abs, stats, errors)
    statements = _expand_includes(
        main_nodes,
        stack=[target_abs],
        stats=stats,
        errors=errors,
        depth=0,
    )

    # Berkas dari --extra-include yang tidak tercakup direktif include tetap
    # dipindai oleh rule-based. Karena konvensi file tambahan biasanya berada
    # di dalam konteks http (conf.d), node digabungkan di bawah blok http
    # sintetis agar aturan yang membutuhkan konteks tetap bekerja.
    extra_roots: list[dict[str, Any]] = []
    for extra_file in files:
        absolute = os.path.abspath(extra_file)
        if absolute == target_abs or absolute in stats["expanded_files"]:
            continue
        child_nodes = _parse_single_file(absolute, stats, errors)
        extra_roots.extend(
            _expand_includes(
                child_nodes,
                stack=[absolute],
                stats=stats,
                errors=errors,
                depth=1,
            )
        )
    if extra_roots:
        statements.append(
            {
                "file": target_abs,
                "directive": "http",
                "line": 0,
                "args": [],
                "block": extra_roots,
            }
        )

    if stats["fallback"] == 0 and stats["crossplane"] > 0:
        parser_name = "crossplane"
    elif stats["crossplane"] == 0:
        parser_name = "fallback"
    else:
        parser_name = "mixed"

    # Deduplikasi pesan error agar laporan tidak berulang.
    unique_errors = list(dict.fromkeys(errors))
    return ParsedConfig(
        target=target_abs,
        files=files,
        statements=statements,
        parser=parser_name,
        fallback_used=stats["fallback"] > 0,
        crossplane_version=crossplane_version(),
        errors=unique_errors,
    )
