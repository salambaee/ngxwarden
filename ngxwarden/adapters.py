"""Adaptor pemanggilan modul lama tanpa mengubah logika di dalamnya.

Modul CIS yang sudah ada memiliki signature berbeda-beda: sebagian menerima
``main_conf``, sebagian hanya ``target_dir``/``logrotate_file``, dan sebagian
tidak menerima argumen. Adaptor ini memetakan parameter yang relevan secara
aman dan membiarkan parameter lain memakai nilai default modul.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, Optional

_CONFIG_ARG_NAMES = {
    "main_conf",
    "conf_path",
    "config_path",
    "config_file",
    "nginx_conf",
    "nginx_config",
    "target",
    "path",
}
_EXTRA_ARG_NAMES = {"extra_patterns", "include_patterns"}
_SKIP_ARG_NAMES = {"target_dir", "logrotate_file", "key_dir", "shells_path", "passwd_path"}


def invoke_cis_check(
    func: Callable[..., Any],
    *,
    target: str,
    extra_patterns: Optional[list[str]],
) -> Any:
    """Panggil fungsi CIS dengan hanya argumen yang benar-benar diterimanya."""
    signature = inspect.signature(func)
    kwargs: dict[str, Any] = {}

    has_var_kwargs = any(
        param.kind is inspect.Parameter.VAR_KEYWORD
        for param in signature.parameters.values()
    )

    for name, param in signature.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if name in _SKIP_ARG_NAMES:
            continue
        if name in _CONFIG_ARG_NAMES:
            kwargs[name] = target
        elif name in _EXTRA_ARG_NAMES:
            kwargs[name] = list(extra_patterns or [])

    if has_var_kwargs:
        kwargs.setdefault("target", target)
        kwargs.setdefault("extra_patterns", list(extra_patterns or []))

    missing = [
        name
        for name, param in signature.parameters.items()
        if param.default is inspect.Parameter.empty
        and param.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and name not in kwargs
    ]
    if missing:
        raise TypeError(
            f"Parameter wajib tidak dapat dipetakan untuk {func.__module__}.{func.__name__}: "
            + ", ".join(missing)
        )

    return func(**kwargs)


def invoke_rule_check(
    func: Callable[..., Any],
    *,
    statements: list[dict[str, Any]],
    target: str,
) -> list[dict[str, Any]]:
    """Jalankan fungsi rule lama dengan kontrak ``(nodes, path, output)``."""
    output: list[dict[str, Any]] = []
    func(statements, target, output)
    return output
