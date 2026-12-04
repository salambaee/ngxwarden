"""CLI runner `ngxwarden`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from . import __version__
from .engine import Scanner
from .parser import ScanError
from .registry import CIS_BENCHMARK, SECTIONS
from .report import render_report


def _parse_sections(value: str) -> list[str]:
    sections = [part.strip() for part in value.split(",") if part.strip()]
    unknown = [section for section in sections if section not in SECTIONS]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"Section tidak dikenal: {', '.join(unknown)}. Pilihan: {', '.join(SECTIONS)}"
        )
    return sections or list(SECTIONS.keys())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ngxwarden",
        description=(
            "Pemindai keamanan konfigurasi NGINX (read-only): Rule-Based + "
            f"CIS {CIS_BENCHMARK} Section 1-5, dengan rekursi include."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Contoh:\n"
            "  python main.py /etc/nginx/nginx.conf\n"
            "  python main.py example.conf --format json -o report.json\n"
            "  python main.py /etc/nginx/nginx.conf --sections 4,5 --skip-rules\n"
            "  python main.py example.conf --extra-include 'conf.d/*.conf'\n"
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="/etc/nginx/nginx.conf",
        help="Path nginx.conf utama (default: /etc/nginx/nginx.conf)",
    )
    parser.add_argument(
        "--sections",
        type=_parse_sections,
        default=list(SECTIONS.keys()),
        metavar="1,2,3,4,5",
        help="Section CIS yang dijalankan (default: seluruh Section 1-5)",
    )
    parser.add_argument(
        "--skip-cis",
        action="store_true",
        help="Lewati seluruh pemeriksaan CIS (hanya Rule-Based)",
    )
    parser.add_argument(
        "--skip-rules",
        action="store_true",
        help="Lewati seluruh pemeriksaan Rule-Based (hanya CIS)",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Format keluaran stdout (default: table)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Ekspor hasil terstruktur ke berkas JSON",
    )
    parser.add_argument(
        "--extra-include",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Pola include tambahan, relatif terhadap direktori target (boleh berulang)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.skip_cis and args.skip_rules:
        parser.error("--skip-cis dan --skip-rules tidak dapat digunakan bersamaan.")

    try:
        scanner = Scanner(
            args.target,
            sections=args.sections,
            run_cis=not args.skip_cis,
            run_rules=not args.skip_rules,
            extra_patterns=args.extra_include,
        )
        report = scanner.run()
    except (ScanError, ValueError) as exc:
        print(f"ngxwarden: {exc}", file=sys.stderr)
        return 2

    payload = report.to_dict()
    json_text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(json_text + "\n")
        except OSError as exc:
            print(f"ngxwarden: gagal menulis {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"JSON terstruktur disimpan ke: {os.path.abspath(args.output)}", file=sys.stderr)

    if args.format == "json":
        print(json_text)
    else:
        print(render_report(report))

    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
