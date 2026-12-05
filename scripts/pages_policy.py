#!/usr/bin/env python3
"""Fail-closed, offline GitHub Pages policy check for QSOLKCB/RHEL-LAB.

GitHub's automatic Pages workflow cannot be disabled by a pull request.
The repository administrator must delete the Pages site through Settings.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


class PolicyError(ValueError):
    """Pages state unknown or repository policy violated."""


PUBLISH_MARKERS = (
    re.compile(r"\bactions/(?:deploy-pages|upload-pages-artifact)@", re.I),
    re.compile(r"\bpeaceiris/actions-gh-pages@", re.I),
    # Equivalent YAML permission mappings: block style (including quoted keys
    # and values), plus flow style with a first or later map entry.
    re.compile(r"""(?im)^[ \t]*["']?pages["']?[ \t]*:[ \t]*["']?write["']?(?=[ \t]*(?:#|$))"""),
    re.compile(r"""(?i)[,{][ \t\r\n]*["']?pages["']?[ \t]*:[ \t]*["']?write["']?(?=[ \t]*(?:,|\}|#|$))"""),
    re.compile(r"\bgh-pages\b", re.I),
    re.compile(r"(?im)^[ \t]*permissions[ \t]*:[ \t]*[\"']?write-all[\"']?(?:[ \t]*(?:#.*)?)$"),
    re.compile(r"(?im)^[ \t]*[\"']?[a-z][a-z-]*[\"']?[ \t]*:[ \t]*[\"']?write[\"']?(?:[ \t]*(?:#.*)?)$"),
    # A job may override safe workflow-level permissions with a flow mapping.
    re.compile(
        r"(?ims)^[ \t]*[\"']?permissions[\"']?[ \t]*:[ \t]*\{"
        r"(?=[^}]*[\"']?[a-z][a-z-]*[\"']?[ \t]*:[ \t]*"
        r"[\"']?write[\"']?[ \t]*(?:,|\}))[^}]*\}"),
    re.compile(r"(?i)\b(?:api\.github\.com/repos/[^\s]+/pages|/pages/builds|/pages/deployment)\b"),
)

ALLOWED_ACTIONS = frozenset({
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",  # v7.0.1
    "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97",  # v7.0.0
})
USES = re.compile(
    r'''(?im)^[ \t]*(?:-[ \t]*)?(?:"uses"|'uses'|uses)'''
    r"[ \t]*:[ \t]*([^\r\n]*)$")
# Any flow-style or otherwise unparsed uses key is rejected. Supporting only
# one-key-per-line forms keeps this stdlib-only scanner fail-closed.
USES_KEY = re.compile(
    r"(?im)(?:^[ \t]*(?:-[ \t]*)?|[,\[{][ \t\r\n]*)"
    r'''(?:"uses"|'uses'|uses)[ \t]*:''')
TOP_LEVEL_READ = re.compile(
    r"(?m)^permissions:[ \t]*(?:\r?\n)[ \t]+contents:[ \t]*[\"']?read[\"']?(?:[ \t]*(?:#.*)?)$")

# The no-Pages guard is deliberately NOT a general-purpose YAML parser.
# Only a single top-level block-style permissions declaration is accepted.
# Every other declaration (job override, flow mapping, folded scalar, quoted
# key, duplicate key, etc.) fails closed. A README or shell script containing
# the literal syntax may also be rejected, which is intentional here.
PERMISSIONS_KEYS = re.compile(
    r"""(?im)(?<![A-Za-z0-9_-])(?:"permissions"|'permissions'|permissions)[ \t]*:""")
TOP_LEVEL_PERMISSIONS_DECL = re.compile(r"(?m)^permissions:[ \t]*(?:#.*)?$")
EXPLICIT_YAML_KEY = re.compile(
    r"(?m)(?:^[ \t]*(?:-[ \t]*)?|[,\[{][ \t\r\n]*)\?(?=[ \t]|$)")
YAML_MERGE_KEY = re.compile(r"(?m)(?:^|[ \t,{])(?:<<|['\"]<<['\"])[ \t]*:")
_YAML_NODE_START = r"(?:^[ \t]*(?:-[ \t]*)?|[,\[{][ \t\r\n]*)"
YAML_ALIAS_KEY = re.compile(
    rf"(?m){_YAML_NODE_START}\*(?=[^ \t\r\n\[\]{{}},:&*])"
    r"[^ \t\r\n\[\]{},:&*]+[ \t]*:")
_YAML_PROPERTY = r"(?:!<[^>\r\n]+>|![^ \t\r\n\[\]{},]+|!|&[^ \t\r\n\[\]{},]+)"
_YAML_SIMPLE_KEY = r'''(?:"[^"\r\n]+"|'[^'\r\n]+'|[^ \t\r\n\[\]{},:]+)'''
YAML_PROPERTY_MAPPING_KEY = re.compile(
    rf'''(?im){_YAML_NODE_START}(?:{_YAML_PROPERTY}[ \t]+)+'''
    rf'''{_YAML_SIMPLE_KEY}[ \t]*:''')


def _require_readonly_permissions(source: str, filename: str) -> None:
    """Reject permission grammars that cannot be audited without a YAML parser."""
    declaration = TOP_LEVEL_PERMISSIONS_DECL.search(source)
    occurrences = list(PERMISSIONS_KEYS.finditer(source))
    if (declaration is None or len(occurrences) != 1 or
            declaration.start() != occurrences[0].start()):
        raise PolicyError(
            f"workflow has unsupported, duplicate, or job-level permissions: {filename!r}")
    if TOP_LEVEL_READ.search(source) is None:
        raise PolicyError(
            f"workflow lacks explicit top-level contents: read permissions: {filename!r}")
    if (EXPLICIT_YAML_KEY.search(source) or YAML_MERGE_KEY.search(source)
            or YAML_ALIAS_KEY.search(source)
            or YAML_PROPERTY_MAPPING_KEY.search(source)):
        raise PolicyError(
            f"unsupported YAML key, tag, anchor or merge: {filename!r}")


_YAML_SIMPLE_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}
_YAML_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


def _canonicalize_yaml_escapes(source: str) -> str:
    """Decode YAML double-quoted escape spellings for fail-closed scanning.

    The scan deliberately canonicalizes escapes wherever they occur rather
    than trying to implement YAML's context-sensitive grammar. This can only
    expose additional publishing markers; ordinary unescaped text is
    unchanged. Backslash pairs are consumed once so escapes are not decoded
    recursively.
    """
    canonical: list[str] = []
    index = 0
    while index < len(source):
        if source[index] != "\\" or index + 1 == len(source):
            canonical.append(source[index])
            index += 1
            continue

        escape = source[index + 1]
        if escape in _YAML_SIMPLE_ESCAPES:
            canonical.append(_YAML_SIMPLE_ESCAPES[escape])
            index += 2
            continue
        if escape in _YAML_HEX_ESCAPES:
            width = _YAML_HEX_ESCAPES[escape]
            digits = source[index + 2:index + 2 + width]
            if len(digits) == width and all(
                    character in "0123456789abcdefABCDEF"
                    for character in digits):
                value = int(digits, 16)
                if value <= 0x10ffff:
                    canonical.append(chr(value))
                    index += 2 + width
                    continue
        if escape in "\r\n":
            index += 2
            if escape == "\r" and index < len(source) \
                    and source[index] == "\n":
                index += 1
            while index < len(source) and source[index] in " \t":
                index += 1
            continue

        canonical.append("\\")
        index += 1
    return "".join(canonical)


def _require_yaml_characters(source: str, filename: str) -> None:
    """Reject characters forbidden by the YAML character production."""
    for character in source:
        value = ord(character)
        if ((value < 0x20 and character not in "\t\r\n")
                or 0x7f <= value <= 0x84 or 0x86 <= value <= 0x9f
                or 0xd800 <= value <= 0xdfff or value in (0xfffe, 0xffff)):
            raise PolicyError(
                f"workflow contains a forbidden YAML character: {filename!r}")


def _allowed_action_value(raw: str) -> bool:
    """Accept only an exact pinned action, optionally quoted and commented."""
    value = raw.rstrip()
    comment = re.search(r"[ \t]+#", value)
    if comment is not None:
        value = value[:comment.start()].rstrip()
    for action in ALLOWED_ACTIONS:
        if value in (action, f"'{action}'", f'"{action}"'):
            return True
    return False


def check(event: object, repository: str, workflows: Path) -> None:
    if repository != "QSOLKCB/RHEL-LAB":
        raise PolicyError("incorrect repository for RHEL-LAB guard")
    if not isinstance(event, dict) or not isinstance(event.get("repository"), dict):
        raise PolicyError("GitHub event missing repository metadata")
    metadata = event["repository"]
    if metadata.get("full_name") != repository:
        raise PolicyError("GitHub event repository identity mismatch")
    if metadata.get("has_pages") is not False:
        raise PolicyError("GitHub Pages is enabled or status missing; set Settings > Pages > Source: Deploy from a branch > Branch: None > Save")
    if not workflows.is_dir() or workflows.is_symlink():
        raise PolicyError("workflow directory missing or unsafe")
    for path in sorted((*workflows.glob("*.yml"), *workflows.glob("*.yaml"))):
        if not path.is_file() or path.is_symlink():
            raise PolicyError(f"unsafe workflow: {path.name!r}")
        active = "\n".join(
            line for line in path.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        canonical = _canonicalize_yaml_escapes(active)
        _require_yaml_characters(canonical, path.name)
        if any(marker.search(canonical) for marker in PUBLISH_MARKERS):
            raise PolicyError(f"Pages deployment reference in {path.name!r}")
        _require_readonly_permissions(canonical, path.name)
        canonical_uses = list(USES.finditer(canonical))
        raw_uses = list(USES.finditer(active))
        if len(raw_uses) != len(canonical_uses):
            raise PolicyError(
                f"unsupported escaped uses representation in {path.name!r}")
        if USES_KEY.search(USES.sub("", canonical)):
            raise PolicyError(f"unsupported uses representation in {path.name!r}")
        for match in raw_uses:
            if not _allowed_action_value(match.group(1)):
                raise PolicyError(
                    f"unapproved local, reusable, or third-party action in {path.name!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--workflows", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        with args.event.open(encoding="utf-8") as handle:
            event = json.load(handle)
        check(event, args.repository, args.workflows)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"FAIL: Pages policy: {exc}", file=sys.stderr)
        return 1
    print("PASS: GitHub event declares Pages disabled; no publishing workflow found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
