"""Deterministic public API surface extraction and version-bump diffing.

Extracts structured public API snapshots across all shipped bindings directly
from git refs (no compilation required) and classifies every change as:
- FAIL: breaking change (removed/renamed public symbol, changed signature,
  removed field, browser private-key leak, or version mismatch across bindings).
- WARN: upgrade requires a caller code change rather than a plain version bump
  (new required param/field, new deprecation, changed default value, or raised
  language/runtime floor).
- PASS: backwards-compatible additive change or no public surface change.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .models import Finding, Verdict

ALL_BINDINGS = (
    "rust",
    "c_abi",
    "python",
    "js_browser",
    "js_server",
    "go",
    "dotnet",
    "jvm",
    "ruby",
    "php",
)


class GitTreeReader:
    """Reads files either from a git ref or from a local working directory."""

    def __init__(self, repo_root: Path, ref: str | None) -> None:
        self.repo_root = repo_root
        self.ref = ref
        self._tree_files: set[str] | None = None

    def _index_files(self) -> set[str]:
        if self._tree_files is not None:
            return self._tree_files
        if self.ref is None or self.ref == "WORKTREE":
            proc = subprocess.run(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=True,
            )
            self._tree_files = set(proc.stdout.splitlines())
        else:
            proc = subprocess.run(
                ["git", "ls-tree", "-r", "--name-only", self.ref],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=True,
            )
            self._tree_files = set(proc.stdout.splitlines())
        return self._tree_files

    def exists(self, rel_path: str) -> bool:
        return rel_path in self._index_files()

    def list_prefix(self, prefix: str, suffix: str = "") -> list[str]:
        return sorted(
            p for p in self._index_files() if p.startswith(prefix) and p.endswith(suffix)
        )

    def read_text(self, rel_path: str) -> str | None:
        if not self.exists(rel_path):
            return None
        if self.ref is None or self.ref == "WORKTREE":
            p = self.repo_root / rel_path
            return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None
        proc = subprocess.run(
            ["git", "show", f"{self.ref}:{rel_path}"],
            cwd=self.repo_root,
            capture_output=True,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.decode("utf-8", errors="replace")


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _extract_balanced_block(text: str, open_brace_idx: int) -> str:
    depth = 0
    for i in range(open_brace_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : i]
    return text[open_brace_idx + 1 :]


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str: str | None = None
    escape = False
    for ch in text:
        if in_str:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            buf.append(ch)
            continue
        if ch in "([{<":
            depth += 1
            buf.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_semver_tuple(raw: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", raw)]
    return tuple(nums)


# ---------------------------------------------------------------------------
# Rust core extractor
# ---------------------------------------------------------------------------


def _extract_rust(reader: GitTreeReader) -> dict[str, Any]:
    cargo = reader.read_text("Cargo.toml") or ""
    ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo)
    edition_m = re.search(r'(?m)^edition\s*=\s*"([^"]+)"', cargo)
    version = ver_m.group(1) if ver_m else ""
    floor = f"edition:{edition_m.group(1)}" if edition_m else ""

    methods: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    functions: dict[str, dict[str, Any]] = {}
    deprecated: set[str] = set()
    defaults: dict[str, str] = {}

    rust_files = reader.list_prefix("crates/core/src/", ".rs")
    core_method_files = [
        p
        for p in rust_files
        if (
            p == "crates/core/src/core.rs"
            or (p.startswith("crates/core/src/core/") and not p.endswith("_tests.rs") and not p.endswith("/tests.rs") and not p.endswith("test_support.rs"))
        )
    ]

    for rel in core_method_files:
        src = reader.read_text(rel) or ""
        # Match pub fn inside impl ChatCore blocks
        for m in re.finditer(
            r"((?:#\[[^\]]+\]\s*)*)pub\s+(async\s+)?fn\s+([a-zA-Z0-9_]+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?:->\s*([^{;]+))?",
            src,
            flags=re.S,
        ):
            attrs, is_async, name, params_raw, ret_raw = m.groups()
            params = _split_top_level(_strip_c_comments(params_raw))
            if not params or "self" not in params[0]:
                continue
            sig_params = [_normalize_ws(p) for p in params[1:]]
            ret = _normalize_ws(_strip_c_comments(ret_raw or "()"))
            methods[f"ChatCore.{name}"] = {
                "async": bool(is_async),
                "params": sig_params,
                "return": ret,
            }
            if "#[deprecated" in attrs:
                deprecated.add(f"ChatCore.{name}")

    # Default reject_unverified and cache_keys in ChatCore::new
    core_rs = reader.read_text("crates/core/src/core.rs") or ""
    rej_m = re.search(
        r"reject_unverified\s*:\s*(?:std::sync::atomic::)?AtomicBool::new\((true|false)\)",
        core_rs,
    )
    if rej_m:
        defaults["ChatCore.reject_unverified"] = rej_m.group(1)
    cache_m = re.search(
        r"cache_keys\s*:\s*(?:std::sync::atomic::)?AtomicBool::new\((true|false)\)",
        core_rs,
    )
    if cache_m:
        defaults["ChatCore.cache_keys"] = cache_m.group(1)

    # Structs & enums in params.rs, types.rs, signatures.rs, error.rs
    for rel in (
        "crates/core/src/params.rs",
        "crates/core/src/types.rs",
        "crates/core/src/signatures.rs",
        "crates/core/src/error.rs",
    ):
        src = reader.read_text(rel) or ""
        for m in re.finditer(
            r"((?:#\[[^\]]+\]\s*)*)pub\s+struct\s+([A-Za-z0-9_]+)\s*\{", src
        ):
            attrs, name = m.groups()
            body = _extract_balanced_block(src, m.end() - 1)
            fields: dict[str, dict[str, Any]] = {}
            for fm in re.finditer(
                r"((?:#\[[^\]]+\]\s*)*)pub\s+([a-zA-Z0-9_]+)\s*:\s*([^,\n]+)",
                _strip_c_comments(body),
            ):
                f_attrs, f_name, f_type = fm.groups()
                f_type_clean = _normalize_ws(f_type)
                optional = (
                    f_type_clean.startswith("Option<")
                    or "serde(default" in f_attrs
                    or "skip_serializing_if" in f_attrs
                )
                fields[f_name] = {"type": f_type_clean, "required": not optional}
                if "#[deprecated" in f_attrs:
                    deprecated.add(f"{name}.{f_name}")
            types[name] = {"fields": fields}
            if "#[deprecated" in attrs:
                deprecated.add(name)

        for m in re.finditer(
            r"((?:#\[[^\]]+\]\s*)*)pub\s+enum\s+([A-Za-z0-9_]+)\s*\{", src
        ):
            attrs, name = m.groups()
            body = _strip_c_comments(_extract_balanced_block(src, m.end() - 1))
            variants: list[str] = []
            for part in _split_top_level(body):
                part_no_attr = re.sub(r"#\[[^\]]+\]", "", part).strip()
                vm = re.match(r"([A-Za-z0-9_]+)", part_no_attr)
                if vm:
                    variants.append(vm.group(1))
            enums[name] = variants
            if "#[deprecated" in attrs:
                deprecated.add(name)

    # Free utility functions
    utils_rs = reader.read_text("crates/core/src/utils.rs") or ""
    for m in re.finditer(
        r"((?:#\[[^\]]+\]\s*)*)pub\s+fn\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*(?:->\s*([^{;]+))?",
        utils_rs,
        flags=re.S,
    ):
        attrs, name, params_raw, ret_raw = m.groups()
        functions[name] = {
            "params": [_normalize_ws(p) for p in _split_top_level(_strip_c_comments(params_raw))],
            "return": _normalize_ws(_strip_c_comments(ret_raw or "()")),
        }
        if "#[deprecated" in attrs:
            deprecated.add(name)

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": enums,
        "defaults": defaults,
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# C ABI extractor
# ---------------------------------------------------------------------------


def _extract_c_abi(reader: GitTreeReader) -> dict[str, Any]:
    functions: dict[str, dict[str, Any]] = {}
    deprecated: set[str] = set()
    for rel in reader.list_prefix("crates/ffi/src/", ".rs"):
        if rel.endswith("tests.rs"):
            continue
        src = reader.read_text(rel) or ""
        for m in re.finditer(
            r'((?:#\[[^\]]+\]\s*)*)pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(chat_xdk_[a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*(?:->\s*([^{;]+))?',
            src,
            flags=re.S,
        ):
            attrs, name, params_raw, ret_raw = m.groups()
            params = [_normalize_ws(p) for p in _split_top_level(_strip_c_comments(params_raw))]
            functions[name] = {
                "params": params,
                "return": _normalize_ws(_strip_c_comments(ret_raw or "void")),
            }
            if "#[deprecated" in attrs:
                deprecated.add(name)

    header = reader.read_text("go/chatxdk/include/chat_xdk.h") or ""
    header_symbols = sorted(set(re.findall(r"\b(chat_xdk_[a-zA-Z0-9_]+)\s*\(", header)))

    return {
        "version": "",
        "floor": "",
        "methods": {},
        "functions": functions,
        "types": {"header_symbols": {"fields": {s: {"type": "c_fn", "required": True} for s in header_symbols}}},
        "enums": {},
        "defaults": {},
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# Python extractor (real Python AST over __init__.pyi)
# ---------------------------------------------------------------------------


def _extract_python(reader: GitTreeReader) -> dict[str, Any]:
    pyproject = reader.read_text("crates/pyo3/pyproject.toml") or ""
    floor_m = re.search(r'(?m)^requires-python\s*=\s*"([^"]+)"', pyproject)
    floor = floor_m.group(1) if floor_m else ""
    py_cargo = reader.read_text("crates/pyo3/Cargo.toml") or ""
    ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', py_cargo)
    if not ver_m:
        root_cargo = reader.read_text("Cargo.toml") or ""
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', root_cargo)
    version = ver_m.group(1) if ver_m else ""

    pyi = reader.read_text("crates/pyo3/python/chat_xdk/__init__.pyi")
    if not pyi:
        return {
            "version": version,
            "floor": floor,
            "methods": {},
            "functions": {},
            "types": {},
            "enums": {},
            "defaults": {},
            "deprecated": [],
        }

    tree = ast.parse(pyi)
    methods: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    defaults: dict[str, str] = {}
    deprecated: set[str] = set()

    def unparse(node: ast.AST | None) -> str:
        return ast.unparse(node) if node is not None else "Any"

    def extract_fn_sig(fn: ast.FunctionDef | ast.AsyncFunctionDef, drop_self: bool) -> dict[str, Any]:
        args = fn.args
        pos_args = list(args.posonlyargs) + list(args.args)
        if drop_self and pos_args and pos_args[0].arg in ("self", "cls"):
            pos_args = pos_args[1:]
        num_pos_defaults = len(args.defaults)
        pos_req_count = len(pos_args) - num_pos_defaults
        params: list[dict[str, Any]] = []
        for idx, arg in enumerate(pos_args):
            has_default = idx >= pos_req_count
            default_val = unparse(args.defaults[idx - pos_req_count]) if has_default else None
            params.append(
                {
                    "name": arg.arg,
                    "type": unparse(arg.annotation),
                    "required": not has_default,
                    "kwonly": False,
                    "default": default_val,
                }
            )
        for idx, arg in enumerate(args.kwonlyargs):
            dnode = args.kw_defaults[idx]
            has_default = dnode is not None
            params.append(
                {
                    "name": arg.arg,
                    "type": unparse(arg.annotation),
                    "required": not has_default,
                    "kwonly": True,
                    "default": unparse(dnode) if has_default else None,
                }
            )
        return {
            "async": isinstance(fn, ast.AsyncFunctionDef),
            "params": params,
            "return": unparse(fn.returns),
        }

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_"):
                continue
            functions[node.name] = extract_fn_sig(node, drop_self=False)
            doc = ast.get_docstring(node) or ""
            if "deprecated" in doc.lower():
                deprecated.add(node.name)
        elif isinstance(node, ast.ClassDef):
            if node.name.startswith("_"):
                continue
            bases = [unparse(b) for b in node.bases]
            is_enum = any("Enum" in b for b in bases)
            is_typed_dict = any("TypedDict" in b for b in bases)
            total_false = any(
                kw.arg == "total" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            doc = ast.get_docstring(node) or ""
            if "deprecated" in doc.lower():
                deprecated.add(node.name)
            if is_enum:
                variants: list[str] = []
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        for t in item.targets:
                            if isinstance(t, ast.Name) and not t.id.startswith("_"):
                                variants.append(t.id)
                enums[node.name] = variants
            elif node.name in ("Chat", "FileEncryptor", "FileDecryptor"):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name.startswith("_") and item.name != "__init__":
                            continue
                        sig = extract_fn_sig(item, drop_self=True)
                        methods[f"{node.name}.{item.name}"] = sig
                        for p in sig["params"]:
                            if p["default"] is not None:
                                defaults[f"{node.name}.{item.name}.{p['name']}"] = p["default"]
                        mdoc = ast.get_docstring(item) or ""
                        if "deprecated" in mdoc.lower():
                            deprecated.add(f"{node.name}.{item.name}")
            else:
                fields: dict[str, dict[str, Any]] = {}
                init_node: ast.FunctionDef | None = None
                for item in node.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        fname = item.target.id
                        if fname.startswith("_"):
                            continue
                        ftype = unparse(item.annotation)
                        is_opt = total_false or "Optional[" in ftype or "NotRequired[" in ftype or "| None" in ftype
                        fields[fname] = {"type": ftype, "required": not is_opt}
                    elif isinstance(item, ast.FunctionDef) and item.name == "__init__":
                        init_node = item
                if init_node is not None:
                    sig = extract_fn_sig(init_node, drop_self=True)
                    for p in sig["params"]:
                        fields[p["name"]] = {
                            "type": p["type"],
                            "required": p["required"],
                        }
                        if p["default"] is not None:
                            defaults[f"{node.name}.{p['name']}"] = p["default"]
                types[node.name] = {"bases": bases, "is_typed_dict": is_typed_dict, "fields": fields}

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": enums,
        "defaults": defaults,
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# JS / TypeScript extractor (browser + server)
# ---------------------------------------------------------------------------


def _parse_dts(dts: str) -> dict[str, Any]:
    methods: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    deprecated: set[str] = set()

    # Track @deprecated JSDoc blocks immediately preceding declarations
    for dm in re.finditer(
        r"/\*\*[^*]*@deprecated.*?\*/\s*(?:export\s+)?(?:declare\s+)?(?:class|interface|type|function|const)?\s*([A-Za-z0-9_]+)",
        dts,
        flags=re.S,
    ):
        deprecated.add(dm.group(1))

    clean = _strip_c_comments(dts)

    # Exported interfaces and classes (plus ChatCrypto interface even if unexported)
    for m in re.finditer(
        r"(?:export\s+)?(?:declare\s+)?(class|interface)\s+([A-Za-z0-9_]+)(?:\s+(?:extends|implements)\s+[A-Za-z0-9_<>,\s]+)*\s*\{",
        clean,
    ):
        kind, name = m.groups()
        body = _extract_balanced_block(clean, m.end() - 1)
        if kind == "class" or name in ("Chat", "ChatCrypto", "ChatWithJuicebox", "ServerChat", "FileEncryptor", "FileDecryptor"):
            fields: dict[str, dict[str, Any]] = {}
            for stmt in _split_top_level(body, ";"):
                stmt = _normalize_ws(stmt)
                if not stmt or stmt.startswith("constructor"):
                    continue
                mm = re.match(r"(?:readonly\s+)?([a-zA-Z0-9_]+)\s*\((.*)\)\s*:\s*(.+)$", stmt)
                if mm:
                    mname, mparams_raw, mret = mm.groups()
                    params = []
                    for p in _split_top_level(mparams_raw):
                        pm = re.match(r"([a-zA-Z0-9_]+)(\?)?\s*:\s*(.+)$", p)
                        if pm:
                            params.append(
                                {
                                    "name": pm.group(1),
                                    "required": pm.group(2) is None,
                                    "type": _normalize_ws(pm.group(3)),
                                }
                            )
                    methods[f"{name}.{mname}"] = {
                        "params": params,
                        "return": _normalize_ws(mret),
                    }
                    continue
                fm = re.match(r"(?:readonly\s+)?([a-zA-Z0-9_]+)(\?)?\s*:\s*(.+)$", stmt)
                if fm:
                    fields[fm.group(1)] = {
                        "required": fm.group(2) is None,
                        "type": _normalize_ws(fm.group(3)),
                    }
            if fields:
                types[name] = {"fields": fields}
        else:
            fields = {}
            for stmt in _split_top_level(body, ";"):
                stmt = _normalize_ws(stmt).rstrip(",")
                if not stmt:
                    continue
                fm = re.match(r"(?:readonly\s+)?([a-zA-Z0-9_\"']+)(\?)?\s*:\s*(.+)$", stmt)
                if fm:
                    fname = fm.group(1).strip("\"'")
                    fields[fname] = {
                        "required": fm.group(2) is None,
                        "type": _normalize_ws(fm.group(3)),
                    }
            types[name] = {"fields": fields}

    # Exported type aliases (including string-literal unions -> enums)
    for m in re.finditer(r"export\s+type\s+([A-Za-z0-9_]+)\s*=\s*([^;]+);", clean):
        tname, rhs = m.groups()
        lits = re.findall(r'"([^"]+)"|\'([^\']+)\'', rhs)
        flat_lits = [a or b for a, b in lits]
        if flat_lits and "|" in rhs:
            enums[tname] = flat_lits
        else:
            types[tname] = {"alias": _normalize_ws(rhs), "fields": {}}

    # Exported top-level functions
    for m in re.finditer(
        r"export\s+(?:declare\s+)?function\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*:\s*([^;]+);",
        clean,
    ):
        fname, fparams_raw, fret = m.groups()
        params = []
        for p in _split_top_level(fparams_raw):
            pm = re.match(r"([a-zA-Z0-9_]+)(\?)?\s*:\s*(.+)$", p)
            if pm:
                params.append(
                    {
                        "name": pm.group(1),
                        "required": pm.group(2) is None,
                        "type": _normalize_ws(pm.group(3)),
                    }
                )
        functions[fname] = {"params": params, "return": _normalize_ws(fret)}

    return {
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": enums,
        "deprecated": sorted(deprecated),
    }


def _extract_js(reader: GitTreeReader, server: bool) -> dict[str, Any]:
    pkg_dir = "crates/wasm/js-server" if server else "crates/wasm/js"
    if not reader.exists(f"{pkg_dir}/index.d.ts"):
        return {
            "version": "",
            "floor": "",
            "methods": {},
            "functions": {},
            "types": {},
            "enums": {},
            "defaults": {},
            "deprecated": [],
        }
    pkg_json_raw = reader.read_text(f"{pkg_dir}/package.json")
    pkg = json.loads(pkg_json_raw) if pkg_json_raw else {}
    version = pkg.get("version", "")
    floor = pkg.get("engines", {}).get("node", "")
    dts = reader.read_text(f"{pkg_dir}/index.d.ts") or ""
    parsed = _parse_dts(dts)
    if server:
        # js-server re-exports everything from js/index.d.ts
        base_dts = reader.read_text("crates/wasm/js/index.d.ts") or ""
        base_parsed = _parse_dts(base_dts)
        for k, v in base_parsed["methods"].items():
            parsed["methods"].setdefault(k, v)
        for k, v in base_parsed["functions"].items():
            parsed["functions"].setdefault(k, v)
        for k, v in base_parsed["types"].items():
            parsed["types"].setdefault(k, v)
        for k, v in base_parsed["enums"].items():
            parsed["enums"].setdefault(k, v)
    return {
        "version": version,
        "floor": floor,
        "defaults": {},
        **parsed,
    }


# ---------------------------------------------------------------------------
# Go extractor
# ---------------------------------------------------------------------------


def _extract_go(reader: GitTreeReader) -> dict[str, Any]:
    gomod = reader.read_text("go/chatxdk/go.mod") or ""
    go_m = re.search(r"(?m)^go\s+([0-9.]+)", gomod)
    floor = go_m.group(1) if go_m else ""

    methods: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    deprecated: set[str] = set()

    go_files = [
        p
        for p in reader.list_prefix("go/chatxdk/", ".go")
        if not p.endswith("_test.go")
    ]
    for rel in go_files:
        src = reader.read_text(rel) or ""
        for dm in re.finditer(
            r"//\s*Deprecated:[^\n]*\n(?:(?://[^\n]*\n)*)(?:func\s+(?:\([^)]+\)\s+)?|type\s+)([A-Z][A-Za-z0-9_]*)",
            src,
        ):
            deprecated.add(dm.group(1))

        # Methods on exported receivers
        for m in re.finditer(
            r"(?m)^func\s+\([a-zA-Z0-9_]+\s+\*?([A-Z][A-Za-z0-9_]*)\)\s+([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{\n]*)\{",
            src,
        ):
            recv, name, params_raw, ret_raw = m.groups()
            methods[f"{recv}.{name}"] = {
                "params": [_normalize_ws(p) for p in _split_top_level(params_raw)],
                "return": _normalize_ws(ret_raw),
            }

        # Exported package functions
        for m in re.finditer(
            r"(?m)^func\s+([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{\n]*)\{",
            src,
        ):
            name, params_raw, ret_raw = m.groups()
            functions[name] = {
                "params": [_normalize_ws(p) for p in _split_top_level(params_raw)],
                "return": _normalize_ws(ret_raw),
            }

        # Exported structs
        for m in re.finditer(r"(?m)^type\s+([A-Z][A-Za-z0-9_]*)\s+struct\s*\{", src):
            sname = m.group(1)
            body = _strip_c_comments(_extract_balanced_block(src, m.end() - 1))
            fields: dict[str, dict[str, Any]] = {}
            for line in body.splitlines():
                line = line.strip()
                if not line:
                    continue
                fm = re.match(r"([A-Z][A-Za-z0-9_]*)\s+([^`\n]+?)(?:\s+`([^`]+)`)?$", line)
                if fm:
                    fname, ftype, tag = fm.groups()
                    ftype_c = _normalize_ws(ftype)
                    tag = tag or ""
                    optional = "omitempty" in tag or ftype_c.startswith("*")
                    fields[fname] = {"type": ftype_c, "required": not optional}
            types[sname] = {"fields": fields}

        # Exported string/int enum constants (e.g. ErrorKind, SendProblem)
        for m in re.finditer(r"(?m)^\s*([A-Z][A-Za-z0-9_]*)\s+([A-Z][A-Za-z0-9_]*)\s*=\s*", src):
            cname, ctype = m.groups()
            enums.setdefault(ctype, []).append(cname)

    return {
        "version": "",
        "floor": floor,
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": {k: sorted(set(v)) for k, v in enums.items()},
        "defaults": {},
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# .NET extractor
# ---------------------------------------------------------------------------


def _extract_dotnet(reader: GitTreeReader) -> dict[str, Any]:
    csproj = reader.read_text("crates/dotnet/dotnet/ChatXdk/ChatXdk.csproj") or ""
    ver_m = re.search(r"<Version>([^<]+)</Version>", csproj)
    tfm_m = re.search(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", csproj)
    version = ver_m.group(1).strip() if ver_m else ""
    floor = tfm_m.group(1).strip() if tfm_m else ""

    methods: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    defaults: dict[str, str] = {}
    deprecated: set[str] = set()

    cs_files = [
        p
        for p in reader.list_prefix("crates/dotnet/dotnet/ChatXdk/", ".cs")
        if not p.endswith("NativeMethods.g.cs")
    ]
    for rel in cs_files:
        src = reader.read_text(rel) or ""
        clean = _strip_c_comments(src)
        for dm in re.finditer(r"\[Obsolete[^\]]*\]\s*public\s+(?:static\s+|sealed\s+|class\s+|enum\s+)?(?:[A-Za-z0-9_<>,\?\[\]]+\s+)?([A-Za-z0-9_]+)", clean):
            deprecated.add(dm.group(1))

        # Enums
        for em in re.finditer(r"public\s+enum\s+([A-Za-z0-9_]+)\s*\{", clean):
            ename = em.group(1)
            body = _extract_balanced_block(clean, em.end() - 1)
            variants = [
                re.match(r"([A-Za-z0-9_]+)", re.sub(r"\[[^\]]+\]", "", p).strip()).group(1)
                for p in _split_top_level(body)
                if re.match(r"([A-Za-z0-9_]+)", re.sub(r"\[[^\]]+\]", "", p).strip())
            ]
            enums[ename] = variants

        # Classes & methods/properties
        for cm in re.finditer(
            r"public\s+(?:sealed\s+|static\s+|partial\s+|unsafe\s+)*class\s+([A-Za-z0-9_]+)[^{]*\{",
            clean,
        ):
            cname = cm.group(1)
            body = _extract_balanced_block(clean, cm.end() - 1)
            if cname in ("Chat", "FileEncryptor", "FileDecryptor", "ChatXdkUtilities"):
                for mm in re.finditer(
                    r"public\s+(?:static\s+|async\s+)*([A-Za-z0-9_<>,\?\[\]]+)\s+([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)",
                    body,
                ):
                    ret, mname, params_raw = mm.groups()
                    if mname == cname:
                        continue
                    params = [_normalize_ws(p) for p in _split_top_level(params_raw)]
                    methods[f"{cname}.{mname}"] = {"params": params, "return": _normalize_ws(ret)}
            else:
                fields: dict[str, dict[str, Any]] = {}
                for pm in re.finditer(
                    r"public\s+(?:required\s+)?([A-Za-z0-9_<>,\?\[\]]+)\s+([A-Z][A-Za-z0-9_]*)\s*\{\s*get;",
                    body,
                ):
                    ftype, fname = pm.groups()
                    optional = ftype.endswith("?") or ftype.startswith("Nullable<")
                    fields[fname] = {"type": _normalize_ws(ftype), "required": not optional}
                types[cname] = {"fields": fields}

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": {},
        "types": types,
        "enums": enums,
        "defaults": defaults,
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# JVM extractor
# ---------------------------------------------------------------------------


def _extract_jvm(reader: GitTreeReader) -> dict[str, Any]:
    pom = reader.read_text("crates/jvm/java/chatxdk/pom.xml") or ""
    ver_m = re.search(r"<artifactId>chatxdk</artifactId>\s*<version>([^<]+)</version>", pom, flags=re.S)
    rel_m = re.search(r"<maven\.compiler\.(?:release|target)>([^<]+)</maven\.compiler\.(?:release|target)>", pom)
    version = ver_m.group(1).strip() if ver_m else ""
    floor = rel_m.group(1).strip() if rel_m else ""

    methods: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    deprecated: set[str] = set()

    java_files = reader.list_prefix("crates/jvm/java/chatxdk/src/main/java/com/x/chatxdk/", ".java")
    for rel in java_files:
        src = reader.read_text(rel) or ""
        clean = _strip_c_comments(src)
        for dm in re.finditer(r"@Deprecated[^\n]*\s+public\s+(?:static\s+|final\s+)*(?:class|enum|[A-Za-z0-9_<>,\.\[\]]+)\s+([A-Za-z0-9_]+)", clean):
            deprecated.add(dm.group(1))

        for em in re.finditer(r"public\s+(?:static\s+)?enum\s+([A-Za-z0-9_]+)\s*\{", clean):
            ename = em.group(1)
            body = _extract_balanced_block(clean, em.end() - 1)
            head = body.split(";")[0]
            variants = []
            for p in _split_top_level(head):
                vm = re.match(r"(?:@[A-Za-z0-9_]+(?:\([^)]*\))?\s*)*([A-Z][A-Z0-9_]*)", p.strip())
                if vm:
                    variants.append(vm.group(1))
            enums[ename] = variants

        fname_stem = Path(rel).stem
        if fname_stem in ("Chat", "FileEncryptor", "FileDecryptor", "ChatXdkUtilities"):
            for mm in re.finditer(
                r"(?m)^\s{4}public\s+(?:static\s+|final\s+)*([A-Za-z0-9_<>,\.\[\] ]+?)\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)",
                clean,
            ):
                ret, mname, params_raw = mm.groups()
                methods[f"{fname_stem}.{mname}"] = {
                    "params": [_normalize_ws(p) for p in _split_top_level(params_raw)],
                    "return": _normalize_ws(ret),
                }
        elif fname_stem == "Types":
            for cm in re.finditer(r"public\s+static\s+(?:final\s+)?class\s+([A-Za-z0-9_]+)[^{]*\{", clean):
                cname = cm.group(1)
                body = _extract_balanced_block(clean, cm.end() - 1)
                fields: dict[str, dict[str, Any]] = {}
                for fm in re.finditer(
                    r"(?m)^\s+public\s+(?:final\s+)?([A-Za-z0-9_<>,\.\[\]]+)\s+([a-zA-Z0-9_]+)\s*(?:=|;)",
                    body,
                ):
                    ftype, field_name = fm.groups()
                    optional = ftype not in ("boolean", "int", "long", "double", "float")
                    fields[field_name] = {"type": ftype, "required": not optional}
                types[cname] = {"fields": fields}

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": {},
        "types": types,
        "enums": enums,
        "defaults": {},
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# Ruby extractor
# ---------------------------------------------------------------------------


def _extract_ruby(reader: GitTreeReader) -> dict[str, Any]:
    gemspec = reader.read_text("crates/ruby/chat_xdk.gemspec") or ""
    ver_rb = reader.read_text("crates/ruby/lib/chat_xdk/version.rb") or ""
    ver_m = re.search(r'VERSION\s*=\s*"([^"]+)"', ver_rb)
    floor_m = re.search(r'required_ruby_version\s*=\s*"([^"]+)"', gemspec)
    version = ver_m.group(1) if ver_m else ""
    floor = floor_m.group(1) if floor_m else ""

    methods: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    defaults: dict[str, str] = {}
    deprecated: set[str] = set()

    for rel, cls in (
        ("crates/ruby/lib/chat_xdk/chat.rb", "Chat"),
        ("crates/ruby/lib/chat_xdk/file_encryptor.rb", "FileEncryptor"),
        ("crates/ruby/lib/chat_xdk/file_decryptor.rb", "FileDecryptor"),
    ):
        src = reader.read_text(rel) or ""
        # Stop at `private` visibility marker inside the class
        pub_part = re.split(r"(?m)^\s*private\s*$", src, maxsplit=1)[0]
        for mm in re.finditer(r"(?m)^\s*def\s+(?:self\.)?([a-z_][a-z0-9_?!]*)(?:\(([^)]*)\))?", pub_part):
            mname, params_raw = mm.groups()
            if mname in ("finalizer_for", "new_with_features"):
                continue
            params = [_normalize_ws(p) for p in _split_top_level(params_raw or "")]
            methods[f"{cls}.{mname}"] = {"params": params, "return": "Object"}

    utils_rb = reader.read_text("crates/ruby/lib/chat_xdk/utilities.rb") or ""
    pub_utils = re.split(r"(?m)^\s*private\s*$", utils_rb, maxsplit=1)[0]
    for mm in re.finditer(r"(?m)^\s*def\s+(?:self\.)?([a-z_][a-z0-9_?!]*)(?:\(([^)]*)\))?", pub_utils):
        mname, params_raw = mm.groups()
        functions[mname] = {"params": [_normalize_ws(p) for p in _split_top_level(params_raw or "")], "return": "Object"}

    errors_rb = reader.read_text("crates/ruby/lib/chat_xdk/errors.rb") or ""
    err_classes = re.findall(r"(?m)^\s*class\s+([A-Z][A-Za-z0-9_]*)\s*<", errors_rb)
    if err_classes:
        enums["Errors"] = sorted(set(err_classes))

    types_rb = reader.read_text("crates/ruby/lib/chat_xdk/types.rb") or ""
    for cm in re.finditer(r"(?m)^\s*class\s+([A-Z][A-Za-z0-9_]*)\b", types_rb):
        types[cm.group(1)] = {"fields": {}}

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": enums,
        "defaults": defaults,
        "deprecated": sorted(deprecated),
    }


# ---------------------------------------------------------------------------
# PHP extractor
# ---------------------------------------------------------------------------


def _extract_php(reader: GitTreeReader) -> dict[str, Any]:
    composer_raw = reader.read_text("composer.json") or reader.read_text("crates/php/composer.json")
    ver_php = reader.read_text("crates/php/src/Version.php") or ""
    ver_m = re.search(r"public\s+const\s+VERSION\s*=\s*'([^']+)'", ver_php)
    version = ver_m.group(1) if ver_m else ""
    floor = ""
    if composer_raw:
        try:
            composer = json.loads(composer_raw)
            floor = str((composer.get("require") or {}).get("php", ""))
        except json.JSONDecodeError:
            pass

    methods: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    enums: dict[str, list[str]] = {}
    defaults: dict[str, str] = {}
    deprecated: set[str] = set()

    for rel, cls in (
        ("crates/php/src/Chat.php", "Chat"),
        ("crates/php/src/FileEncryptor.php", "FileEncryptor"),
        ("crates/php/src/FileDecryptor.php", "FileDecryptor"),
    ):
        src = reader.read_text(rel) or ""
        for mm in re.finditer(
            r"public\s+(?:static\s+)?function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*(?::\s*([^\s{;]+))?",
            src,
            re.S,
        ):
            mname, params_raw, ret = mm.groups()
            if mname in ("__construct", "__destruct", "__debugInfo", "create"):
                continue
            params = [_normalize_ws(p) for p in _split_top_level(params_raw or "") if p.strip()]
            methods[f"{cls}.{mname}"] = {
                "params": params,
                "return": _normalize_ws(ret or "void"),
            }

    utils_php = reader.read_text("crates/php/src/ChatXdkUtilities.php") or ""
    for mm in re.finditer(
        r"public\s+static\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*(?::\s*([^\s{;]+))?",
        utils_php,
        re.S,
    ):
        mname, params_raw, ret = mm.groups()
        params = [_normalize_ws(p) for p in _split_top_level(params_raw or "") if p.strip()]
        functions[mname] = {
            "params": params,
            "return": _normalize_ws(ret or "mixed"),
        }

    err_classes: list[str] = []
    for rel in reader.list_prefix("crates/php/src/", ".php"):
        if "/Internal/" in rel or "/Composer/" in rel:
            continue
        base = Path(rel).stem
        if base in ("Version", "Chat", "FileEncryptor", "FileDecryptor", "ChatXdkUtilities"):
            continue
        src = reader.read_text(rel) or ""
        enum_m = re.search(r"(?m)^\s*enum\s+([A-Z][A-Za-z0-9_]*)\b", src)
        if enum_m:
            cases = re.findall(r"(?m)^\s*case\s+([A-Z][A-Za-z0-9_]*)\b", src)
            enums[enum_m.group(1)] = sorted(set(cases))
            continue
        if base.endswith("Exception"):
            err_classes.append(base)
            continue
        cls_m = re.search(r"(?m)^\s*(?:final\s+|abstract\s+)?class\s+([A-Z][A-Za-z0-9_]*)\b", src)
        if cls_m:
            fields: dict[str, dict[str, Any]] = {}
            for fm in re.finditer(
                r"public\s+(?:readonly\s+)?([^\s$]+)\s+\$([a-zA-Z_][a-zA-Z0-9_]*)\s*(=[^,;\n)]+)?",
                src,
            ):
                ftype, fname, default_val = fm.groups()
                required = default_val is None and not ftype.startswith("?") and "null" not in ftype
                fields[fname] = {"type": _normalize_ws(ftype), "required": required}
            types[cls_m.group(1)] = {"fields": fields}

    if err_classes:
        enums["Errors"] = sorted(set(err_classes))

    return {
        "version": version,
        "floor": floor,
        "methods": methods,
        "functions": functions,
        "types": types,
        "enums": enums,
        "defaults": defaults,
        "deprecated": sorted(deprecated),
    }


def extract_snapshot(repo_root: Path, ref: str | None) -> dict[str, Any]:
    """Build a deterministic API surface snapshot across all shipped bindings."""
    reader = GitTreeReader(repo_root, ref)
    return {
        "ref": ref or "WORKTREE",
        "bindings": {
            "rust": _extract_rust(reader),
            "c_abi": _extract_c_abi(reader),
            "python": _extract_python(reader),
            "js_browser": _extract_js(reader, server=False),
            "js_server": _extract_js(reader, server=True),
            "go": _extract_go(reader),
            "dotnet": _extract_dotnet(reader),
            "jvm": _extract_jvm(reader),
            "ruby": _extract_ruby(reader),
            "php": _extract_php(reader),
        },
    }


# ---------------------------------------------------------------------------
# Diff & classification engine (PASS / WARN / FAIL)
# ---------------------------------------------------------------------------


def _binding_present(surface: dict[str, Any]) -> bool:
    return bool(
        surface.get("methods")
        or surface.get("functions")
        or surface.get("types")
        or surface.get("enums")
    )


def _diff_params(
    binding: str,
    symbol: str,
    old_params: list[Any],
    new_params: list[Any],
    findings: list[Finding],
) -> None:
    if not old_params and not new_params:
        return

    # Structured param dicts (Python, JS)
    if (old_params and isinstance(old_params[0], dict)) or (new_params and isinstance(new_params[0], dict)):
        old_by_name = {p["name"]: p for p in old_params}
        new_by_name = {p["name"]: p for p in new_params}
        for pname, op in old_by_name.items():
            if pname not in new_by_name:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="api_surface",
                        binding=binding,
                        code="PARAM_REMOVED",
                        symbol=f"{symbol}({pname})",
                        message=f"Parameter '{pname}' was removed from {symbol}",
                    )
                )
                continue
            np = new_by_name[pname]
            if not op.get("required") and np.get("required"):
                findings.append(
                    Finding(
                        severity=Verdict.WARN,
                        category="api_surface",
                        binding=binding,
                        code="PARAM_BECAME_REQUIRED",
                        symbol=f"{symbol}({pname})",
                        message=f"Parameter '{pname}' on {symbol} became required (caller code change needed)",
                    )
                )
            if op.get("type") != np.get("type"):
                # Widening a union (e.g., adding `| None` or `| NewType`) is additive, not breaking
                ot, nt = str(op.get("type", "")), str(np.get("type", ""))
                if not (nt.startswith(ot + " |") or nt.endswith("| " + ot) or nt == f"Optional[{ot}]"):
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="PARAM_TYPE_CHANGED",
                            symbol=f"{symbol}({pname})",
                            message=f"Parameter '{pname}' type on {symbol} changed: '{ot}' -> '{nt}'",
                        )
                    )
            if op.get("default") != np.get("default") and op.get("default") is not None and np.get("default") is not None:
                findings.append(
                    Finding(
                        severity=Verdict.WARN,
                        category="api_surface",
                        binding=binding,
                        code="DEFAULT_CHANGED",
                        symbol=f"{symbol}({pname})",
                        message=f"Default value for '{pname}' on {symbol} changed: {op.get('default')} -> {np.get('default')}",
                    )
                )
        for pname, np in new_by_name.items():
            if pname not in old_by_name and np.get("required"):
                findings.append(
                    Finding(
                        severity=Verdict.WARN,
                        category="api_surface",
                        binding=binding,
                        code="NEW_REQUIRED_PARAM",
                        symbol=f"{symbol}({pname})",
                        message=f"New required parameter '{pname}' added to {symbol} (caller code change needed)",
                    )
                )
        return

    # Raw positional param strings (Rust, C ABI, Go, .NET, JVM, Ruby)
    if len(new_params) < len(old_params):
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="api_surface",
                binding=binding,
                code="SIGNATURE_ARITY_REDUCED",
                symbol=symbol,
                message=f"Signature arity reduced on {symbol}: {old_params} -> {new_params}",
            )
        )
        return
    if len(new_params) > len(old_params):
        extra = new_params[len(old_params) :]
        all_optional = all("=" in p for p in extra)
        if not all_optional:
            findings.append(
                Finding(
                    severity=Verdict.WARN,
                    category="api_surface",
                    binding=binding,
                    code="NEW_REQUIRED_PARAM",
                    symbol=symbol,
                    message=f"New required parameter(s) added to {symbol}: {extra}",
                )
            )
    for idx, op in enumerate(old_params):
        np = new_params[idx]
        if op != np:
            # Allow purely cosmetic param rename in typed languages when type is unchanged
            op_parts = op.rsplit(" ", 1)
            np_parts = np.rsplit(" ", 1)
            if len(op_parts) == 2 and len(np_parts) == 2 and op_parts[0] == np_parts[0]:
                continue
            # Rust `name: Type` rename check
            if ":" in op and ":" in np and op.split(":", 1)[1].strip() == np.split(":", 1)[1].strip():
                continue
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="api_surface",
                    binding=binding,
                    code="SIGNATURE_CHANGED",
                    symbol=symbol,
                    message=f"Parameter {idx} on {symbol} changed: '{op}' -> '{np}'",
                )
            )


def diff_snapshots(old_snap: dict[str, Any], new_snap: dict[str, Any]) -> list[Finding]:
    """Compare two API snapshots and return all FAIL / WARN findings."""
    findings: list[Finding] = []

    old_bindings = old_snap.get("bindings", {})
    new_bindings = new_snap.get("bindings", {})

    # Check unified version lockstep on the target snapshot
    seen_versions = {
        b: s.get("version", "")
        for b, s in new_bindings.items()
        if s.get("version")
    }
    unique_versions = set(seen_versions.values())
    if len(unique_versions) > 1:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="api_surface",
                binding="all",
                code="VERSION_MISMATCH",
                message=f"Binding manifest versions are out of lockstep: {seen_versions}",
                details={"versions": seen_versions},
            )
        )

    # Browser package private-key invariant: never expose importKeys/exportKeys
    js_browser_new = new_bindings.get("js_browser", {})
    for mkey in js_browser_new.get("methods", {}):
        short = mkey.split(".")[-1]
        if short in ("importKeys", "exportKeys"):
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="api_surface",
                    binding="js_browser",
                    code="BROWSER_PRIVATE_KEY_LEAK",
                    symbol=mkey,
                    message=f"Browser package @xdevplatform/chat-xdk must never expose {short}",
                )
            )

    for binding in ALL_BINDINGS:
        old_b = old_bindings.get(binding, {})
        new_b = new_bindings.get(binding, {})

        # New binding added since --from is purely additive
        if not _binding_present(old_b):
            continue
        if not _binding_present(new_b):
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="api_surface",
                    binding=binding,
                    code="BINDING_REMOVED",
                    message=f"Entire '{binding}' binding was removed",
                )
            )
            continue

        # Floor bump check
        old_floor = old_b.get("floor", "")
        new_floor = new_b.get("floor", "")
        if old_floor and new_floor and old_floor != new_floor:
            if _parse_semver_tuple(new_floor) > _parse_semver_tuple(old_floor):
                findings.append(
                    Finding(
                        severity=Verdict.WARN,
                        category="api_surface",
                        binding=binding,
                        code="RUNTIME_FLOOR_RAISED",
                        message=f"Minimum runtime/toolchain floor raised in {binding}: '{old_floor}' -> '{new_floor}'",
                    )
                )

        # Methods & top-level functions
        for section, label in (("methods", "Method"), ("functions", "Function")):
            old_map = old_b.get(section, {})
            new_map = new_b.get(section, {})
            for sym, osig in old_map.items():
                if sym not in new_map:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="SYMBOL_REMOVED",
                            symbol=sym,
                            message=f"{label} '{sym}' was removed or renamed in {binding}",
                        )
                    )
                    continue
                nsig = new_map[sym]
                if bool(osig.get("async")) != bool(nsig.get("async")):
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="ASYNC_SIGNATURE_CHANGED",
                            symbol=sym,
                            message=f"{label} '{sym}' changed sync/async contract in {binding}",
                        )
                    )
                if osig.get("return") != nsig.get("return"):
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="RETURN_TYPE_CHANGED",
                            symbol=sym,
                            message=f"{label} '{sym}' return type changed in {binding}: '{osig.get('return')}' -> '{nsig.get('return')}'",
                        )
                    )
                _diff_params(binding, sym, osig.get("params", []), nsig.get("params", []), findings)

        # Types & fields
        old_types = old_b.get("types", {})
        new_types = new_b.get("types", {})
        for tname, ot in old_types.items():
            if tname not in new_types:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="api_surface",
                        binding=binding,
                        code="TYPE_REMOVED",
                        symbol=tname,
                        message=f"Public type '{tname}' was removed or renamed in {binding}",
                    )
                )
                continue
            nt = new_types[tname]
            ofields = ot.get("fields", {})
            nfields = nt.get("fields", {})
            for fname, of in ofields.items():
                if fname not in nfields:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="FIELD_REMOVED",
                            symbol=f"{tname}.{fname}",
                            message=f"Field '{tname}.{fname}' was removed in {binding}",
                        )
                    )
                    continue
                nf = nfields[fname]
                if not of.get("required") and nf.get("required"):
                    findings.append(
                        Finding(
                            severity=Verdict.WARN,
                            category="api_surface",
                            binding=binding,
                            code="FIELD_BECAME_REQUIRED",
                            symbol=f"{tname}.{fname}",
                            message=f"Field '{tname}.{fname}' became required in {binding}",
                        )
                    )
                if of.get("type") != nf.get("type"):
                    ot_str, nt_str = str(of.get("type", "")), str(nf.get("type", ""))
                    if not (
                        nt_str.startswith(ot_str + " |")
                        or nt_str.endswith("| " + ot_str)
                        or nt_str == f"Optional[{ot_str}]"
                        or nt_str == f"{ot_str} | null"
                    ):
                        findings.append(
                            Finding(
                                severity=Verdict.FAIL,
                                category="api_surface",
                                binding=binding,
                                code="FIELD_TYPE_CHANGED",
                                symbol=f"{tname}.{fname}",
                                message=f"Field '{tname}.{fname}' type changed in {binding}: '{ot_str}' -> '{nt_str}'",
                            )
                        )
            for fname, nf in nfields.items():
                if fname not in ofields and nf.get("required") and tname.endswith("Params"):
                    findings.append(
                        Finding(
                            severity=Verdict.WARN,
                            category="api_surface",
                            binding=binding,
                            code="NEW_REQUIRED_FIELD",
                            symbol=f"{tname}.{fname}",
                            message=f"New required field '{tname}.{fname}' added to params type in {binding} (caller code change needed)",
                        )
                    )

        # Enums
        old_enums = old_b.get("enums", {})
        new_enums = new_b.get("enums", {})
        for ename, ovariants in old_enums.items():
            if ename not in new_enums:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="api_surface",
                        binding=binding,
                        code="ENUM_REMOVED",
                        symbol=ename,
                        message=f"Public enum '{ename}' was removed in {binding}",
                    )
                )
                continue
            nset = set(new_enums[ename])
            for v in ovariants:
                if v not in nset:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="api_surface",
                            binding=binding,
                            code="ENUM_VARIANT_REMOVED",
                            symbol=f"{ename}.{v}",
                            message=f"Enum variant '{ename}.{v}' was removed in {binding}",
                        )
                    )

        # Changed defaults
        old_defaults = old_b.get("defaults", {})
        new_defaults = new_b.get("defaults", {})
        for dkey, oval in old_defaults.items():
            if dkey in new_defaults and new_defaults[dkey] != oval:
                sev = Verdict.FAIL if "reject_unverified" in dkey and new_defaults[dkey] == "false" else Verdict.WARN
                findings.append(
                    Finding(
                        severity=sev,
                        category="api_surface",
                        binding=binding,
                        code="DEFAULT_CHANGED",
                        symbol=dkey,
                        message=f"Default value for '{dkey}' changed in {binding}: {oval} -> {new_defaults[dkey]}",
                    )
                )

        # New deprecations
        old_dep = set(old_b.get("deprecated", []))
        new_dep = set(new_b.get("deprecated", []))
        for sym in sorted(new_dep - old_dep):
            findings.append(
                Finding(
                    severity=Verdict.WARN,
                    category="api_surface",
                    binding=binding,
                    code="NEW_DEPRECATION",
                    symbol=sym,
                    message=f"Symbol '{sym}' was newly deprecated in {binding}",
                )
            )

    return findings
