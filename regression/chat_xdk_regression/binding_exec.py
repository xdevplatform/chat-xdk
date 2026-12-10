"""Execute real binding parity drivers and cross-verify bundles across runtimes.

Also exposes reusable runtime-preparation helpers for the multi-binding live
X API layer so both hermetic 8x8 cross-binding parity and live API workers
share identical build and invocation logic.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .models import Finding, Verdict

ALL_PARITY_BINDINGS = ("rust", "python", "js", "go", "php", "jvm", "dotnet", "ruby")
ALL_LIVE_BINDINGS = ("rust", "python", "js_node", "js_browser", "go", "php", "jvm", "dotnet", "ruby")


@dataclass(frozen=True)
class PreparedDriver:
    """A pre-built executable command + cwd + env for a binding's parity/live driver."""

    name: str
    cmd_prefix: list[str]
    cwd: Path
    env: dict[str, str]


def _find_python310_plus() -> str | None:
    if sys.version_info >= (3, 10):
        return sys.executable
    for cand in ("python3.12", "python3.11", "python3.10", "python3"):
        p = shutil.which(cand)
        if p:
            out = subprocess.run([p, "-c", "import sys; print(sys.version_info >= (3, 10))"], capture_output=True, text=True)
            if out.returncode == 0 and out.stdout.strip() == "True":
                return p
    return None


def _ensure_python_extension(repo_root: Path, py_exe: str, env: dict[str, str]) -> bool:
    ext_suffix = subprocess.check_output(
        [py_exe, "-c", 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))'],
        text=True,
    ).strip()
    dest = repo_root / "crates" / "pyo3" / "python" / "chat_xdk" / f"_native{ext_suffix}"
    if dest.exists():
        return True
    build_env = env.copy()
    build_env["PYO3_PYTHON"] = py_exe
    proc = subprocess.run(
        ["cargo", "build", "-p", "chat-xdk-python"],
        cwd=repo_root,
        env=build_env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return False
    for name in ("libchat_xdk.so", "libchat_xdk.dylib"):
        src = repo_root / "target" / "debug" / name
        if src.exists():
            shutil.copy2(src, dest)
            return True
    return False


def _ensure_wasm_pkg(repo_root: Path, env: dict[str, str]) -> bool:
    server_wasm = repo_root / "crates" / "wasm" / "js-server" / "pkg" / "chat_xdk_wasm_bg.wasm"
    browser_wasm = repo_root / "crates" / "wasm" / "js" / "pkg" / "chat_xdk_wasm_bg.wasm"
    if server_wasm.exists() and browser_wasm.exists():
        return True
    if not shutil.which("wasm-pack"):
        return False
    proc = subprocess.run(["make", "wasm"], cwd=repo_root, env=env, capture_output=True, text=True)
    return proc.returncode == 0 and server_wasm.exists() and browser_wasm.exists()


def _ensure_go_prebuilt(repo_root: Path, env: dict[str, str]) -> bool:
    goos = subprocess.check_output(["go", "env", "GOOS"], text=True).strip()
    goarch = subprocess.check_output(["go", "env", "GOARCH"], text=True).strip()
    lib = repo_root / "go" / "chatxdk" / "libs" / f"{goos}_{goarch}" / "libchat_xdk_ffi.a"
    if lib.exists():
        return True
    proc = subprocess.run(["make", "prebuilt"], cwd=repo_root, env=env, capture_output=True, text=True)
    return proc.returncode == 0 and lib.exists()


def _ensure_cdylib(repo_root: Path, env: dict[str, str]) -> Path | None:
    for name in ("libchat_xdk_ffi.so", "libchat_xdk_ffi.dylib"):
        cand = repo_root / "target" / "release" / name
        if cand.exists():
            return cand.parent
    proc = subprocess.run(
        ["cargo", "build", "-p", "chat-xdk-ffi", "--release"],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return repo_root / "target" / "release"


def _find_php_with_ffi() -> list[str] | None:
    """Return a PHP 8.1+ command prefix with ext-ffi enabled, or None if unavailable."""
    php_exe = shutil.which("php")
    if not php_exe:
        return None
    extra = os.environ.get("CHAT_XDK_PHP_INI_ARGS", "").split()
    cmd = [php_exe, *extra, "-d", "ffi.enable=true"]
    probe = subprocess.run(
        [*cmd, "-r", "echo (PHP_VERSION_ID >= 80100 && class_exists(FFI::class)) ? 'ok' : 'no';"],
        capture_output=True,
        text=True,
    )
    if probe.returncode == 0 and probe.stdout.strip() == "ok":
        return cmd
    return None


def _build_rust_binary(repo_root: Path, env: dict[str, str], bin_name: str) -> tuple[Path | None, str]:
    bin_path = repo_root / "regression" / "rust-suite" / "target" / "debug" / bin_name
    if env.get("CHAT_XDK_REGRESSION_USE_PREBUILT") == "1" and bin_path.is_file():
        return bin_path, ""
    manifest = repo_root / "regression" / "rust-suite" / "Cargo.toml"
    proc = subprocess.run(
        ["cargo", "build", "--manifest-path", str(manifest), "--bin", bin_name],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout)[-1500:]
    if not bin_path.is_file():
        return None, f"{bin_name} binary not found at {bin_path}"
    return bin_path, ""


def _build_go_parity_binary(repo_root: Path, env: dict[str, str], build_dir: Path) -> tuple[Path | None, str]:
    go_env = env.copy()
    go_env["CGO_ENABLED"] = "1"
    out_bin = build_dir / "go_parity_bin"
    proc = subprocess.run(
        ["go", "build", "-o", str(out_bin), str(repo_root / "regression" / "bindings" / "go_parity" / "main.go")],
        cwd=repo_root / "go" / "chatxdk",
        env=go_env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout)[-1500:]
    return out_bin, ""


def _build_jvm_parity_classes(repo_root: Path, env: dict[str, str], build_dir: Path) -> tuple[tuple[Path, str] | None, str]:
    jvm_root = repo_root / "crates" / "jvm" / "java" / "chatxdk"
    cp_file = build_dir / "jvm.cp"
    proc = subprocess.run(
        ["mvn", "-q", "compile", "dependency:build-classpath", f"-Dmdep.outputFile={cp_file}"],
        cwd=jvm_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout)[-1500:]
    deps_cp = cp_file.read_text(encoding="utf-8").strip() if cp_file.is_file() else ""
    classes_dir = build_dir / "jvm_parity_classes"
    classes_dir.mkdir(parents=True, exist_ok=True)
    compile_cp = os.pathsep.join(p for p in [str(jvm_root / "target" / "classes"), deps_cp] if p)
    cproc = subprocess.run(
        [
            "javac",
            "-encoding",
            "UTF-8",
            "-cp",
            compile_cp,
            "-d",
            str(classes_dir),
            str(repo_root / "regression" / "bindings" / "jvm_parity" / "JvmParity.java"),
        ],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if cproc.returncode != 0:
        return None, (cproc.stderr or cproc.stdout)[-1500:]
    run_cp = os.pathsep.join([str(classes_dir), compile_cp])
    return (classes_dir, run_cp), ""


def _build_dotnet_parity_dll(repo_root: Path, env: dict[str, str], build_dir: Path) -> tuple[Path | None, str]:
    proj = repo_root / "regression" / "bindings" / "dotnet_parity" / "DotnetParity.csproj"
    out_dir = build_dir / "dotnet_parity_out"
    proc = subprocess.run(
        ["dotnet", "build", str(proj), "-c", "Release", "-o", str(out_dir)],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout)[-1500:]
    dll = out_dir / "DotnetParity.dll"
    if not dll.is_file():
        return None, f"DotnetParity.dll not found in {out_dir}"
    return dll, ""


def prepare_binding_drivers(
    repo_root: Path,
    requested: list[str],
    build_dir: Path,
    base_env: dict[str, str] | None = None,
    for_live: bool = False,
) -> tuple[dict[str, PreparedDriver], dict[str, str], dict[str, str]]:
    """Build/prepare parity & live-worker drivers for the requested bindings.

    Returns `(drivers, skipped, build_errors)` keyed by binding name.
    Supports: rust, python, js, js_node, js_browser, go, php, jvm, dotnet, ruby.
    """
    env = (base_env or os.environ).copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    drivers: dict[str, PreparedDriver] = {}
    skipped: dict[str, str] = {}
    build_errors: dict[str, str] = {}

    cdylib_dir: Path | None = None
    cdylib_checked = False

    def need_cdylib() -> Path | None:
        nonlocal cdylib_dir, cdylib_checked
        if not cdylib_checked:
            cdylib_dir = _ensure_cdylib(repo_root, env)
            cdylib_checked = True
        return cdylib_dir

    wasm_ready: bool | None = None

    def need_wasm() -> bool:
        nonlocal wasm_ready
        if wasm_ready is None:
            wasm_ready = _ensure_wasm_pkg(repo_root, env)
        return wasm_ready

    for b in requested:
        if b == "rust":
            bin_name = "rust_live_worker" if for_live else "interop_tool"
            bin_path, err = _build_rust_binary(repo_root, env, bin_name)
            if bin_path is None:
                build_errors[b] = err
            else:
                drivers[b] = PreparedDriver(b, [str(bin_path)], repo_root, env.copy())

        elif b == "python":
            py_exe = _find_python310_plus()
            if not py_exe:
                skipped[b] = "Python >=3.10 not found on PATH"
            elif not _ensure_python_extension(repo_root, py_exe, env):
                build_errors[b] = "Could not build chat-xdk-python extension"
            else:
                py_env = env.copy()
                py_env["PYTHONPATH"] = str(repo_root / "crates" / "pyo3" / "python")
                drivers[b] = PreparedDriver(
                    b, [py_exe, str(repo_root / "regression" / "bindings" / "python_parity.py")], repo_root, py_env
                )

        elif b in ("js", "js_node", "js_browser"):
            if not shutil.which("node"):
                skipped[b] = "node not found on PATH"
            elif not need_wasm():
                skipped[b] = "wasm pkg not built and wasm-pack not installed (runs in CI)"
            else:
                drivers[b] = PreparedDriver(
                    b, ["node", str(repo_root / "regression" / "bindings" / "node_parity.mjs")], repo_root, env.copy()
                )

        elif b == "go":
            if not shutil.which("go"):
                skipped[b] = "go not found on PATH"
            elif not _ensure_go_prebuilt(repo_root, env):
                build_errors[b] = "Could not build Go static archive"
            else:
                go_bin, err = _build_go_parity_binary(repo_root, env, build_dir)
                if go_bin is None:
                    build_errors[b] = err
                else:
                    go_env = env.copy()
                    go_env["CGO_ENABLED"] = "1"
                    drivers[b] = PreparedDriver(b, [str(go_bin)], repo_root / "go" / "chatxdk", go_env)

        elif b == "php":
            php_cmd = _find_php_with_ffi()
            if not (repo_root / "crates" / "php" / "src" / "Chat.php").is_file():
                skipped[b] = "crates/php not present in this checkout"
            elif not php_cmd:
                skipped[b] = "PHP >=8.1 with ext-ffi not available (runs in CI)"
            else:
                lib_dir = need_cdylib()
                if not lib_dir:
                    build_errors[b] = "Could not build chat_xdk_ffi shared library"
                else:
                    php_env = env.copy()
                    php_env["CHAT_XDK_LIB_PATH"] = str(lib_dir)
                    drivers[b] = PreparedDriver(
                        b, [*php_cmd, str(repo_root / "regression" / "bindings" / "php_parity.php")], repo_root, php_env
                    )

        elif b == "jvm":
            if not (shutil.which("mvn") and shutil.which("java") and shutil.which("javac")):
                skipped[b] = "mvn/java/javac not installed locally (runs in CI)"
            else:
                lib_dir = need_cdylib()
                if not lib_dir:
                    build_errors[b] = "Could not build chat_xdk_ffi shared library"
                else:
                    built, err = _build_jvm_parity_classes(repo_root, env, build_dir)
                    if built is None:
                        build_errors[b] = err
                    else:
                        _, run_cp = built
                        drivers[b] = PreparedDriver(
                            b,
                            ["java", f"-Djna.library.path={lib_dir}", "-Djna.encoding=UTF-8", "-cp", run_cp, "JvmParity"],
                            repo_root,
                            env.copy(),
                        )

        elif b == "dotnet":
            if not shutil.which("dotnet"):
                skipped[b] = "dotnet not installed locally (runs in CI)"
            else:
                lib_dir = need_cdylib()
                if not lib_dir:
                    build_errors[b] = "Could not build chat_xdk_ffi shared library"
                else:
                    dll, err = _build_dotnet_parity_dll(repo_root, env, build_dir)
                    if dll is None:
                        build_errors[b] = err
                    else:
                        dn_env = env.copy()
                        dn_env["LD_LIBRARY_PATH"] = str(lib_dir)
                        dn_env["DYLD_LIBRARY_PATH"] = str(lib_dir)
                        dn_env["CHAT_XDK_LIB_PATH"] = str(lib_dir)
                        drivers[b] = PreparedDriver(b, ["dotnet", str(dll)], repo_root, dn_env)

        elif b == "ruby":
            if not (shutil.which("ruby") and shutil.which("bundle")):
                skipped[b] = "ruby/bundle not installed locally (runs in CI)"
            else:
                lib_dir = need_cdylib()
                if not lib_dir:
                    build_errors[b] = "Could not build chat_xdk_ffi shared library"
                else:
                    rb_env = env.copy()
                    rb_env["CHAT_XDK_LIB_PATH"] = str(lib_dir)
                    drivers[b] = PreparedDriver(
                        b,
                        ["bundle", "exec", "ruby", str(repo_root / "regression" / "bindings" / "ruby_parity.rb")],
                        repo_root / "crates" / "ruby",
                        rb_env,
                    )
        else:
            build_errors[b] = f"Unknown binding '{b}'"

    return drivers, skipped, build_errors


def run_binding_parity_execution(
    repo_root: Path,
    requested_bindings: list[str] | None = None,
) -> tuple[list[Finding], dict[str, object]]:
    """Run real binding parity drivers & cross-verify bundles across every available runtime."""
    findings: list[Finding] = []
    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    wanted = [b for b in ALL_PARITY_BINDINGS if not requested_bindings or b in requested_bindings]
    executed: list[str] = []
    bundles: dict[str, Path] = {}

    with tempfile.TemporaryDirectory(prefix="chat-xdk-bindings-") as tmp:
        tmp_path = Path(tmp)
        drivers, skipped, build_errors = prepare_binding_drivers(repo_root, wanted, tmp_path, env)

        for b, err in build_errors.items():
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="binding_exec",
                    binding=b,
                    code=f"{b.upper()}_PARITY_BUILD_FAILED",
                    message=err,
                )
            )

        # 1. Produce an interop bundle from EVERY available binding (Rust, Python, JS, Go, PHP, JVM, .NET, Ruby).
        for b, drv in drivers.items():
            bundle_path = tmp_path / f"bundle_{b}.json"
            write_args = ["write", str(bundle_path)]
            if b == "rust":
                write_args.extend(["--producer", "rust-core"])
            proc = subprocess.run(
                [*drv.cmd_prefix, *write_args],
                cwd=drv.cwd,
                env=drv.env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding=b,
                        code=f"{b.upper()}_PARITY_WRITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )
            else:
                bundles[b] = bundle_path
                executed.append("js_browser+js_server" if b == "js" else b)

        # 2. Cross-verify EVERY produced bundle with EVERY executing runtime (up to 8x8 = 64 pairs!).
        cross_pairs = 0
        for producer, bundle_path in bundles.items():
            for verifier in bundles:
                drv = drivers[verifier]
                cross_pairs += 1
                proc = subprocess.run(
                    [*drv.cmd_prefix, "verify", str(bundle_path)],
                    cwd=drv.cwd,
                    env=drv.env,
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_exec",
                            binding=verifier,
                            code="CROSS_BINDING_VERIFY_FAILED",
                            symbol=f"{producer}->{verifier}",
                            message=f"{verifier} failed verifying {producer}'s bundle:\n{(proc.stderr or proc.stdout)[-1500:]}",
                        )
                    )

        # 3. Also run native binding test suites for PHP, JVM, .NET, and Ruby whenever available.
        if "php" in drivers:
            drv = drivers["php"]
            php_cmd = drv.cmd_prefix[:-1]
            suite = subprocess.run(
                [*php_cmd, str(repo_root / "crates" / "php" / "tests" / "run.php")],
                cwd=repo_root,
                env=drv.env,
                capture_output=True,
                text=True,
            )
            if suite.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding="php",
                        code="PHP_SUITE_FAILED",
                        message=(suite.stderr or suite.stdout)[-1500:],
                    )
                )

        if "jvm" in drivers:
            lib_dir = _ensure_cdylib(repo_root, env)
            proc = subprocess.run(
                ["mvn", "test", f"-Djna.library.path={lib_dir}"],
                cwd=repo_root / "crates" / "jvm" / "java" / "chatxdk",
                env=env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding="jvm",
                        code="JVM_SUITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )

        if "dotnet" in drivers:
            proc = subprocess.run(
                ["dotnet", "test", "-f", "net8.0"],
                cwd=repo_root / "crates" / "dotnet" / "dotnet" / "ChatXdk.Tests",
                env=drivers["dotnet"].env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding="dotnet",
                        code="DOTNET_SUITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )

        if "ruby" in drivers:
            proc = subprocess.run(
                ["bundle", "exec", "rake", "test"],
                cwd=repo_root / "crates" / "ruby",
                env=drivers["ruby"].env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding="ruby",
                        code="RUBY_SUITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )

    return findings, {
        "executed": executed,
        "skipped": skipped,
        "cross_binding_pairs_verified": cross_pairs,
    }


def write_binding_bundles(
    repo_root: Path,
    out_dir: Path,
    requested_bindings: list[str] | None = None,
) -> tuple[list[Finding], dict[str, object]]:
    """Produce one interop bundle per binding into `out_dir` (for split CI parity jobs)."""
    findings: list[Finding] = []
    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"
    wanted = [b for b in ALL_PARITY_BINDINGS if not requested_bindings or b in requested_bindings]
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    produced: list[str] = []

    with tempfile.TemporaryDirectory(prefix="chat-xdk-write-bundles-") as tmp:
        drivers, skipped, build_errors = prepare_binding_drivers(repo_root, wanted, Path(tmp), env)
        for b, err in build_errors.items():
            findings.append(
                Finding(severity=Verdict.FAIL, category="binding_exec", binding=b, code=f"{b.upper()}_PARITY_BUILD_FAILED", message=err)
            )
        if requested_bindings:
            for b, reason in skipped.items():
                findings.append(
                    Finding(severity=Verdict.FAIL, category="binding_exec", binding=b, code=f"{b.upper()}_PARITY_UNAVAILABLE", message=reason)
                )
        for b, drv in drivers.items():
            bundle_path = out_dir / f"bundle_{b}.json"
            write_args = ["write", str(bundle_path)]
            if b == "rust":
                write_args.extend(["--producer", "rust-core"])
            proc = subprocess.run([*drv.cmd_prefix, *write_args], cwd=drv.cwd, env=drv.env, capture_output=True, text=True)
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding=b,
                        code=f"{b.upper()}_PARITY_WRITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )
            else:
                produced.append(b)

    return findings, {"produced": produced, "skipped": skipped}


def verify_binding_against_bundles(
    repo_root: Path,
    binding: str,
    bundles_dir: Path,
) -> tuple[list[Finding], dict[str, object]]:
    """Verify every `bundle_*.json` in `bundles_dir` using `binding`, plus run its native suite."""
    findings: list[Finding] = []
    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    bundles_dir = bundles_dir.resolve()
    bundle_files = sorted(bundles_dir.glob("bundle_*.json"))
    if not bundle_files:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="binding_exec",
                binding=binding,
                code="NO_INTEROP_BUNDLES_FOUND",
                message=f"No bundle_*.json files found in {bundles_dir}",
            )
        )
        return findings, {"binding": binding, "verified_bundles": 0}

    verified = 0
    with tempfile.TemporaryDirectory(prefix=f"chat-xdk-verify-{binding}-") as tmp:
        drivers, skipped, build_errors = prepare_binding_drivers(repo_root, [binding], Path(tmp), env)
        if binding in build_errors:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="binding_exec",
                    binding=binding,
                    code=f"{binding.upper()}_PARITY_BUILD_FAILED",
                    message=build_errors[binding],
                )
            )
            return findings, {"binding": binding, "verified_bundles": 0}
        if binding in skipped:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="binding_exec",
                    binding=binding,
                    code=f"{binding.upper()}_PARITY_UNAVAILABLE",
                    message=skipped[binding],
                )
            )
            return findings, {"binding": binding, "verified_bundles": 0}

        drv = drivers[binding]
        for bp in bundle_files:
            producer = bp.stem.removeprefix("bundle_")
            proc = subprocess.run([*drv.cmd_prefix, "verify", str(bp)], cwd=drv.cwd, env=drv.env, capture_output=True, text=True)
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding=binding,
                        code="CROSS_BINDING_VERIFY_FAILED",
                        symbol=f"{producer}->{binding}",
                        message=f"{binding} failed verifying {producer}'s bundle:\n{(proc.stderr or proc.stdout)[-1500:]}",
                    )
                )
            else:
                verified += 1

        # Also run native test suite for PHP, JVM, .NET, Ruby.
        if binding == "php":
            php_cmd = drv.cmd_prefix[:-1]
            suite = subprocess.run([*php_cmd, str(repo_root / "crates" / "php" / "tests" / "run.php")], cwd=repo_root, env=drv.env, capture_output=True, text=True)
            if suite.returncode != 0:
                findings.append(Finding(severity=Verdict.FAIL, category="binding_exec", binding="php", code="PHP_SUITE_FAILED", message=(suite.stderr or suite.stdout)[-1500:]))
        elif binding == "jvm":
            lib_dir = _ensure_cdylib(repo_root, env)
            suite = subprocess.run(["mvn", "test", f"-Djna.library.path={lib_dir}"], cwd=repo_root / "crates" / "jvm" / "java" / "chatxdk", env=env, capture_output=True, text=True)
            if suite.returncode != 0:
                findings.append(Finding(severity=Verdict.FAIL, category="binding_exec", binding="jvm", code="JVM_SUITE_FAILED", message=(suite.stderr or suite.stdout)[-1500:]))
        elif binding == "dotnet":
            suite = subprocess.run(["dotnet", "test", "-f", "net8.0"], cwd=repo_root / "crates" / "dotnet" / "dotnet" / "ChatXdk.Tests", env=drv.env, capture_output=True, text=True)
            if suite.returncode != 0:
                findings.append(Finding(severity=Verdict.FAIL, category="binding_exec", binding="dotnet", code="DOTNET_SUITE_FAILED", message=(suite.stderr or suite.stdout)[-1500:]))
        elif binding == "ruby":
            suite = subprocess.run(["bundle", "exec", "rake", "test"], cwd=repo_root / "crates" / "ruby", env=drv.env, capture_output=True, text=True)
            if suite.returncode != 0:
                findings.append(Finding(severity=Verdict.FAIL, category="binding_exec", binding="ruby", code="RUBY_SUITE_FAILED", message=(suite.stderr or suite.stdout)[-1500:]))

    return findings, {"binding": binding, "verified_bundles": verified, "total_bundles": len(bundle_files)}
