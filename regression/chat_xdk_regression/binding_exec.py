"""Execute real binding parity drivers and cross-verify bundles across runtimes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .models import Finding, Verdict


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
    return proc.returncode == 0 and server_wasm.exists()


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


def run_binding_parity_execution(
    repo_root: Path,
    requested_bindings: list[str] | None = None,
) -> tuple[list[Finding], dict[str, object]]:
    """Run real binding parity drivers & cross-verify bundles across every available runtime."""
    findings: list[Finding] = []
    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    wanted = set(requested_bindings) if requested_bindings else {"rust", "python", "js", "go", "jvm", "dotnet", "ruby", "php"}
    executed: list[str] = []
    skipped: dict[str, str] = {}
    bundles: dict[str, Path] = {}
    php_cmd = _find_php_with_ffi() if "php" in wanted else None
    php_lib_dir: Path | None = None

    with tempfile.TemporaryDirectory(prefix="chat-xdk-bindings-") as tmp:
        tmp_path = Path(tmp)

        # 1. Rust core parity + interop bundle
        if "rust" in wanted:
            rust_manifest = repo_root / "regression" / "rust-suite" / "Cargo.toml"
            rust_bundle = tmp_path / "bundle_rust.json"
            proc = subprocess.run(
                [
                    "cargo",
                    "run",
                    "--manifest-path",
                    str(rust_manifest),
                    "--bin",
                    "interop_tool",
                    "--",
                    "write",
                    str(rust_bundle),
                    "--producer",
                    "rust-core",
                ],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_exec",
                        binding="rust",
                        code="RUST_PARITY_WRITE_FAILED",
                        message=(proc.stderr or proc.stdout)[-1500:],
                    )
                )
            else:
                executed.append("rust")
                bundles["rust"] = rust_bundle

        # 2. Python binding
        py_exe = _find_python310_plus() if "python" in wanted else None
        if "python" in wanted:
            if not py_exe:
                skipped["python"] = "Python >=3.10 not found on PATH"
            elif not _ensure_python_extension(repo_root, py_exe, env):
                skipped["python"] = "Could not build chat-xdk-python extension"
            else:
                py_env = env.copy()
                py_env["PYTHONPATH"] = str(repo_root / "crates" / "pyo3" / "python")
                py_bundle = tmp_path / "bundle_python.json"
                proc = subprocess.run(
                    [py_exe, str(repo_root / "regression" / "bindings" / "python_parity.py"), "write", str(py_bundle)],
                    cwd=repo_root,
                    env=py_env,
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_exec",
                            binding="python",
                            code="PYTHON_PARITY_WRITE_FAILED",
                            message=(proc.stderr or proc.stdout)[-1500:],
                        )
                    )
                else:
                    executed.append("python")
                    bundles["python"] = py_bundle

        # 3. JS/WASM (browser + Node server)
        if "js" in wanted:
            if not shutil.which("node"):
                skipped["js"] = "node not found on PATH"
            elif not _ensure_wasm_pkg(repo_root, env):
                skipped["js"] = "wasm pkg not built and wasm-pack not installed (runs in CI)"
            else:
                js_bundle = tmp_path / "bundle_js.json"
                proc = subprocess.run(
                    ["node", str(repo_root / "regression" / "bindings" / "node_parity.mjs"), "write", str(js_bundle)],
                    cwd=repo_root,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_exec",
                            binding="js",
                            code="JS_PARITY_WRITE_FAILED",
                            message=(proc.stderr or proc.stdout)[-1500:],
                        )
                    )
                else:
                    executed.append("js_browser+js_server")
                    bundles["js"] = js_bundle

        # 4. Go binding
        if "go" in wanted:
            if not shutil.which("go"):
                skipped["go"] = "go not found on PATH"
            elif not _ensure_go_prebuilt(repo_root, env):
                skipped["go"] = "Could not build Go static archive"
            else:
                go_bundle = tmp_path / "bundle_go.json"
                go_env = env.copy()
                go_env["CGO_ENABLED"] = "1"
                proc = subprocess.run(
                    [
                        "go",
                        "run",
                        str(repo_root / "regression" / "bindings" / "go_parity" / "main.go"),
                        "write",
                        str(go_bundle),
                    ],
                    cwd=repo_root / "go" / "chatxdk",
                    env=go_env,
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_exec",
                            binding="go",
                            code="GO_PARITY_WRITE_FAILED",
                            message=(proc.stderr or proc.stdout)[-1500:],
                        )
                    )
                else:
                    executed.append("go")
                    bundles["go"] = go_bundle

        # 5. PHP binding (ext-ffi)
        if "php" in wanted:
            if not (repo_root / "crates" / "php" / "src" / "Chat.php").is_file():
                skipped["php"] = "crates/php not present in this checkout"
            elif not php_cmd:
                skipped["php"] = "PHP >=8.1 with ext-ffi not available (runs in CI)"
            else:
                php_lib_dir = _ensure_cdylib(repo_root, env)
                if not php_lib_dir:
                    skipped["php"] = "Could not build chat_xdk_ffi shared library"
                else:
                    php_env = env.copy()
                    php_env["CHAT_XDK_LIB_PATH"] = str(php_lib_dir)
                    php_bundle = tmp_path / "bundle_php.json"
                    proc = subprocess.run(
                        [*php_cmd, str(repo_root / "regression" / "bindings" / "php_parity.php"), "write", str(php_bundle)],
                        cwd=repo_root,
                        env=php_env,
                        capture_output=True,
                        text=True,
                    )
                    if proc.returncode != 0:
                        findings.append(
                            Finding(
                                severity=Verdict.FAIL,
                                category="binding_exec",
                                binding="php",
                                code="PHP_PARITY_WRITE_FAILED",
                                message=(proc.stderr or proc.stdout)[-1500:],
                            )
                        )
                    else:
                        suite = subprocess.run(
                            [*php_cmd, str(repo_root / "crates" / "php" / "tests" / "run.php")],
                            cwd=repo_root,
                            env=php_env,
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
                        else:
                            executed.append("php")
                            bundles["php"] = php_bundle

        # Cross-verify every produced bundle with every other executing runtime!
        cross_pairs = 0
        for producer, bundle_path in bundles.items():
            for verifier in bundles:
                cross_pairs += 1
                if verifier == "rust":
                    cmd = [
                        "cargo",
                        "run",
                        "--manifest-path",
                        str(repo_root / "regression" / "rust-suite" / "Cargo.toml"),
                        "--bin",
                        "interop_tool",
                        "--",
                        "verify",
                        str(bundle_path),
                    ]
                    cwd = repo_root
                    run_env = env
                elif verifier == "python" and py_exe:
                    cmd = [py_exe, str(repo_root / "regression" / "bindings" / "python_parity.py"), "verify", str(bundle_path)]
                    cwd = repo_root
                    run_env = env.copy()
                    run_env["PYTHONPATH"] = str(repo_root / "crates" / "pyo3" / "python")
                elif verifier == "js":
                    cmd = ["node", str(repo_root / "regression" / "bindings" / "node_parity.mjs"), "verify", str(bundle_path)]
                    cwd = repo_root
                    run_env = env
                elif verifier == "go":
                    cmd = [
                        "go",
                        "run",
                        str(repo_root / "regression" / "bindings" / "go_parity" / "main.go"),
                        "verify",
                        str(bundle_path),
                    ]
                    cwd = repo_root / "go" / "chatxdk"
                    run_env = env.copy()
                    run_env["CGO_ENABLED"] = "1"
                elif verifier == "php" and php_cmd and php_lib_dir:
                    cmd = [
                        *php_cmd,
                        str(repo_root / "regression" / "bindings" / "php_parity.php"),
                        "verify",
                        str(bundle_path),
                    ]
                    cwd = repo_root
                    run_env = env.copy()
                    run_env["CHAT_XDK_LIB_PATH"] = str(php_lib_dir)
                else:
                    continue

                proc = subprocess.run(cmd, cwd=cwd, env=run_env, capture_output=True, text=True)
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

        # 5. JVM, .NET, Ruby native suites (run whenever their toolchains exist, e.g. in CI)
        if "jvm" in wanted:
            if shutil.which("mvn") and shutil.which("java"):
                lib_dir = _ensure_cdylib(repo_root, env)
                if lib_dir:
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
                    else:
                        executed.append("jvm")
            else:
                skipped["jvm"] = "mvn/java not installed locally (runs in CI)"

        if "dotnet" in wanted:
            if shutil.which("dotnet"):
                lib_dir = _ensure_cdylib(repo_root, env)
                if lib_dir:
                    dn_env = env.copy()
                    dn_env["LD_LIBRARY_PATH"] = str(lib_dir)
                    proc = subprocess.run(
                        ["dotnet", "test", "-f", "net8.0"],
                        cwd=repo_root / "crates" / "dotnet" / "dotnet" / "ChatXdk.Tests",
                        env=dn_env,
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
                    else:
                        executed.append("dotnet")
            else:
                skipped["dotnet"] = "dotnet not installed locally (runs in CI)"

        if "ruby" in wanted:
            if shutil.which("ruby") and shutil.which("bundle"):
                lib_dir = _ensure_cdylib(repo_root, env)
                if lib_dir:
                    rb_env = env.copy()
                    rb_env["CHAT_XDK_LIB_PATH"] = str(lib_dir)
                    proc = subprocess.run(
                        ["bundle", "exec", "rake", "test"],
                        cwd=repo_root / "crates" / "ruby",
                        env=rb_env,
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
                    else:
                        executed.append("ruby")
            else:
                skipped["ruby"] = "ruby/bundle not installed locally (runs in CI)"

    return findings, {
        "executed": executed,
        "skipped": skipped,
        "cross_binding_pairs_verified": cross_pairs,
    }
