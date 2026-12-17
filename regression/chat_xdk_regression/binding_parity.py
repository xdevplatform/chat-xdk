"""Cross-binding parity, symmetry, and public naming checks."""

from __future__ import annotations

import re
from typing import Any

from .models import Finding, Verdict

# Core Chat operations expected in every shipped binding (canonical snake_case).
CORE_OPERATIONS = (
    "set_reject_unverified",
    "set_identity",
    "set_cache_keys",
    "set_signing_keys",
    "add_signing_keys",
    "add_public_keys",
    "missing_public_keys",
    "add_conversation_keys",
    "recover_send",
    "lock",
    "is_unlocked",
    "has_identity_key",
    "generate_keypairs",
    "get_public_keys",
    "get_public_key_fingerprint",
    "verify_key_binding",
    "matches_registered_key",
    "decrypt_conversation_key",
    "prepare_conversation_key_change",
    "prepare_group_create",
    "prepare_group_members_change",
    "prepare_group_members_remove",
    "prepare_group_leave",
    "prepare_group_title_change",
    "prepare_group_avatar_change",
    "prepare_group_description_change",
    "prepare_group_admins_add",
    "prepare_group_admins_remove",
    "prepare_group_invite_enable",
    "prepare_group_invite_disable",
    "prepare_group_join_request",
    "prepare_group_join_reject",
    "prepare_message_ttl_change",
    "prepare_message_ttl_remove",
    "prepare_conversation_mute",
    "prepare_screen_capture",
    "prepare_conversation_archive",
    "prepare_message_delete",
    "prepare_mark_conversation_read",
    "extract_conversation_keys",
    "decrypt_events",
    "decrypt_event",
    "encrypt_message",
    "encrypt_forward",
    "encrypt_reply",
    "encrypt_add_reaction",
    "encrypt_remove_reaction",
    "encrypt_edit",
    "encrypt_file",
    "file_encryptor",
    "decrypt_file",
    "file_decryptor",
    "encrypt_file_with_key",
    "decrypt_file_with_key",
    "decrypt",
    "sign",
    "verify",
)

# Operations intentionally present on server/native bindings but absent on JS browser.
KEY_EXPORT_OPERATIONS = ("import_keys", "export_keys")

# Terms that leak wire/transport internals and must never appear in public symbol names.
INTERNAL_LEAK_TOKENS = (
    "thrift",
    "graphql",
    "http_client",
    "rest_client",
    "wire_proto",
)


def _to_snake(name: str) -> str:
    name = name.rstrip("?")
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def _normalized_chat_methods(binding_name: str, surface: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for full_name in surface.get("methods", {}):
        cls, _, method = full_name.partition(".")
        if cls not in ("ChatCore", "Chat", "ChatCrypto", "ChatWithJuicebox", "ServerChat"):
            continue
        sn = _to_snake(method)
        # Ruby uses `unlocked?` instead of `is_unlocked`
        if binding_name == "ruby" and sn == "unlocked":
            sn = "is_unlocked"
        # Strip JS/dotnet `*Async` suffix so async variants also register under the core op
        if sn.endswith("_async"):
            out.add(sn[:-6])
        out.add(sn)
    # C ABI exposes `chat_xdk_<op>` as flat functions
    if binding_name == "c_abi":
        for fn_name in surface.get("functions", {}):
            if fn_name.startswith("chat_xdk_"):
                out.add(fn_name[len("chat_xdk_") :])
    # .NET exposes IsUnlocked / HasIdentityKey as properties on Chat rather than methods
    if binding_name == "dotnet":
        for prop_name in surface.get("types", {}).get("Chat", {}).get("fields", {}):
            out.add(_to_snake(prop_name))
    return out


def check_binding_parity(snapshot: dict[str, Any]) -> list[Finding]:
    """Verify every binding present in `snapshot` exposes Rust core's public operations symmetrically."""
    findings: list[Finding] = []
    bindings = snapshot.get("bindings", {})

    rust_ops = _normalized_chat_methods("rust", bindings.get("rust", {}))
    # Derive expected core operations dynamically from Rust core so parity works on any git tag
    # and automatically catches any new ChatCore operation omitted from any binding.
    rust_only_helpers = {
        "new",
        "client_app_id",
        "feature_switches_url",
        "set_feature_switches",
        "missing_public_keys_among",
        "missing_public_keys_for",
        "missing_public_keys_for_send",
        "set_resolve_public_keys",
        "set_resolve_conversation_keys",
    }
    expected_ops = sorted(
        op
        for op in rust_ops
        if op not in rust_only_helpers
        and op not in KEY_EXPORT_OPERATIONS
        and not op.endswith("_with_version")
    )

    for bname, surface in bindings.items():
        if not (surface.get("methods") or surface.get("functions") or surface.get("types")):
            continue

        present = _normalized_chat_methods(bname, surface)

        if bname == "c_abi":
            for op in expected_ops:
                if op in ("missing_public_keys", "file_encryptor", "file_decryptor"):
                    continue
                if op not in present:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_parity",
                            binding="c_abi",
                            code="MISSING_C_ABI_SYMBOL",
                            symbol=f"chat_xdk_{op}",
                            message=f"C ABI is missing core operation 'chat_xdk_{op}'",
                        )
                    )
            continue

        for op in expected_ops:
            if bname == "dotnet" and op in ("is_unlocked", "has_identity_key"):
                continue
            if op not in present:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="binding_parity",
                        binding=bname,
                        code="MISSING_BINDING_METHOD",
                        symbol=op,
                        message=f"Binding '{bname}' is missing core operation '{op}'",
                    )
                )

        # Key export/import symmetry: present everywhere except js_browser
        if bname == "js_browser":
            for op in KEY_EXPORT_OPERATIONS:
                if op in present:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_parity",
                            binding=bname,
                            code="BROWSER_KEY_EXPORT_FORBIDDEN",
                            symbol=op,
                            message=f"Browser binding must never expose '{op}'",
                        )
                    )
        else:
            for op in KEY_EXPORT_OPERATIONS:
                if op in rust_ops and op not in present:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_parity",
                            binding=bname,
                            code="MISSING_KEY_EXPORT_METHOD",
                            symbol=op,
                            message=f"Binding '{bname}' is missing '{op}'",
                        )
                    )

    # Public naming hygiene: no internal transport/backend names in public API symbols
    for bname, surface in bindings.items():
        all_syms = (
            list(surface.get("methods", {}).keys())
            + list(surface.get("functions", {}).keys())
            + list(surface.get("types", {}).keys())
            + list(surface.get("enums", {}).keys())
        )
        for sym in all_syms:
            sn = _to_snake(sym.split(".")[-1])
            for leak in INTERNAL_LEAK_TOKENS:
                if leak in sn:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="binding_parity",
                            binding=bname,
                            code="INTERNAL_NAME_LEAK",
                            symbol=sym,
                            message=f"Public symbol '{sym}' in '{bname}' leaks internal term '{leak}'",
                        )
                    )

    return findings
