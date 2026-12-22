//! The Python values the calls return.

use super::*;

fn participant_keys_to_pylist<'py>(
    py: Python<'py>,
    keys: &[chat_xdk_core::ConversationParticipantKey],
) -> PyResult<Bound<'py, pyo3::types::PyList>> {
    let list = pyo3::types::PyList::empty(py);
    for item in keys {
        let dict = pyo3::types::PyDict::new(py);
        dict.set_item("user_id", &item.user_id)?;
        dict.set_item(
            "encrypted_conversation_key",
            &item.encrypted_conversation_key,
        )?;
        dict.set_item("public_key_version", &item.public_key_version)?;
        list.append(dict)?;
    }
    Ok(list)
}

fn json_value_to_py(py: Python<'_>, val: &serde_json::Value) -> PyResult<Py<PyAny>> {
    let json_str = serde_json::to_string(val).map_err(internal_err)?;
    Ok(py
        .import("json")?
        .call_method1("loads", (json_str,))?
        .unbind())
}

/// Build the Python dict for a prepared key change.
pub(crate) fn prepared_change_to_pydict(
    py: Python<'_>,
    result: &chat_xdk_core::PreparedConversationChange,
) -> PyResult<Py<PyAny>> {
    let outer = pyo3::types::PyDict::new(py);
    outer.set_item("conversation_id", &result.conversation_id)?;
    if let Some(ckey) = &result.conversation_key {
        outer.set_item(
            "conversation_key",
            ckey.encoded().to_vec().into_pyobject(py)?,
        )?;
    }
    outer.set_item("conversation_key_version", &result.conversation_key_version)?;

    let participant_keys = participant_keys_to_pylist(py, &result.conversation_participant_keys)?;
    outer.set_item("conversation_participant_keys", participant_keys)?;

    if !result.connected_app_conversation_keys.is_empty() {
        let app_keys = participant_keys_to_pylist(py, &result.connected_app_conversation_keys)?;
        outer.set_item("connected_app_conversation_keys", app_keys)?;
    }

    outer.set_item(
        "action_signatures",
        action_signatures_to_pylist(py, &result.action_signatures)?,
    )?;
    if let Some(encrypted_title) = &result.encrypted_title {
        outer.set_item("encrypted_title", encrypted_title)?;
    }
    if let Some(encrypted_description) = &result.encrypted_description {
        outer.set_item("encrypted_description", encrypted_description)?;
    }
    outer.set_item("rest_conversation_id", &result.rest_conversation_id)?;
    outer.set_item("request_body", json_value_to_py(py, &result.request_body)?)?;
    if !result.skipped_connected_apps.is_empty() {
        let skipped = pyo3::types::PyList::empty(py);
        for item in &result.skipped_connected_apps {
            let d = pyo3::types::PyDict::new(py);
            d.set_item("client_app_id", &item.client_app_id)?;
            d.set_item("reason", &item.reason)?;
            skipped.append(d)?;
        }
        outer.set_item("skipped_connected_apps", skipped)?;
    }

    Ok(outer.into())
}

/// Build the Python dict for a prepared title or description change.
pub(crate) fn prepared_metadata_change_to_pydict(
    py: Python<'_>,
    prepared: &chat_xdk_core::PreparedGroupMetadataChange,
) -> PyResult<Py<PyAny>> {
    let outer = pyo3::types::PyDict::new(py);
    outer.set_item("encrypted_value", &prepared.encrypted_value)?;
    outer.set_item(
        "conversation_key_version",
        &prepared.conversation_key_version,
    )?;
    outer.set_item(
        "action_signatures",
        action_signatures_to_pylist(py, &prepared.action_signatures)?,
    )?;
    outer.set_item("rest_conversation_id", &prepared.rest_conversation_id)?;
    outer.set_item(
        "request_body",
        json_value_to_py(py, &prepared.request_body)?,
    )?;
    Ok(outer.into())
}

/// Build the Python dict for a prepared delete or read receipt.
pub(crate) fn prepared_action_to_pydict(
    py: Python<'_>,
    prepared: &chat_xdk_core::PreparedAction,
) -> PyResult<Py<PyAny>> {
    let outer = pyo3::types::PyDict::new(py);
    outer.set_item(
        "action_signatures",
        action_signatures_to_pylist(py, &prepared.action_signatures)?,
    )?;
    outer.set_item("rest_conversation_id", &prepared.rest_conversation_id)?;
    outer.set_item(
        "request_body",
        json_value_to_py(py, &prepared.request_body)?,
    )?;
    Ok(outer.into())
}

pub(crate) fn action_signatures_to_pylist<'py>(
    py: Python<'py>,
    signatures: &[chat_xdk_core::signatures::ActionSignature],
) -> PyResult<Bound<'py, pyo3::types::PyList>> {
    let list = pyo3::types::PyList::empty(py);
    for sig in signatures {
        list.append(action_signature_to_pydict(py, sig)?)?;
    }
    Ok(list)
}

/// Build the Python dict for a signed action, the signature nested under
/// ``message_event_signature`` as requests carry it.
pub(crate) fn action_signature_to_pydict<'py>(
    py: Python<'py>,
    sig: &chat_xdk_core::signatures::ActionSignature,
) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    let dict = pyo3::types::PyDict::new(py);
    dict.set_item("message_id", &sig.message_id)?;
    dict.set_item(
        "encoded_message_event_detail",
        &sig.encoded_message_event_detail,
    )?;
    let signed = &sig.message_event_signature;
    let message_event_signature = pyo3::types::PyDict::new(py);
    if !signed.signature.is_empty() {
        message_event_signature.set_item("signature", &signed.signature)?;
    }
    if !signed.signature_version.is_empty() {
        message_event_signature.set_item("signature_version", &signed.signature_version)?;
    }
    if !signed.public_key_version.is_empty() {
        message_event_signature.set_item("public_key_version", &signed.public_key_version)?;
    }
    if !signed.signing_public_key.is_empty() {
        message_event_signature.set_item("signing_public_key", &signed.signing_public_key)?;
    }
    if let Some(app_sig) = &signed.third_party_app_signature {
        let app_dict = pyo3::types::PyDict::new(py);
        app_dict.set_item("signature", &app_sig.signature)?;
        app_dict.set_item("public_key_version", &app_sig.public_key_version)?;
        app_dict.set_item("signature_version", &app_sig.signature_version)?;
        if let Some(app_id) = &app_sig.client_application_id {
            app_dict.set_item("client_application_id", app_id)?;
        }
        if let Some(owner_id) = &app_sig.owner_user_id {
            app_dict.set_item("owner_user_id", owner_id)?;
        }
        message_event_signature.set_item("third_party_app_signature", app_dict)?;
    }
    dict.set_item("message_event_signature", message_event_signature)?;
    Ok(dict)
}

/// Convert the core SendPayload to the Python SendPayload with matching shape.
pub(crate) fn to_py_send_payload(payload: chat_xdk_core::SendPayload) -> PyResult<SendPayload> {
    let request_body_json = serde_json::to_string(&payload.request_body).map_err(internal_err)?;
    Ok(SendPayload {
        message_id: payload.message_id,
        event_b64: payload.event_b64,
        encoded_message_create_event: payload.encoded_message_create_event,
        signature: payload.signature,
        encoded_message_event_signature: payload.encoded_message_event_signature,
        signature_info: SignatureInfo {
            public_key_version: payload.signature_info.public_key_version,
            signature_version: payload.signature_info.signature_version,
        },
        conversation_key_version: payload.conversation_key_version,
        should_notify: payload.should_notify,
        xdk_version: payload.xdk_version,
        rest_conversation_id: payload.rest_conversation_id,
        request_body_json,
    })
}

/// Public keys returned by setup/get_public_keys.
#[pyclass(skip_from_py_object)]
#[derive(Clone)]
pub struct PublicKeys {
    /// Base64-encoded identity public key (P-256, for ECDH).
    #[pyo3(get)]
    pub identity: String,
    /// Base64-encoded signing public key (P-256, for ECDSA).
    #[pyo3(get)]
    pub signing: String,
}

/// Public key registration payload returned by generate_keypairs().
#[pyclass(skip_from_py_object)]
#[derive(Clone)]
pub struct PublicKeyRegistrationPayload {
    #[pyo3(get)]
    pub public_key: PublicKeyRegistration,
}

/// Public key registration fields expected by the X API.
#[pyclass(skip_from_py_object)]
#[derive(Clone)]
pub struct PublicKeyRegistration {
    #[pyo3(get)]
    pub identity_public_key_signature: String,
    #[pyo3(get)]
    pub public_key: String,
    #[pyo3(get)]
    pub public_key_fingerprint: Option<String>,
    #[pyo3(get)]
    pub registration_method: String,
    #[pyo3(get)]
    pub signing_public_key: String,
    #[pyo3(get)]
    pub signing_public_key_signature: Option<String>,
}

/// Signature metadata for a sent message.
#[pyclass(skip_from_py_object)]
#[derive(Clone)]
pub struct SignatureInfo {
    /// Version of the signing key used.
    #[pyo3(get)]
    pub public_key_version: String,
    /// Signature protocol version (e.g. "7").
    #[pyo3(get)]
    pub signature_version: String,
}

/// Encrypted message payload ready to send to the X API.
#[pyclass(skip_from_py_object)]
#[derive(Clone)]
pub struct SendPayload {
    /// Message id (UUID) the SDK generated and embedded in the signed event.
    /// Send it as the message's ``message_id``, keep it to dedup and to
    /// anchor replies, and reuse the same encrypted payload on retries so an
    /// id is never minted twice.
    #[pyo3(get)]
    pub message_id: String,
    /// The outgoing message as a base64 event: what recipients receive,
    /// without the fields the server assigns. Pass it to ``encrypt_file`` or
    /// ``file_encryptor`` to encrypt the message's files, or to
    /// ``decrypt_event`` to read the message back.
    #[pyo3(get)]
    pub event_b64: String,
    /// Base64-encoded Thrift ``MessageCreateEvent`` carrying the encrypted
    /// contents: the send request's ``encoded_message_create_event``.
    #[pyo3(get)]
    pub encoded_message_create_event: String,
    /// Base64-encoded signature.
    #[pyo3(get)]
    pub signature: String,
    /// Base64-encoded Thrift ``MessageEventSignature``: the send request's
    /// ``encoded_message_event_signature``.
    #[pyo3(get)]
    pub encoded_message_event_signature: String,
    /// Signature metadata (public_key_version + signature_version).
    #[pyo3(get)]
    pub signature_info: SignatureInfo,
    /// Conversation key version used.
    #[pyo3(get)]
    pub conversation_key_version: String,
    /// Whether to send push notification.
    #[pyo3(get)]
    pub should_notify: bool,
    /// Version of the Chat XDK that built this payload.
    #[pyo3(get)]
    pub xdk_version: String,
    /// Conversation ID in dash form (`A-B` for a 1:1, or `g…` for a group)
    /// for the X API request URL.
    #[pyo3(get)]
    pub rest_conversation_id: String,
    request_body_json: String,
}

#[pymethods]
impl SendPayload {
    /// Ready-to-POST snake_case JSON request body dict.
    #[getter]
    pub fn request_body(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Ok(py
            .import("json")?
            .call_method1("loads", (&self.request_body_json,))?
            .unbind())
    }
}

/// Build the Python dict for `SendRecovery`.
pub(crate) fn send_recovery_to_pydict(
    py: Python<'_>,
    recovery: chat_xdk_core::SendRecovery,
) -> PyResult<Py<PyAny>> {
    let outer = pyo3::types::PyDict::new(py);
    let action = match recovery.action {
        chat_xdk_core::SendRecoveryAction::Reencrypt => "reencrypt",
        chat_xdk_core::SendRecoveryAction::RotateKey => "rotate_key",
        _ => "unknown",
    };
    outer.set_item("action", action)?;
    outer.set_item(
        "conversation_key_version",
        &recovery.conversation_key_version,
    )?;
    if let Some(kc) = recovery.key_change {
        outer.set_item("key_change", prepared_change_to_pydict(py, &kc)?)?;
    }
    Ok(outer.into())
}
