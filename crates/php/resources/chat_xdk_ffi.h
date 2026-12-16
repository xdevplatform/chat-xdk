typedef struct ChatHandle ChatHandle;
typedef struct FileDecryptorHandle FileDecryptorHandle;
typedef struct FileEncryptorHandle FileEncryptorHandle;

typedef struct FfiResult {
  char *data;
  char *error;
} FfiResult;

uint32_t chat_xdk_abi_version(void);

struct FfiResult chat_xdk_bytes_to_base64(const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_encrypted_file_size(uint64_t plaintext_size);
struct FfiResult chat_xdk_base64_to_bytes(const char *b64);
struct FfiResult chat_xdk_bytes_to_hex(const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_hex_to_bytes(const char *hex);
struct FfiResult chat_xdk_detect_mime_type(const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_detect_image_dimensions(const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_extract_entities(const char *text);

struct FfiResult chat_xdk_new(const char *juicebox_config_json, struct ChatHandle **out_chat);
struct FfiResult chat_xdk_update_config(const struct ChatHandle *handle, const char *config_json);
struct FfiResult chat_xdk_setup(const struct ChatHandle *handle, const uint8_t *pin, uintptr_t pin_len);
struct FfiResult chat_xdk_unlock(const struct ChatHandle *handle, const uint8_t *pin, uintptr_t pin_len);
struct FfiResult chat_xdk_delete(const struct ChatHandle *handle);
struct FfiResult chat_xdk_change_pin(const struct ChatHandle *handle, const uint8_t *old_pin, uintptr_t old_pin_len, const uint8_t *new_pin, uintptr_t new_pin_len);
void chat_xdk_free(struct ChatHandle *handle);
void chat_xdk_free_string(char *s);

struct FfiResult chat_xdk_is_unlocked(const struct ChatHandle *handle);
struct FfiResult chat_xdk_has_identity_key(const struct ChatHandle *handle);
struct FfiResult chat_xdk_set_reject_unverified(const struct ChatHandle *handle, int32_t reject);
struct FfiResult chat_xdk_set_identity(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_set_cache_keys(const struct ChatHandle *handle, int32_t enabled);

struct FfiResult chat_xdk_feature_switches_url(const struct ChatHandle *handle);
struct FfiResult chat_xdk_set_feature_switches(const struct ChatHandle *handle, int32_t status, const uint8_t *body, uintptr_t body_len);
struct FfiResult chat_xdk_internal_feature_start(const struct ChatHandle *handle);
struct FfiResult chat_xdk_internal_feature_complete(uint64_t id, int32_t status, const uint8_t *body, uintptr_t body_len);
struct FfiResult chat_xdk_internal_feature_configure(const struct ChatHandle *handle, const char *endpoint, uint64_t timeout_ms, uint64_t refresh_ms);
struct FfiResult chat_xdk_internal_feature_set_default_endpoint(const char *endpoint);

struct FfiResult chat_xdk_set_signing_keys(const struct ChatHandle *handle, const char *signing_keys_json);
struct FfiResult chat_xdk_add_signing_keys(const struct ChatHandle *handle, const char *signing_keys_json);
struct FfiResult chat_xdk_add_public_keys(const struct ChatHandle *handle, const char *records_json);
struct FfiResult chat_xdk_missing_public_keys(const struct ChatHandle *handle, const char *missing_signing_keys_json);
struct FfiResult chat_xdk_missing_public_keys_for(const struct ChatHandle *handle, const char *call, const char *params_json);
struct FfiResult chat_xdk_add_conversation_keys(const struct ChatHandle *handle, const char *records_json);
struct FfiResult chat_xdk_conversation_key_fetch_plan(const struct ChatHandle *handle, const char *request_json);
struct FfiResult chat_xdk_recover_send(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_lock(const struct ChatHandle *handle);

struct FfiResult chat_xdk_generate_keypairs(const struct ChatHandle *handle);
struct FfiResult chat_xdk_get_public_keys(const struct ChatHandle *handle);
struct FfiResult chat_xdk_get_public_key_fingerprint(const struct ChatHandle *handle);
struct FfiResult chat_xdk_export_keys(const struct ChatHandle *handle);
struct FfiResult chat_xdk_import_keys(const struct ChatHandle *handle, const uint8_t *keys, uintptr_t keys_len, const char *params_json);

struct FfiResult chat_xdk_decrypt_conversation_key(const struct ChatHandle *handle, const char *encrypted_key_b64);
struct FfiResult chat_xdk_decrypt(const struct ChatHandle *handle, const char *ciphertext_b64, const char *conversation_key_b64);

struct FfiResult chat_xdk_encrypt_message(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_forward(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_reply(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_add_reaction(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_remove_reaction(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_edit(const struct ChatHandle *handle, const char *params_json);

struct FfiResult chat_xdk_extract_conversation_keys(const struct ChatHandle *handle, const char *events_json);
struct FfiResult chat_xdk_decrypt_events(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_decrypt_event(const struct ChatHandle *handle, const char *params_json);

struct FfiResult chat_xdk_encrypt_file(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_decrypt_file(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_encrypt_file_with_key(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_decrypt_file_with_key(const struct ChatHandle *handle, const char *params_json);

struct FfiResult chat_xdk_file_encryptor_new(const struct ChatHandle *handle, const char *params_json, struct FileEncryptorHandle **out_encryptor);
struct FfiResult chat_xdk_file_encryptor_push(struct FileEncryptorHandle *handle, const char *plaintext_b64);
struct FfiResult chat_xdk_file_encryptor_finish(struct FileEncryptorHandle *handle);
void chat_xdk_file_encryptor_free(struct FileEncryptorHandle *handle);

struct FfiResult chat_xdk_file_decryptor_new(const struct ChatHandle *handle, const char *params_json, struct FileDecryptorHandle **out_decryptor);
struct FfiResult chat_xdk_file_decryptor_push(struct FileDecryptorHandle *handle, const char *ciphertext_b64);
struct FfiResult chat_xdk_file_decryptor_finish(struct FileDecryptorHandle *handle);
void chat_xdk_file_decryptor_free(struct FileDecryptorHandle *handle);

struct FfiResult chat_xdk_prepare_conversation_key_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_members_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_create(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_message_delete(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_members_remove(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_leave(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_title_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_avatar_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_description_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_admins_add(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_admins_remove(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_invite_enable(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_invite_disable(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_join_request(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_group_join_reject(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_message_ttl_change(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_message_ttl_remove(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_conversation_mute(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_screen_capture(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_conversation_archive(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_conversation_delete(const struct ChatHandle *handle, const char *params_json);
struct FfiResult chat_xdk_prepare_mark_conversation_read(const struct ChatHandle *handle, const char *params_json);

struct FfiResult chat_xdk_sign(const struct ChatHandle *handle, const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_verify(const struct ChatHandle *handle, const char *public_key_b64, const char *signature_b64, const uint8_t *data, uintptr_t data_len);
struct FfiResult chat_xdk_verify_key_binding(const struct ChatHandle *handle, const char *identity_public_key_b64, const char *signing_public_key_b64, const char *identity_public_key_signature_b64);
struct FfiResult chat_xdk_matches_registered_key(const struct ChatHandle *handle, const char *public_key_b64);
