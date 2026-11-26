//! Application-layer `v2` envelope encryption (`master_key` keyring & AWS KMS) + JSONB helpers.

pub mod envelope;
pub mod json_secrets;

pub use envelope::{ENVELOPE_VERSION_V2, EnvelopeCipher, SealedEnvelope};
pub use json_secrets::{
    JSON_SECRET_PREFIX, decrypt_json_secret, decrypt_notify_channels_secrets,
    decrypt_settings_secrets, encrypt_json_secret, encrypt_notify_channels_secrets,
    encrypt_settings_secrets, is_encrypted_json_secret,
};
