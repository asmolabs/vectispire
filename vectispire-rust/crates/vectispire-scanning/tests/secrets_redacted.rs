//! Every secret-bearing type minted by `vectispire-crypto`, formatted with `{:?}`: the secret plaintext never
//! appears and `<redacted>` marks where it stood.

#![allow(clippy::expect_used)]

use std::fmt::Debug;
use vectispire_crypto::oidc::AuthorizationSecrets;
use vectispire_crypto::{API_KEY_PREFIX_LENGTH, issue_api_key, issue_session_token};
use vectispire_kernel::secret::assert_redacted;

fn assert_marked_redacted(value: &impl Debug, secret: &str) {
    assert_redacted(value, secret);
    let printed = format!("{value:?}");
    assert!(
        printed.contains("<redacted>"),
        "expected `<redacted>` marker in Debug output of {}: {printed}",
        std::any::type_name_of_val(value)
    );
}

#[test]
fn crypto_issued_secrets_never_print_their_plaintext() {
    let oidc = AuthorizationSecrets::generate().expect("random");
    for exposed in [
        oidc.state.expose(),
        oidc.nonce.expose(),
        oidc.code_verifier.expose(),
    ] {
        assert_marked_redacted(&oidc, exposed);
    }

    let session = issue_session_token().expect("random");
    assert_marked_redacted(&session, session.token.expose());

    let api_key = issue_api_key().expect("random");
    assert_marked_redacted(&api_key, api_key.key.expose());
    assert_marked_redacted(&api_key, &api_key.key.expose()[API_KEY_PREFIX_LENGTH..]);
}
