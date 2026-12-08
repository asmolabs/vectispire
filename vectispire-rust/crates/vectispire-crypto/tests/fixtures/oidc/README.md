# Throwaway RSA keys for single sign-on tests

Generated for the tests with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`, they sign the ID
tokens of the fake identity provider in `vectispire-crypto/tests/oidc.rs` and
`vectispire-server/tests/single_sign_on.rs`. They protect nothing: `ring` cannot generate an RSA key, and a
key generated at every run by another crate would put a private-key RSA implementation in the graph for a
test's sake.
