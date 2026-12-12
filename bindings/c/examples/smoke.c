#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../include/authnz.h"

int main(void) {
    int32_t err = AUTHNZ_OK;

    char *hashed = authnz_hash_password("SmokeTest!2026", "argon2id");
    assert(hashed != NULL);
    /* Original 2.1.0 ABI-compatible symbols (fail-closed) */
    assert(authnz_verify_password("SmokeTest!2026", hashed) == 1);
    assert(authnz_verify_password("Nope", hashed) == 0);
    assert(authnz_verify_password(NULL, hashed) == 0);
    /* v2 diagnostic symbols with out_error */
    assert(authnz_verify_password_v2("SmokeTest!2026", hashed, &err) == 1 && err == AUTHNZ_OK);
    assert(authnz_verify_password_v2("Nope", hashed, &err) == 0 && err == AUTHNZ_OK);
    assert(authnz_verify_password_v2(NULL, hashed, &err) == 0 && err == AUTHNZ_ERR_NULL);
    authnz_string_free(hashed);

    const char *secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const char *body = "{\"type\":\"user.created\"}";
    char *sig = authnz_sign_webhook(secret, "msg_smoke", 1700000000, body);
    assert(sig != NULL);
    assert(authnz_verify_webhook(secret, "msg_smoke", 1700000000, body, sig, 300, 1700000010) == 1);
    assert(authnz_verify_webhook_v2(secret, "msg_smoke", 1700000000, body, sig, 300, 1700000010, &err) == 1 && err == AUTHNZ_OK);
    authnz_string_free(sig);

    assert(authnz_evaluate_access(NULL, "{\"roles\":[\"admin\"]}", "delete", "workspaces", "{}") == 1);
    assert(authnz_evaluate_access(NULL, "{bad-json", "delete", "workspaces", "{}") == 0);
    assert(authnz_evaluate_access_v2(NULL, "{\"roles\":[\"admin\"]}", "delete", "workspaces", "{}", &err) == 1 && err == AUTHNZ_OK);
    assert(authnz_evaluate_access_v2(NULL, "{\"roles\":[\"viewer\"]}", "delete", "workspaces", "{}", &err) == 0 && err == AUTHNZ_OK);
    assert(authnz_evaluate_access_v2(NULL, "{bad-json", "delete", "workspaces", "{}", &err) == 0 && err == AUTHNZ_ERR_INVALID_INPUT);

    printf("C FFI smoke test passed!\n");
    return 0;
}
