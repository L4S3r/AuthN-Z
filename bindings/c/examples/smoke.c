#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../include/authnz.h"

int main(void) {
    char *hashed = authnz_hash_password("SmokeTest!2026", "argon2id");
    assert(hashed != NULL);
    assert(authnz_verify_password("SmokeTest!2026", hashed) == 1);
    assert(authnz_verify_password("Nope", hashed) == 0);
    authnz_string_free(hashed);

    const char *secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const char *body = "{\"type\":\"user.created\"}";
    char *sig = authnz_sign_webhook(secret, "msg_smoke", 1700000000, body);
    assert(sig != NULL);
    assert(authnz_verify_webhook(secret, "msg_smoke", 1700000000, body, sig, 300, 1700000010) == 1);
    authnz_string_free(sig);

    assert(authnz_evaluate_access(NULL, "{\"roles\":[\"admin\"]}", "delete", "workspaces", "{}") == 1);
    assert(authnz_evaluate_access(NULL, "{\"roles\":[\"viewer\"]}", "delete", "workspaces", "{}") == 0);

    printf("C FFI smoke test passed!\n");
    return 0;
}
