#ifndef ENCLAVE_CRYPTOKIT_DARWIN_H
#define ENCLAVE_CRYPTOKIT_DARWIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern bool enclave_ck_is_available(void);
extern int32_t enclave_ck_generate_p256(const char *tag, bool require_biometrics,
                                        uint8_t **out_data, size_t *out_len,
                                        char **out_err);
extern int32_t enclave_ck_sign_p256(const char *tag, const uint8_t *data,
                                    size_t data_len, uint8_t **out_data,
                                    size_t *out_len, char **out_err);
extern int32_t enclave_ck_delete_p256(const char *tag, char **out_err);

#endif
