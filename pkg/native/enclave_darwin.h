#ifndef ENCLAVE_DARWIN_H
#define ENCLAVE_DARWIN_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
  unsigned char *data;
  size_t length;
  char *error;
} EnclaveResult;

EnclaveResult enclave_generate_p256(const char *tag, bool require_biometrics);
EnclaveResult enclave_sign_p256(const char *tag, const unsigned char *data, size_t data_len);
char *enclave_delete_p256(const char *tag);
void free_enclave_result(EnclaveResult res);

#endif
