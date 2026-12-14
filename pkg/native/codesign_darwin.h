#ifndef CODESIGN_DARWIN_H
#define CODESIGN_DARWIN_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
  bool inspected;
  bool codesigned;
  bool valid_signature;
  bool ad_hoc;
  bool hardened_runtime;
  bool developer_id;
  bool apple_development;
  bool entitlements_found;
  bool has_keychain_entitlements;
  uint32_t flags;
  int32_t validity_status;
  char *team_id;
  char *identifier;
  char *authority;
  char *error;
} CodeSignInfo;

CodeSignInfo codesign_inspect_path(const char *path);
void free_codesign_info(CodeSignInfo info);

#endif
