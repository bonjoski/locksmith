#include "codesign_darwin.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CFSTRING_UTF8_BYTES 65536

static char *cfstring_to_cstring(CFStringRef str) {
  if (str == NULL) {
    return NULL;
  }
  CFIndex len = CFStringGetLength(str);
  CFIndex maxSize =
      CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
  if (maxSize <= 0) {
    return NULL;
  }
  if (maxSize > MAX_CFSTRING_UTF8_BYTES) {
    maxSize = MAX_CFSTRING_UTF8_BYTES;
  }
  char *buf = (char *)malloc((size_t)maxSize);
  if (buf == NULL) {
    return NULL;
  }
  if (!CFStringGetCString(str, buf, maxSize, kCFStringEncodingUTF8)) {
    free(buf);
    return NULL;
  }
  return buf;
}

static char *format_status_error(const char *prefix, OSStatus status) {
  char buf[256];
  snprintf(buf, sizeof(buf), "%s (OSStatus %d)", prefix, (int)status);
  return strdup(buf);
}

static bool check_requirement(SecStaticCodeRef staticCode, CFStringRef reqStr) {
  SecRequirementRef req = NULL;
  OSStatus reqStatus =
      SecRequirementCreateWithString(reqStr, kSecCSDefaultFlags, &req);
  if (reqStatus != errSecSuccess || req == NULL) {
    if (req != NULL) {
      CFRelease(req);
    }
    return false;
  }
  OSStatus checkStatus = SecStaticCodeCheckValidity(
      staticCode, kSecCSDefaultFlags | kSecCSCheckAllArchitectures, req);
  CFRelease(req);
  return checkStatus == errSecSuccess;
}

CodeSignInfo codesign_inspect_path(const char *path) {
  CodeSignInfo info;
  memset(&info, 0, sizeof(info));

  if (path == NULL || path[0] == '\0') {
    info.error = strdup("empty executable path");
    return info;
  }

  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault, (const UInt8 *)path, (CFIndex)strlen(path), false);
  if (url == NULL) {
    info.error = strdup("failed to create CFURL from path");
    return info;
  }

  SecStaticCodeRef staticCode = NULL;
  OSStatus createStatus =
      SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &staticCode);
  CFRelease(url);

  if (createStatus != errSecSuccess || staticCode == NULL) {
    if (staticCode != NULL) {
      CFRelease(staticCode);
    }
    info.validity_status = (int32_t)createStatus;
    info.error =
        format_status_error("SecStaticCodeCreateWithPath failed", createStatus);
    return info;
  }

  OSStatus validStatus = SecStaticCodeCheckValidity(
      staticCode, kSecCSDefaultFlags | kSecCSCheckAllArchitectures, NULL);
  info.inspected = true;
  info.validity_status = (int32_t)validStatus;

  if (validStatus == errSecCSUnsigned) {
    info.codesigned = false;
    info.valid_signature = false;
    CFRelease(staticCode);
    return info;
  }

  info.codesigned = true;
  info.valid_signature = (validStatus == errSecSuccess);
  if (!info.valid_signature) {
    info.error = format_status_error("SecStaticCodeCheckValidity failed",
                                     validStatus);
  }

  CFDictionaryRef sigDict = NULL;
  OSStatus infoStatus = SecCodeCopySigningInformation(
      staticCode, kSecCSSigningInformation, &sigDict);
  if (infoStatus == errSecSuccess && sigDict != NULL) {
    CFTypeRef flagsVal = CFDictionaryGetValue(sigDict, kSecCodeInfoFlags);
    if (flagsVal != NULL && CFGetTypeID(flagsVal) == CFNumberGetTypeID()) {
      int64_t rawFlags = 0;
      if (CFNumberGetValue((CFNumberRef)flagsVal, kCFNumberSInt64Type,
                           &rawFlags)) {
        info.flags = (uint32_t)rawFlags;
        info.ad_hoc = (info.flags & kSecCodeSignatureAdhoc) != 0;
        info.hardened_runtime = (info.flags & kSecCodeSignatureRuntime) != 0;
      }
    }

    CFTypeRef teamVal =
        CFDictionaryGetValue(sigDict, kSecCodeInfoTeamIdentifier);
    if (teamVal != NULL && CFGetTypeID(teamVal) == CFStringGetTypeID()) {
      info.team_id = cfstring_to_cstring((CFStringRef)teamVal);
    }

    CFTypeRef identVal = CFDictionaryGetValue(sigDict, kSecCodeInfoIdentifier);
    if (identVal != NULL && CFGetTypeID(identVal) == CFStringGetTypeID()) {
      info.identifier = cfstring_to_cstring((CFStringRef)identVal);
    }

    CFTypeRef certsVal =
        CFDictionaryGetValue(sigDict, kSecCodeInfoCertificates);
    if (certsVal != NULL && CFGetTypeID(certsVal) == CFArrayGetTypeID()) {
      CFArrayRef certs = (CFArrayRef)certsVal;
      if (CFArrayGetCount(certs) > 0) {
        CFTypeRef leaf = CFArrayGetValueAtIndex(certs, 0);
        if (leaf != NULL && CFGetTypeID(leaf) == SecCertificateGetTypeID()) {
          CFStringRef summary =
              SecCertificateCopySubjectSummary((SecCertificateRef)leaf);
          if (summary != NULL) {
            info.authority = cfstring_to_cstring(summary);
            CFRelease(summary);
          }
        }
      }
    }

    CFTypeRef entVal =
        CFDictionaryGetValue(sigDict, kSecCodeInfoEntitlementsDict);
    if (entVal != NULL && CFGetTypeID(entVal) == CFDictionaryGetTypeID()) {
      CFDictionaryRef entDict = (CFDictionaryRef)entVal;
      if (CFDictionaryGetCount(entDict) > 0) {
        info.entitlements_found = true;
      }
      if (CFDictionaryContainsKey(entDict, CFSTR("keychain-access-groups")) ||
          CFDictionaryContainsKey(entDict,
                                  CFSTR("com.apple.security.keychain"))) {
        info.has_keychain_entitlements = true;
      }
    }

    CFRelease(sigDict);
  }

  if (info.valid_signature && !info.ad_hoc) {
    info.developer_id = check_requirement(
        staticCode,
        CFSTR("anchor apple generic and "
              "certificate 1[field.1.2.840.113635.100.6.2.6] and "
              "certificate leaf[field.1.2.840.113635.100.6.1.13]"));
    if (!info.developer_id) {
      info.apple_development = check_requirement(
          staticCode,
          CFSTR("anchor apple generic and "
                "certificate leaf[field.1.2.840.113635.100.6.1.2]"));
    }
  }

  CFRelease(staticCode);
  return info;
}

void free_codesign_info(CodeSignInfo info) {
  free(info.team_id);
  free(info.identifier);
  free(info.authority);
  free(info.error);
}
