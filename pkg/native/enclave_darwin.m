#include "enclave_darwin.h"
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static char *copy_cf_error(CFErrorRef cfErr, const char *fallback) {
  if (cfErr != NULL) {
    NSError *err = (__bridge NSError *)cfErr;
    NSString *desc = [err localizedDescription];
    if (desc != nil && [desc length] > 0) {
      return strdup([desc UTF8String]);
    }
  }
  return strdup(fallback);
}

EnclaveResult enclave_generate_p256(const char *tag, bool require_biometrics) {
  EnclaveResult res = {NULL, 0, NULL};
  if (tag == NULL || strlen(tag) == 0) {
    res.error = strdup("enclave key tag must not be empty");
    return res;
  }

  NSData *tagData = [[NSString stringWithUTF8String:tag] dataUsingEncoding:NSUTF8StringEncoding];
  SecAccessControlCreateFlags flags = kSecAccessControlPrivateKeyUsage;
  if (require_biometrics) {
    flags |= kSecAccessControlBiometryCurrentSet;
  }

  CFErrorRef accessErr = NULL;
  SecAccessControlRef access = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      flags,
      &accessErr);
  if (access == NULL) {
    res.error = copy_cf_error(accessErr, "failed to create Secure Enclave access control");
    if (accessErr) CFRelease(accessErr);
    return res;
  }

  NSDictionary *privAttrs = @{
    (__bridge id)kSecAttrIsPermanent : @YES,
    (__bridge id)kSecAttrApplicationTag : tagData,
    (__bridge id)kSecAttrAccessControl : (__bridge id)access,
  };
  NSDictionary *keyAttrs = @{
    (__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
    (__bridge id)kSecAttrKeySizeInBits : @256,
    (__bridge id)kSecAttrTokenID : (__bridge id)kSecAttrTokenIDSecureEnclave,
    (__bridge id)kSecPrivateKeyAttrs : privAttrs,
  };

  CFErrorRef genErr = NULL;
  SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)keyAttrs, &genErr);
  CFRelease(access);
  if (privKey == NULL) {
    res.error = copy_cf_error(genErr, "Secure Enclave P-256 key generation failed");
    if (genErr) CFRelease(genErr);
    return res;
  }

  SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
  CFRelease(privKey);
  if (pubKey == NULL) {
    res.error = strdup("failed to derive public key from Secure Enclave key handle");
    return res;
  }

  CFErrorRef expErr = NULL;
  CFDataRef pubDataRef = SecKeyCopyExternalRepresentation(pubKey, &expErr);
  CFRelease(pubKey);
  if (pubDataRef == NULL) {
    res.error = copy_cf_error(expErr, "failed to export Secure Enclave public key bytes");
    if (expErr) CFRelease(expErr);
    return res;
  }

  NSData *pubData = (__bridge NSData *)pubDataRef;
  res.length = [pubData length];
  res.data = malloc(res.length);
  if (res.data != NULL) {
    [pubData getBytes:res.data length:res.length];
  } else {
    res.length = 0;
    res.error = strdup("out of memory exporting public key");
  }
  CFRelease(pubDataRef);
  return res;
}

EnclaveResult enclave_sign_p256(const char *tag, const unsigned char *data, size_t data_len) {
  EnclaveResult res = {NULL, 0, NULL};
  if (tag == NULL || strlen(tag) == 0) {
    res.error = strdup("enclave key tag must not be empty");
    return res;
  }

  NSData *tagData = [[NSString stringWithUTF8String:tag] dataUsingEncoding:NSUTF8StringEncoding];
  NSDictionary *query = @{
    (__bridge id)kSecClass : (__bridge id)kSecClassKey,
    (__bridge id)kSecAttrApplicationTag : tagData,
    (__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
    (__bridge id)kSecReturnRef : @YES,
  };

  CFTypeRef keyRef = NULL;
  OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &keyRef);
  if (status != errSecSuccess || keyRef == NULL) {
    res.error = strdup([[NSString stringWithFormat:@"Secure Enclave key not found (OSStatus %d)", (int)status] UTF8String]);
    return res;
  }

  SecKeyRef privKey = (SecKeyRef)keyRef;
  NSData *payload = [NSData dataWithBytes:data length:data_len];
  CFErrorRef signErr = NULL;
  CFDataRef sigRef = SecKeyCreateSignature(
      privKey,
      kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
      (__bridge CFDataRef)payload,
      &signErr);
  CFRelease(privKey);

  if (sigRef == NULL) {
    res.error = copy_cf_error(signErr, "Secure Enclave signing failed");
    if (signErr) CFRelease(signErr);
    return res;
  }

  NSData *sigData = (__bridge NSData *)sigRef;
  res.length = [sigData length];
  res.data = malloc(res.length);
  if (res.data != NULL) {
    [sigData getBytes:res.data length:res.length];
  } else {
    res.length = 0;
    res.error = strdup("out of memory copying Secure Enclave signature");
  }
  CFRelease(sigRef);
  return res;
}

char *enclave_delete_p256(const char *tag) {
  if (tag == NULL || strlen(tag) == 0) {
    return strdup("enclave key tag must not be empty");
  }
  NSData *tagData = [[NSString stringWithUTF8String:tag] dataUsingEncoding:NSUTF8StringEncoding];
  NSDictionary *query = @{
    (__bridge id)kSecClass : (__bridge id)kSecClassKey,
    (__bridge id)kSecAttrApplicationTag : tagData,
    (__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
  };
  OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
  if (status != errSecSuccess && status != errSecItemNotFound) {
    return strdup([[NSString stringWithFormat:@"failed to delete Secure Enclave key (OSStatus %d)", (int)status] UTF8String]);
  }
  return NULL;
}

void free_enclave_result(EnclaveResult res) {
  if (res.data != NULL) {
    memset(res.data, 0, res.length);
    free(res.data);
  }
  if (res.error != NULL) {
    free(res.error);
  }
}
