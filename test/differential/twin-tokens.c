// A PKCS#11 module for the tests: SoftHSM, except for what its tokens say about themselves, since two SoftHSM tokens
// never have the same serial number and other modules' tokens can. Each variable is read at every call:
//   TWIN_SERIAL, TWIN_SERIAL_<slot>  the serial number of every token, or of the one in this slot
//   TWIN_LABEL                       the label of every token, such as an empty one
//   TWIN_NO_LOGIN                    set: no token asks for a login
//   TWIN_PIN_LOW                     set: every token says a wrong PIN was tried
//   TWIN_THREAD_MS                   how long a thread C_Initialize starts goes on after C_Finalize
//   TWIN_LOG                         a file that gets a line with the slot for each C_Login
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
#define NULL_PTR 0
#include "pkcs11.h"

static CK_FUNCTION_LIST_PTR softhsm;
static CK_FUNCTION_LIST twins;

static void fill(CK_UTF8CHAR *field, size_t size, const char *text) {
  size_t length = strlen(text);
  memset(field, ' ', size);
  memcpy(field, text, length < size ? length : size);
}

static CK_RV get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
  char name[64];
  const char *text;
  CK_RV rv = softhsm->C_GetTokenInfo(slot, info);
  if (rv != CKR_OK || !(info->flags & CKF_TOKEN_INITIALIZED)) return rv;
  snprintf(name, sizeof name, "TWIN_SERIAL_%lu", slot);
  if ((text = getenv(name)) != NULL || (text = getenv("TWIN_SERIAL")) != NULL) {
    fill(info->serialNumber, sizeof info->serialNumber, text);
  }
  if ((text = getenv("TWIN_LABEL")) != NULL) fill(info->label, sizeof info->label, text);
  if (getenv("TWIN_NO_LOGIN") != NULL) info->flags &= ~(CK_FLAGS)CKF_LOGIN_REQUIRED;
  if (getenv("TWIN_PIN_LOW") != NULL) info->flags |= CKF_USER_PIN_COUNT_LOW;
  return rv;
}

static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG length) {
  const char *path = getenv("TWIN_LOG");
  CK_SESSION_INFO info;
  FILE *log;
  if (path != NULL && softhsm->C_GetSessionInfo(session, &info) == CKR_OK && (log = fopen(path, "a")) != NULL) {
    fprintf(log, "%lu\n", info.slotID);
    fclose(log);
  }
  return softhsm->C_Login(session, user, pin, length);
}

static volatile int finalized;

static void *linger(void *left) {
  const struct timespec millisecond = {0, 1000000};
  for (long ms = (long)left; ms > 0; ms -= finalized) nanosleep(&millisecond, NULL);
  return NULL;
}

static CK_RV initialize(CK_VOID_PTR arguments) {
  const char *ms = getenv("TWIN_THREAD_MS");
  pthread_t thread;
  finalized = 0;
  if (ms != NULL && pthread_create(&thread, NULL, linger, (void *)atol(ms)) == 0) pthread_detach(thread);
  return softhsm->C_Initialize(arguments);
}

static CK_RV finalize(CK_VOID_PTR reserved) {
  finalized = 1;
  return softhsm->C_Finalize(reserved);
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
  if (softhsm == NULL) {
    void *module = dlopen(SOFTHSM, RTLD_NOW | RTLD_LOCAL);
    CK_C_GetFunctionList get = module == NULL ? NULL : (CK_C_GetFunctionList)dlsym(module, "C_GetFunctionList");
    if (get == NULL || get(&softhsm) != CKR_OK) return CKR_GENERAL_ERROR;
    twins = *softhsm;
    twins.C_GetTokenInfo = get_token_info;
    twins.C_Login = login;
    twins.C_Initialize = initialize;
    twins.C_Finalize = finalize;
  }
  *list = &twins;
  return CKR_OK;
}
