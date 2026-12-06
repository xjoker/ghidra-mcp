#include "jni_min.h"
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <unistd.h>

static int g_ready;

__attribute__((constructor)) static void probe_init(void) { g_ready = getpid() > 0; }

/* anti-debug: ptrace(PTRACE_TRACEME) and a scan of /proc/self/maps for frida. */
__attribute__((noinline)) static int is_debugged(void) {
  if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) return 1;
  FILE *maps = fopen("/proc/self/maps", "r");
  int found = 0;
  if (maps) {
    char line[256];
    while (fgets(line, sizeof line, maps))
      if (strstr(line, "frida")) { found = 1; break; }
    fclose(maps);
  }
  return found;
}

/* stack protector: a local buffer filled from caller data. */
__attribute__((noinline)) static int checksum(const char *text) {
  char buffer[64];
  size_t length = strlen(text);
  memcpy(buffer, text, length < 63 ? length : 63);  /* variable length into a known buffer: __memcpy_chk */
  buffer[length < 63 ? length : 63] = 0;
  int sum = 0;
  for (size_t i = 0; buffer[i]; i++) sum += buffer[i];
  return sum;
}

/* static natives: one plain, one overloaded (long name), one with an escaped name. */
JNIEXPORT jstring Java_com_example_probe_Native_greet(JNIEnv *env, jobject thiz, jstring who) {
  const char *chars = (*env)->GetStringUTFChars(env, who, 0);
  int sum = checksum(chars);
  (*env)->ReleaseStringUTFChars(env, who, chars);
  return (*env)->NewStringUTF(env, sum > 100 ? "hello, friend" : "hello");
}

JNIEXPORT jint Java_com_example_probe_Native_add__II(JNIEnv *env, jobject thiz, jint a, jint b) {
  return a + b + g_ready;
}

JNIEXPORT jint Java_com_example_probe_Native_add__Ljava_lang_String_2I(JNIEnv *env, jobject thiz, jstring s, jint n) {
  const char *chars = (*env)->GetStringUTFChars(env, s, 0);
  int sum = checksum(chars) + n;
  (*env)->ReleaseStringUTFChars(env, s, chars);
  return sum;
}

JNIEXPORT jint Java_com_example_my_1app_Util_is_1debugged_1(JNIEnv *env, jclass clazz) {
  return is_debugged();
}

/* dynamically registered natives. */
static jstring dyn_secret(JNIEnv *env, jobject thiz, jint key) {
  return (*env)->NewStringUTF(env, key == 42 ? "s3cr3t-token" : "denied");
}
static jint dyn_verify(JNIEnv *env, jobject thiz, jstring token, jboolean strict) {
  const char *chars = (*env)->GetStringUTFChars(env, token, 0);
  int ok = strcmp(chars, "s3cr3t-token") == 0 && (strict ? !is_debugged() : 1);
  (*env)->ReleaseStringUTFChars(env, token, chars);
  return ok;
}
static void dyn_wipe(JNIEnv *env, jclass clazz, jarray data) { g_ready = 0; }

static const JNINativeMethod g_methods[] = {
  {"secret", "(I)Ljava/lang/String;", (void *)dyn_secret},
  {"verify", "(Ljava/lang/String;Z)I", (void *)dyn_verify},
  {"wipe", "([B)V", (void *)dyn_wipe},
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
  JNIEnv *env = 0;
  if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != 0) return -1;
  jclass cls = (*env)->FindClass(env, "com/example/probe/Dynamic");
  if (!cls) return -1;
  if ((*env)->RegisterNatives(env, cls, g_methods, 3) != 0) return -1;
  return JNI_VERSION_1_6;
}
