/* Minimal JNI declarations written from the JNI specification's function table order. */
#ifndef JNI_MIN_H
#define JNI_MIN_H
typedef unsigned char jboolean; typedef int jint; typedef long long jlong; typedef signed char jbyte;
typedef void *jobject; typedef jobject jclass; typedef jobject jstring; typedef jobject jarray; typedef void *jmethodID;
typedef struct { char *name; char *signature; void *fnPtr; } JNINativeMethod;
struct JNINativeInterface_; struct JNIInvokeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
typedef const struct JNIInvokeInterface_ *JavaVM;
struct JNIInvokeInterface_ {
  void *r0, *r1, *r2;                                                   /* 0..2 */
  jint (*DestroyJavaVM)(JavaVM *);                                      /* 3 */
  jint (*AttachCurrentThread)(JavaVM *, void **, void *);               /* 4 */
  jint (*DetachCurrentThread)(JavaVM *);                                /* 5 */
  jint (*GetEnv)(JavaVM *, void **, jint);                              /* 6 */
};
struct JNINativeInterface_ {
  void *reserved[4];                                                    /* 0..3 */
  jint (*GetVersion)(JNIEnv *);                                         /* 4 */
  void *DefineClass;                                                    /* 5 */
  jclass (*FindClass)(JNIEnv *, const char *);                          /* 6 */
  void *pad_7_166[160];                                                 /* 7..166 */
  jstring (*NewStringUTF)(JNIEnv *, const char *);                      /* 167 */
  void *GetStringUTFLength;                                             /* 168 */
  const char *(*GetStringUTFChars)(JNIEnv *, jstring, jboolean *);      /* 169 */
  void (*ReleaseStringUTFChars)(JNIEnv *, jstring, const char *);       /* 170 */
  void *pad_171_214[44];                                                /* 171..214 */
  jint (*RegisterNatives)(JNIEnv *, jclass, const JNINativeMethod *, jint); /* 215 */
};
#define JNIEXPORT __attribute__((visibility("default")))
#define JNI_VERSION_1_6 0x00010006
#endif
