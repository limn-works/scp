/* What sqlcipher.c uses of Apple's header, which ships in Xcode alone. The declarations are
 * Apple's documented interface, and the Mac that links the library supplies the functions. */
#pragma once
#include <TargetConditionals.h>
#include <stdint.h>
typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef struct __CFBundle *CFBundleRef;
typedef uint32_t CFStringEncoding;
#define kCFStringEncodingUTF8 ((CFStringEncoding)0x08000100)
#define CFSTR(text) ((CFStringRef)__builtin___CFStringMakeConstantString("" text ""))
extern const CFStringRef kCFBundleVersionKey;
CFBundleRef CFBundleGetBundleWithIdentifier(CFStringRef identifier);
CFTypeRef CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key);
const char *CFStringGetCStringPtr(CFStringRef text, CFStringEncoding encoding);
