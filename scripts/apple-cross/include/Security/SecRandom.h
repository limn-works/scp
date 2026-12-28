/* What sqlcipher.c uses of Apple's header, which ships in Xcode alone. The declarations are
 * Apple's documented interface, and the Mac that links the library supplies the functions. */
#pragma once
#include <stddef.h>
typedef const struct __SecRandom *SecRandomRef;
extern const SecRandomRef kSecRandomDefault;
int SecRandomCopyBytes(SecRandomRef rnd, size_t count, void *bytes);
