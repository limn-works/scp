#!/usr/bin/env bash
#
# Fail unless every client library named, or contained in a package or directory named,
# neither takes OpenSSL from nor offers OpenSSL to the process that loads or links it.
#
# CRITERION: a file whose content is machine code for a platform passes only when
#   - its format is one that platform ships (ELF on Linux and Android, PE on Windows,
#     Mach-O or a static archive on an Apple platform);
#   - its dependency list is non-empty and every entry is on that platform's ALLOWED
#     list below, compared as full install paths on Apple platforms (a Mach-O image
#     may also name its own install name, as `otool -D` prints it);
#   - it imports no OpenSSL symbol: an ELF or Mach-O image leaves none undefined, a PE
#     image imports none from any DLL, and no member of a static archive leaves one
#     undefined;
#   - it defines no OpenSSL symbol as global: an ELF or Mach-O image's exported symbol
#     table, a PE image's export table and a static archive's global definitions name
#     none. An archive therefore passes only when no member names an OpenSSL symbol in
#     its global symbol table at all, on any architecture it holds.
# An OpenSSL symbol is one whose name starts with `EVP_`, `OPENSSL_`, `CRYPTO_`,
# `ERR_`, `RAND_`, `HMAC_`, `PKCS5_`, `SSL_`, `BIO_`, `X509_` or `OSSL_`, after the
# leading underscore Mach-O adds. Those prefixes are indicators of OpenSSL's API, not the
# whole of it; the dependency allowlist stands on its own and names no OpenSSL library
# under any spelling, so a renamed libcrypto fails as an unlisted dependency.
#
# The format comes from the leading bytes, never the file name, so a library uploaded
# under any name is read. The formats read: ELF; PE; ar; Mach-O thin in both widths and
# both byte orders; universal (fat) Mach-O in both widths and both byte orders, each
# slice of which must be a thin image (or each a static archive); ZIP. A file named on
# the command line in any other format fails. A ZIP file (a wheel, an AAR, a JAR) passes
# when every machine-code member does, and a directory passes when every machine-code
# file under it does; a member of other content (a header, a plist, Python source) is
# skipped, except one that starts with a Mach-O-family word this script cannot classify,
# which fails. A run fails unless it read at least one library.
#
# WHY THIS EXISTS. `.docs/standards/sdk-common.md` §OpenSSL in Prebuilt Client Artifacts:
# a client artifact for a non-Apple target embeds an OpenSSL compiled from source, an
# Apple one uses CommonCrypto, and none ships a static archive for a non-Apple target. A
# build that drops `vendored-openssl` still links on a host that supplies a libcrypto,
# and nothing but the artifact's dependency list and symbol tables shows the difference.
# `.github/actions/upload-client-artifact` runs this on exactly the files a job uploads,
# then uploads them.
#
# THE ALLOWED LISTS. Each entry is a dependency a library this repository ships named in
# a passing build: the libraries run 50542073720 checked (the npm addon, the C ABI
# library, the AAR's `.so` files, the XCFramework and the two signed Windows DLLs) and
# the wheels run 50565544635 built. The wheels add `libdl.so.2` and `libpthread.so.0`
# (glibc 2.28, which the manylinux_2_28 image builds against, keeps both outside libc)
# and the CPython DLL a `.pyd` imports. A new dependency fails this check until someone
# reads why the library needs it and adds it here. PE names compare case-insensitively,
# because Windows resolves them that way.
#
# Tools, each replaceable through the variable named, which the self-test uses. A tool
# that is absent or exits non-zero fails the run, whatever it printed:
#   ELF      $READELF (readelf) -d; $NM (nm) -D --undefined-only and -D --defined-only
#   Mach-O   $OTOOL (otool) -L and -D; $NM (nm) -u --arch=all and -g --defined-only --arch=all
#   PE       $READOBJ (llvm-readobj) --coff-imports and --coff-exports, else
#            $OBJDUMP (objdump) -p
#   archive  $NM (nm) -g -P, adding --arch=all for a universal archive
#   ZIP      unzip, else python3 or python with -m zipfile
# A Rust static archive carries LLVM bitcode, which an nm on an older LLVM than rustc's
# rejects (Xcode's does), so a caller checking one names in $NM the llvm-nm of the Rust
# toolchain's `llvm-tools` component.
#
# Usage:
#   assert-no-dynamic-libcrypto.sh --target <rust target triple> <file or directory>...
#   assert-no-dynamic-libcrypto.sh --self-test
set -euo pipefail

SYMBOLS='^_?(EVP|OPENSSL|CRYPTO|ERR|RAND|HMAC|PKCS5|SSL|BIO|X509|OSSL)_'

ALLOWED_LINUX='^(libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libdl\.so\.2|libpthread\.so\.0|ld-linux-[a-z0-9_-]+\.so\.[0-9]+)$'
ALLOWED_ANDROID='^(libc\.so|libm\.so|libdl\.so|liblog\.so)$'
ALLOWED_WINDOWS='^(kernel32|ws2_32|api-ms-win-core-synch-l1-2-0|bcryptprimitives|crypt32|advapi32|ntdll|user32|bcrypt|vcruntime140|api-ms-win-crt-(string|math|heap|stdio|utility|convert|time|runtime|environment|filesystem)-l1-1-0|python3[0-9]*)\.dll$'
# Apple entries are full install paths, because dyld loads the file a load command
# names by path, and a library installed as `@rpath/Security` is not the framework.
ALLOWED_APPLE='^(/usr/lib/libSystem\.B\.dylib|/usr/lib/libiconv\.2\.dylib|/System/Library/Frameworks/Security\.framework/Versions/A/Security|/System/Library/Frameworks/CoreFoundation\.framework/Versions/A/CoreFoundation)$'

ARCHIVE_MAGIC=213c617263683e0a

# platform_of <triple>: linux, android, windows, apple, or nothing.
platform_of() {
  case "$1" in
    *-linux-android*) echo android ;;
    *-linux-gnu*)     echo linux ;;
    *-windows-msvc)   echo windows ;;
    *-apple-*)        echo apple ;;
  esac
}

# format_of <file>: elf, macho, pe, archive, fat-archive, zip, unrecognised, or nothing
# (content of no format this script reads). A universal file is classified by every
# slice (fat_format).
format_of() {
  local magic
  magic="$(od -An -tx1 -N8 "$1" | tr -d ' \n')"
  case "$magic" in
    7f454c46*) echo elf ;;
    cafebabe*)
      # A Java class file shares this magic; its next word, the class-file major
      # version, is 45 or more, where a universal binary's slice count is small.
      [[ "$((16#${magic:8:8}))" -lt 45 ]] || return 0
      fat_format "$1" be 32 ;;
    cafebabf*) fat_format "$1" be 64 ;;
    bebafeca*) fat_format "$1" le 32 ;;
    bfbafeca*) fat_format "$1" le 64 ;;
    cffaedfe*|cefaedfe*|feedfacf*|feedface*) echo macho ;;
    4d5a*) echo pe ;;
    "$ARCHIVE_MAGIC") echo archive ;;
    504b0304*) echo zip ;;
    # Any other leading word of the Mach-O family is a variant this script does not
    # read, never content to skip.
    cafeba*|feedfa*|??faedfe*|??bafeca*) echo unrecognised ;;
  esac
}

# fat_format <file> <be|le> <32|64>: `fat-archive` when every slice of a universal file
# is a static archive, `macho` when every slice is a thin Mach-O image, and
# `unrecognised` otherwise (no slices, more than 64, an offset past the file, or a mix).
# The header is the magic, the slice count, then one record per slice (20 bytes in the
# 32-bit form, 32 in the 64-bit form) whose third field is the slice's offset.
fat_format() {
  local file="$1" order="$2" width="$3" count offsets offset kind seen=""
  count="$(od -An -tu1 -j4 -N4 "$file" | awk -v o="$order" 'NF == 4 { print (o == "be" ? (($1 * 256 + $2) * 256 + $3) * 256 + $4 : (($4 * 256 + $3) * 256 + $2) * 256 + $1) }')"
  [[ -n "$count" && "$count" -ge 1 && "$count" -le 64 ]] || { echo unrecognised; return 0; }
  offsets="$(od -An -v -tu1 -j8 -N"$((count * (width == 64 ? 32 : 20)))" "$file" | tr -s ' \n' '\n\n' | sed '/^$/d' | awk -v o="$order" -v w="$width" -v n="$count" '
    { b[NR - 1] = $1 }
    END {
      rec = (w == 64) ? 32 : 20; len = (w == 64) ? 8 : 4
      for (i = 0; i < n; i++) {
        v = 0; short = 0
        for (k = 0; k < len; k++) { idx = (o == "be") ? i * rec + 8 + k : i * rec + 8 + len - 1 - k; if (!(idx in b)) short = 1; else v = v * 256 + b[idx] }
        print (short ? "x" : v)
      }
    }')"
  [[ "$(printf '%s\n' "$offsets" | grep -c .)" -eq "$count" ]] || { echo unrecognised; return 0; }
  while IFS= read -r offset; do
    [[ "$offset" =~ ^[0-9]+$ ]] || { echo unrecognised; return 0; }
    case "$(od -An -tx1 -j"$offset" -N8 "$file" | tr -d ' \n')" in
      "$ARCHIVE_MAGIC") kind=fat-archive ;;
      cffaedfe*|cefaedfe*|feedfacf*|feedface*) kind=macho ;;
      *) echo unrecognised; return 0 ;;
    esac
    [[ -z "$seen" || "$seen" == "$kind" ]] || { echo unrecognised; return 0; }
    seen="$kind"
  done <<<"$offsets"
  echo "$seen"
}

# The formats each platform ships.
format_allowed() { # <platform> <format>
  case "$1|$2" in
    linux\|elf|android\|elf|windows\|pe|apple\|macho|apple\|archive|apple\|fat-archive) return 0 ;;
  esac
  return 1
}

# Each lister prints one name per line, and fails when its tool fails.
elf_needed() {
  local out
  out="$("${READELF:-readelf}" -d "$1")" || return 1
  printf '%s\n' "$out" | sed -nE 's/.*\(NEEDED\).*\[([^]]+)\].*/\1/p'
}
# nm's last field is the symbol name, and an undefined symbol's line carries no address.
elf_symbols() { # <file> <--undefined-only|--defined-only>
  local out
  out="$("${NM:-nm}" -D "$2" "$1")" || return 1
  printf '%s\n' "$out" | awk 'NF { print $NF }'
}
macho_needed() {
  local out
  out="$("${OTOOL:-otool}" -L "$1")" || return 1
  # Dependency lines are indented; header lines (`<file>:` and, for a universal image,
  # `<file> (architecture <arch>):`) are not.
  printf '%s\n' "$out" | sed -nE 's/^[[:space:]]+([^ ]+) \(compatibility.*$/\1/p'
}
macho_install_name() {
  local out
  out="$("${OTOOL:-otool}" -D "$1")" || return 1
  printf '%s\n' "$out" | grep -vE ':$' || true
}
macho_symbols() { # <file> <-u|-g --defined-only>
  local out
  # shellcheck disable=SC2086 # the second argument is one or two flags on purpose.
  out="$("${NM:-nm}" $2 --arch=all "$1")" || return 1
  # A listing with no symbol lines is valid (an image may import nothing), so grep's
  # exit 1 for no match is not a failure here.
  { printf '%s\n' "$out" | grep -vE '(^$|:$)' || true; } | awk '{ print $NF }'
}
# pe_listing <file> <imports|exports>: the import or export listing, from llvm-readobj
# when it is on PATH, else from objdump -p. Imports print `dll <name>` and
# `symbol <name>` lines; exports print `symbol <name>` lines.
pe_listing() {
  local out
  if command -v "${READOBJ:-llvm-readobj}" >/dev/null 2>&1; then
    if [[ "$2" == imports ]]; then
      out="$("${READOBJ:-llvm-readobj}" --coff-imports "$1")" || return 1
      printf '%s\n' "$out" | sed -nE 's/^[[:space:]]*Name: (.*)$/dll \1/p; s/^[[:space:]]*Symbol: ([^ ]+).*$/symbol \1/p'
    else
      out="$("${READOBJ:-llvm-readobj}" --coff-exports "$1")" || return 1
      printf '%s\n' "$out" | sed -nE 's/^[[:space:]]*Name: (.+)$/symbol \1/p'
    fi
  elif command -v "${OBJDUMP:-objdump}" >/dev/null 2>&1; then
    out="$("${OBJDUMP:-objdump}" -p "$1")" || return 1
    if [[ "$2" == imports ]]; then
      # `DLL Name: <dll>` heads each import block; each imported name follows as
      # `<hint> <name>` (and `<vma> <hint> <name>` in newer binutils).
      printf '%s\n' "$out" | awk '
        /^[[:space:]]*DLL Name:/ { sub(/^[[:space:]]*DLL Name:[[:space:]]*/, ""); print "dll " $0; inblock = 1; next }
        inblock && /^[[:space:]]*$/ { inblock = 0; next }
        inblock && $NF ~ /^[A-Za-z_?@][A-Za-z0-9_?@$]*$/ && $1 ~ /^[0-9a-fA-F]+$/ { print "symbol " $NF }'
    else
      printf '%s\n' "$out" | sed -nE 's/^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+(.+)$/symbol \1/p' | awk '{ print $1, $NF }'
    fi
  else
    echo "neither ${READOBJ:-llvm-readobj} nor ${OBJDUMP:-objdump} is on PATH to list $1's $2" >&2
    return 1
  fi
}
# archive_listing <file> [--arch=all]: `nm -g -P` of an archive. LLVM's nm exits 1 when
# any member has no symbols (a Rust staticlib holds several), so a non-zero exit fails
# only when nm wrote some other diagnostic, or wrote nothing at all.
archive_listing() {
  local out errors rc=0 flags=(-g -P)
  [[ $# -lt 2 ]] || flags+=("$2")
  errors="$(mktemp)" || return 1
  out="$("${NM:-nm}" "${flags[@]}" "$1" 2>"$errors")" || rc=$?
  if [[ "$rc" -ne 0 ]] && grep -vE '(^[[:space:]]*$|: no symbols$)' "$errors" >&2; then
    rm -f "$errors"; return 1
  fi
  if [[ "$rc" -ne 0 && ! -s "$errors" ]]; then rm -f "$errors"; return 1; fi
  rm -f "$errors"
  printf '%s\n' "$out"
}
# archive_symbols <listing> <U|defined>: the OpenSSL-shaped names `nm -g -P` lists as
# undefined (U, or a weak undefined w or v) or as defined. With --arch=all, nm heads each
# member of a universal archive "<file>(<member>) (for architecture <arch>):", a line
# with fewer than two fields after its name, which neither selection reads.
archive_symbols() {
  printf '%s\n' "$1" | awk -v re="$SYMBOLS" -v want="$2" '
    NF >= 2 && $1 ~ re && $NF != "):" { u = ($2 == "U" || $2 == "w" || $2 == "v"); if ((want == "U") == u) print $1 }' | sort -u
}

# check_one <platform> <file> <label>: print the file's dependency list, then return 1 on
# a violation.
check_one() {
  local platform="$1" file="$2" label="$3" format needed="" own="" undefined="" defined="" listing bad="" allowed
  format="$(format_of "$file")"
  format_allowed "$platform" "$format" || { echo "FAIL — $label is ${format:-not machine code this check reads}, which a $platform artifact does not ship"; return 1; }
  case "$format" in
    elf)
      needed="$(elf_needed "$file")" || { echo "FAIL — could not list $label's DT_NEEDED entries"; return 1; }
      undefined="$(elf_symbols "$file" --undefined-only)" || { echo "FAIL — could not list $label's undefined symbols"; return 1; }
      defined="$(elf_symbols "$file" --defined-only)" || { echo "FAIL — could not list $label's exported symbols"; return 1; } ;;
    macho)
      needed="$(macho_needed "$file")" || { echo "FAIL — could not list $label's load commands"; return 1; }
      own="$(macho_install_name "$file")" || { echo "FAIL — could not read $label's install name"; return 1; }
      undefined="$(macho_symbols "$file" -u)" || { echo "FAIL — could not list $label's undefined symbols"; return 1; }
      defined="$(macho_symbols "$file" "-g --defined-only")" || { echo "FAIL — could not list $label's exported symbols"; return 1; } ;;
    pe)
      listing="$(pe_listing "$file" imports)" || { echo "FAIL — could not list $label's imports"; return 1; }
      needed="$(printf '%s\n' "$listing" | sed -nE 's/^dll //p')"
      undefined="$(printf '%s\n' "$listing" | sed -nE 's/^symbol //p')"
      listing="$(pe_listing "$file" exports)" || { echo "FAIL — could not list $label's exports"; return 1; }
      defined="$(printf '%s\n' "$listing" | sed -nE 's/^symbol //p')"
      [[ -n "$defined" ]] || { echo "FAIL — $label's export listing is empty or unparsable"; return 1; } ;;
    archive|fat-archive)
      if [[ "$format" == fat-archive ]]; then
        listing="$(archive_listing "$file" --arch=all)" || { echo "FAIL — could not list $label's symbols"; return 1; }
      else
        listing="$(archive_listing "$file")" || { echo "FAIL — could not list $label's symbols"; return 1; }
      fi
      [[ -n "$(printf '%s' "$listing" | tr -d '[:space:]')" ]] || { echo "FAIL — $label's symbol listing is empty"; return 1; }
      undefined="$(archive_symbols "$listing" U)"
      defined="$(archive_symbols "$listing" defined)" ;;
  esac
  echo "--- $label ($format, $platform)"
  if [[ "$format" == archive || "$format" == fat-archive ]]; then
    echo "    a static archive; the program that links it resolves its undefined symbols"
  else
    [[ -n "$(printf '%s' "$needed" | tr -d '[:space:]')" ]] || { echo "    FAIL — the dependency listing is empty or unparsable"; return 1; }
    printf '%s\n' "$needed" | sed -E '/^$/d; s/^/    needs /'
    case "$platform" in
      linux) allowed="$ALLOWED_LINUX" ;; android) allowed="$ALLOWED_ANDROID" ;;
      windows) allowed="$ALLOWED_WINDOWS" ;; apple) allowed="$ALLOWED_APPLE" ;;
    esac
    if [[ "$platform" == windows ]]; then
      bad="$(printf '%s\n' "$needed" | sed '/^$/d' | grep -viE "$allowed" || true)"
    else
      bad="$(printf '%s\n' "$needed" | sed '/^$/d' | grep -vE "$allowed" | grep -vxF -- "${own:-/}" || true)"
    fi
  fi
  undefined="$(printf '%s\n' "$undefined" | grep -E "$SYMBOLS" || true)"
  defined="$(printf '%s\n' "$defined" | grep -E "$SYMBOLS" || true)"
  if [[ -n "$bad" || -n "$undefined" || -n "$defined" ]]; then
    [[ -z "$bad" ]] || printf '%s\n' "$bad" | sed "s/^/    FAIL — a dependency outside the $platform list: /"
    [[ -z "$undefined" ]] || printf '%s\n' "$undefined" | head -5 | sed 's/^/    FAIL — imports OpenSSL symbol: /'
    [[ -z "$defined" ]] || printf '%s\n' "$defined" | head -5 | sed 's/^/    FAIL — defines OpenSSL symbol as global: /'
    return 1
  fi
  echo "    ok   — neither takes OpenSSL from nor offers OpenSSL to its process"
}

# unzip_to <zip> <dir>
unzip_to() {
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "$1" -d "$2"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -I -m zipfile -e "$1" "$2"
  elif command -v python >/dev/null 2>&1; then
    python -I -m zipfile -e "$1" "$2"
  else
    echo "neither unzip, python3 nor python is on PATH to open $1" >&2; return 1
  fi
}

# check_path <platform> <path> <label> <named|member>: check a file, every machine-code
# member of a ZIP file, or every machine-code file under a directory. A file named on the
# command line (`named`) must be a format this script reads; only a member of a ZIP file
# or a directory may hold other content, which is skipped. Prints `checked <n>` last.
check_path() {
  local platform="$1" path="$2" label="$3" format dir member n=0 failures=0 out
  if [[ -d "$path" ]]; then
    while IFS= read -r -d '' member; do
      out="$(check_path "$platform" "$member" "$label/${member#"$path"/}" member)" || failures=$((failures + 1))
      printf '%s\n' "$out" | sed '$d'
      n=$((n + ${out##*checked }))
    done < <(find "$path" -type f -print0 | sort -z)
    echo "checked $n"; [[ "$failures" -eq 0 ]]; return
  fi
  [[ -f "$path" ]] || { echo "FAIL — $label does not exist"; echo "checked 0"; return 1; }
  format="$(format_of "$path")"
  case "$format" in
    zip)
      dir="$(mktemp -d)" || return 1
      if ! unzip_to "$path" "$dir" >&2; then echo "FAIL — could not open $label"; rm -rf "$dir"; echo "checked 0"; return 1; fi
      out="$(check_path "$platform" "$dir" "$label" member)" || failures=1
      rm -rf "$dir"
      printf '%s\n' "$out"; [[ "$failures" -eq 0 ]]; return ;;
    "")
      if [[ "$4" == named ]]; then
        echo "FAIL — $label is not an ELF, Mach-O, PE, ar or ZIP file, and a path named to this check must be one"
        echo "checked 0"; return 1
      fi
      echo "    $label holds no machine code"; echo "checked 0"; return 0 ;;
  esac
  check_one "$platform" "$path" "$label" || failures=1
  echo "checked 1"; [[ "$failures" -eq 0 ]]
}

run() {
  local target="" platform path failures=0 out n=0
  [[ "${1:-}" == "--target" && -n "${2:-}" ]] || { echo "assert-no-dynamic-libcrypto.sh: --target <triple> comes first" >&2; return 2; }
  target="$2"; shift 2
  platform="$(platform_of "$target")"
  [[ -n "$platform" ]] || { echo "assert-no-dynamic-libcrypto.sh: no client platform for target '$target'" >&2; return 2; }
  [[ $# -gt 0 ]] || { echo "assert-no-dynamic-libcrypto.sh: name at least one file or directory" >&2; return 2; }
  for path in "$@"; do
    out="$(check_path "$platform" "$path" "$path" named)" || failures=$((failures + 1))
    printf '%s\n' "$out" | sed '$d'
    n=$((n + ${out##*checked }))
  done
  [[ "$failures" -eq 0 ]] || { echo "FAIL — $failures of $# paths hold a library that takes OpenSSL from or offers it to its process, or could not be read"; return 1; }
  [[ "$n" -gt 0 ]] || { echo "FAIL — the $# paths named hold no machine code"; return 1; }
  echo "PASS — none of $n libraries in $# paths takes OpenSSL from or offers it to its process"
}

# The self-test plants files with each format's magic bytes and stub listing tools that
# print canned output, so it runs on any host and proves each rejection fires. Each stub
# prints the variable named after its tool (STUB_NM_DEFINED for an nm call carrying
# --defined-only, STUB_OTOOL_ID for `otool -D`, STUB_READOBJ_EXPORTS for
# --coff-exports), then exits 1 when the switch for that call is set: STUB_FAIL_NM_DEFINED,
# STUB_FAIL_OTOOL_ID and STUB_FAIL_READOBJ_EXPORTS for those three calls, and
# STUB_FAIL_<TOOL> for every other call of that tool. One switch fails one call, so a
# case proves that call's exit status is read even when its output looks valid.
self_test() {
  local dir failures=0
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # $dir is fixed now, and this trap must remove this one.
  trap "rm -rf '$dir'" RETURN
  printf '\x7fELF\x02\x01\x01\x00' > "$dir/a.so"
  printf '\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/a.dylib"
  printf 'MZ\x90\x00\x03\x00\x00\x00' > "$dir/a.dll"
  printf '!<arch>\n' > "$dir/a.a"
  # Universal files with one slice at offset 32: an archive slice, then a dylib slice.
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x01\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00!<arch>\n' > "$dir/fat.a"
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x01\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/fat.dylib"
  # One universal file per fat magic, each with one thin Mach-O slice: big-endian 32-bit
  # (cafebabe, fat.dylib above), big-endian 64-bit (cafebabf, slice at 48), little-endian
  # 32-bit (bebafeca, slice at 32) and little-endian 64-bit (bfbafeca, slice at 48).
  printf '\xca\xfe\xba\xbf\x00\x00\x00\x01\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x30\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/fat64.dylib"
  printf '\xbe\xba\xfe\xca\x01\x00\x00\x00\x0c\x00\x00\x01\x00\x00\x00\x00\x20\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/fatle.dylib"
  printf '\xbf\xba\xfe\xca\x01\x00\x00\x00\x0c\x00\x00\x01\x00\x00\x00\x00\x30\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/fat64le.dylib"
  # Two slices (offsets 64 and 72): an archive and a dylib, a dylib and text, and one
  # slice whose offset lies past the end of the file.
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x02\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x08\x00\x00\x00\x00\x01\x00\x00\x07\x00\x00\x00\x03\x00\x00\x00\x48\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00!<arch>\n\xcf\xfa\xed\xfe\x07\x00\x00\x01' > "$dir/fatmixed.dylib"
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x02\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x08\x00\x00\x00\x00\x01\x00\x00\x07\x00\x00\x00\x03\x00\x00\x00\x48\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xcf\xfa\xed\xfe\x07\x00\x00\x01notmacho' > "$dir/fattext.dylib"
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x01\x01\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00' > "$dir/fatpast.dylib"
  # A Mach-O-family word no format above takes.
  printf '\xfe\xed\xfa\xcd\x07\x00\x00\x01' > "$dir/odd.dylib"
  printf 'not a library' > "$dir/a.txt"
  printf '\xca\xfe\xba\xbe\x00\x00\x00\x3d' > "$dir/A.class"
  mkdir -p "$dir/pkg/lib" "$dir/empty" "$dir/xcf" "$dir/jar"
  cp "$dir/a.dylib" "$dir/xcf/ok.dylib"; cp "$dir/fat64.dylib" "$dir/xcf/fat64.dylib"; printf 'plist' > "$dir/xcf/Info.plist"
  cp "$dir/A.class" "$dir/jar/A.class"; cp "$dir/a.so" "$dir/jar/a.so"
  cp "$dir/a.so" "$dir/pkg/lib/renamed.bin"; printf 'header' > "$dir/pkg/lib/a.h"
  printf 'text only' > "$dir/empty/README"
  local tool upper
  for tool in readelf nm otool readobj objdump; do
    upper="$(echo "$tool" | tr '[:lower:]' '[:upper:]')"
    # shellcheck disable=SC2016 # the stub expands these variables when it runs, not now.
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "$STUB_ARGS"\nout="$STUB_%s"\ncase "$*" in *--defined-only*) [ "%s" = NM ] && out="$STUB_NM_DEFINED" ;; esac\ncase "$*" in -D\\ *) [ "%s" = OTOOL ] && out="$STUB_OTOOL_ID" ;; esac\ncase "$*" in *--coff-exports*) out="$STUB_READOBJ_EXPORTS" ;; esac\nprintf "%%s\\n" "$out"\n[ -z "$STUB_STDERR" ] || { printf "%%s\\n" "$STUB_STDERR" >&2; exit 1; }\nsecond=""\ncase "%s|$*" in NM\\|*--defined-only*) second="$STUB_FAIL_NM_DEFINED" ;; OTOOL\\|-D\\ *) second="$STUB_FAIL_OTOOL_ID" ;; READOBJ\\|*--coff-exports*) second="$STUB_FAIL_READOBJ_EXPORTS" ;; *) second="$STUB_FAIL_%s" ;; esac\n[ -n "$second" ] && exit 1\nexit 0\n' \
      "$upper" "$upper" "$upper" "$upper" "$upper" > "$dir/$tool"
    chmod +x "$dir/$tool"
  done
  expect() { # <label> <PASS|FAIL> <command>...
    local label="$1" want="$2" got=PASS; shift 2
    "$@" >/dev/null 2>&1 || got=FAIL
    if [[ "$got" == "$want" ]]; then echo "   ok   — $label"; else echo "   FAIL — $label (wanted $want)"; failures=$((failures + 1)); fi
  }
  local linux=x86_64-unknown-linux-gnu android=aarch64-linux-android windows=x86_64-pc-windows-msvc apple=aarch64-apple-darwin
  local clean_elf=' 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [ld-linux-x86-64.so.2]'
  local android_elf=' 0x0000000000000001 (NEEDED)             Shared library: [libdl.so]
 0x0000000000000001 (NEEDED)             Shared library: [liblog.so]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so]'
  local clean_macho="$dir/a.dylib:
	@rpath/libscp_ffi_uniffi.dylib (compatibility version 0.0.0, current version 0.0.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1351.0.0)
	/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version 1.0.0, current version 61439.0.0)"
  local macho_id="$dir/a.dylib:
@rpath/libscp_ffi_uniffi.dylib"
  local clean_pe='  Name: KERNEL32.dll
    Symbol: GetLastError (0)
  Name: ntdll.dll
  Name: python312.dll'
  local exports_pe='  Name: napi_register_module_v1'
  local clean_nm_undef='                 U memcpy'
  local clean_nm_def='0000000000001000 T uniffi_scp_ffi_uniffi_fn_init'
  export READELF="$dir/readelf" NM="$dir/nm" OTOOL="$dir/otool" READOBJ="$dir/readobj" OBJDUMP="$dir/absent-objdump"
  export STUB_ARGS="$dir/args" STUB_STDERR="" STUB_READELF="$clean_elf" STUB_NM="$clean_nm_undef" STUB_NM_DEFINED="$clean_nm_def"
  export STUB_OTOOL="$clean_macho" STUB_OTOOL_ID="$macho_id" STUB_READOBJ="$clean_pe" STUB_READOBJ_EXPORTS="$exports_pe" STUB_OBJDUMP=""
  export STUB_FAIL_READELF="" STUB_FAIL_NM="" STUB_FAIL_OTOOL="" STUB_FAIL_READOBJ="" STUB_FAIL_OBJDUMP=""
  export STUB_FAIL_NM_DEFINED="" STUB_FAIL_OTOOL_ID="" STUB_FAIL_READOBJ_EXPORTS=""

  # Clean libraries per format and platform.
  expect "a Linux ELF library needing only listed libraries PASSES" PASS run --target "$linux" "$dir/a.so"
  STUB_READELF="$android_elf" expect "an Android ELF library needing only listed libraries PASSES" PASS run --target "$android" "$dir/a.so"
  expect "a Mach-O image needing listed libraries and naming its own install name PASSES" PASS run --target "$apple" "$dir/a.dylib"
  expect "a PE image importing listed DLLs, some upper-case, PASSES" PASS run --target "$windows" "$dir/a.dll"
  STUB_NM=$'_CCCrypt U\n_uniffi_x T 0 0' expect "an Apple archive on CommonCrypto PASSES" PASS run --target "$apple" "$dir/a.a"

  # A dependency outside the list, OpenSSL by name or renamed, per format.
  STUB_READELF="$clean_elf"$'\n 0x1 (NEEDED) Shared library: [libcrypto.so.3]' expect "an ELF library needing libcrypto.so.3 FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_READELF="$clean_elf"$'\n 0x1 (NEEDED) Shared library: [libscpcrypto.so.3]' expect "an ELF library needing a renamed libcrypto FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_READELF="$clean_elf" expect "a Linux library on the Android list FAILS" FAIL run --target "$android" "$dir/a.so"
  STUB_OTOOL="$clean_macho"$'\n\t/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib (compatibility version 3.0.0, current version 3.0.0)' expect "a Mach-O image loading libcrypto.3.dylib FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_OTOOL="$clean_macho"$'\n\t/usr/local/lib/libmycrypto.dylib (compatibility version 1.0.0, current version 1.0.0)' expect "a Mach-O image loading a renamed libcrypto FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_OTOOL_ID="$dir/a.dylib:" expect "a Mach-O image whose first entry is not its own install name FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_OTOOL="${clean_macho//\/System\/Library\/Frameworks\/Security.framework\/Versions\/A\/Security/@rpath/Security}" expect "a Mach-O image linking a file installed as @rpath/Security FAILS, because Apple paths compare whole" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_OTOOL="${clean_macho//\/usr\/lib\/libSystem.B.dylib/\/tmp\/libSystem.B.dylib}" expect "a Mach-O image linking libSystem.B.dylib from another directory FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_READOBJ="$clean_pe"$'\n  Name: LIBCRYPTO-3-X64.DLL' expect "a PE image importing LIBCRYPTO-3-X64.DLL FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_READOBJ="$clean_pe"$'\n  Name: scpcrypto.dll' expect "a PE image importing a renamed libcrypto FAILS" FAIL run --target "$windows" "$dir/a.dll"

  # An imported OpenSSL symbol, per format.
  STUB_NM='                 U EVP_EncryptInit_ex' expect "an ELF library leaving EVP_EncryptInit_ex undefined FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_NM='                 U SSL_new' expect "an ELF library leaving SSL_new undefined FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_NM='_OPENSSL_init_crypto' expect "a Mach-O image leaving _OPENSSL_init_crypto undefined FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_READOBJ="$clean_pe"$'\n    Symbol: EVP_DigestInit (12)' expect "a PE image importing EVP_DigestInit from a listed DLL FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_NM=$'_EVP_EncryptInit_ex U\n_CCCrypt U' expect "an archive leaving _EVP_EncryptInit_ex unresolved FAILS" FAIL run --target "$apple" "$dir/a.a"
  STUB_NM='_ring_core_0_17_14__CRYPTO_memcmp U' expect "an archive leaving only a prefixed ring symbol undefined PASSES" PASS run --target "$apple" "$dir/a.a"

  # A global OpenSSL definition, per format.
  STUB_NM_DEFINED="$clean_nm_def"$'\n0000000000002000 T EVP_EncryptInit_ex' expect "an ELF library exporting EVP_EncryptInit_ex FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_NM_DEFINED="$clean_nm_def"$'\n0000000000002000 T _X509_free' expect "a Mach-O image exporting _X509_free FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_READOBJ_EXPORTS="$exports_pe"$'\n  Name: OPENSSL_init_ssl' expect "a PE image exporting OPENSSL_init_ssl FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_NM=$'_uniffi_x T 0 0\nEVP_EncryptInit_ex T 0 0' expect "an archive defining EVP_EncryptInit_ex globally FAILS" FAIL run --target "$apple" "$dir/a.a"

  # A format the platform does not ship.
  expect "a static archive for a Linux target FAILS" FAIL run --target "$linux" "$dir/a.a"
  expect "an ELF library for a Windows target FAILS" FAIL run --target "$windows" "$dir/a.so"
  expect "a PE image for an Apple target FAILS" FAIL run --target "$apple" "$dir/a.dll"
  expect "an unknown target FAILS" FAIL run --target wasm32-unknown-unknown "$dir/a.so"

  # An empty or unparsable listing.
  STUB_READELF='Dynamic section at offset 0x0 contains 0 entries' expect "an ELF library whose DT_NEEDED listing is empty FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_OTOOL="$dir/a.dylib:" STUB_OTOOL_ID="$dir/a.dylib:" expect "a Mach-O image whose load-command listing is empty FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_READOBJ='File: a.dll' expect "a PE image whose import listing is empty FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_READOBJ_EXPORTS='File: a.dll' expect "a PE image whose export listing is empty FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_NM='' expect "an archive whose symbol listing is empty FAILS" FAIL run --target "$apple" "$dir/a.a"

  # A tool that exits non-zero after printing a valid listing, one case per (format, tool).
  STUB_FAIL_READELF=1 expect "ELF: readelf exiting non-zero FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_FAIL_NM=1 expect "ELF: nm exiting non-zero FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_FAIL_OTOOL=1 expect "Mach-O: otool exiting non-zero FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_FAIL_NM=1 expect "Mach-O: nm exiting non-zero FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_FAIL_READOBJ=1 expect "PE: llvm-readobj exiting non-zero FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_FAIL_NM_DEFINED=1 expect "ELF: nm --defined-only alone exiting non-zero FAILS" FAIL run --target "$linux" "$dir/a.so"
  STUB_FAIL_NM_DEFINED=1 expect "Mach-O: nm --defined-only alone exiting non-zero FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_FAIL_OTOOL_ID=1 expect "Mach-O: otool -D alone exiting non-zero FAILS" FAIL run --target "$apple" "$dir/a.dylib"
  STUB_FAIL_READOBJ_EXPORTS=1 expect "PE: llvm-readobj --coff-exports alone exiting non-zero FAILS" FAIL run --target "$windows" "$dir/a.dll"
  STUB_NM='_CCCrypt U' STUB_FAIL_NM=1 expect "archive: nm exiting non-zero with nothing on stderr FAILS" FAIL run --target "$apple" "$dir/a.a"
  STUB_NM='_CCCrypt U' STUB_STDERR="$dir/a.a[empty.o]: no symbols" expect "archive: nm exiting 1 over a member with no symbols PASSES" PASS run --target "$apple" "$dir/a.a"
  STUB_NM='_CCCrypt U' STUB_STDERR="$dir/a.a: truncated or malformed archive" expect "archive: nm exiting 1 with another diagnostic FAILS" FAIL run --target "$apple" "$dir/a.a"
  READELF="$dir/absent-readelf" expect "ELF: readelf absent FAILS" FAIL run --target "$linux" "$dir/a.so"

  # The objdump fallback, used when llvm-readobj is absent.
  local objdump_clean='	DLL Name: KERNEL32.dll
	vma:  Hint/Ord Member-Name Bound-To
	1a2b3c  1234  GetLastError

	DLL Name: ntdll.dll

[Ordinal/Name Pointer] Table
	[   0] napi_register_module_v1'
  READOBJ="$dir/absent-readobj" OBJDUMP="$dir/objdump" STUB_OBJDUMP="$objdump_clean" expect "objdump fallback: a PE image importing listed DLLs PASSES" PASS run --target "$windows" "$dir/a.dll"
  READOBJ="$dir/absent-readobj" OBJDUMP="$dir/objdump" STUB_OBJDUMP="$objdump_clean"$'\n\tDLL Name: libcrypto-3-x64.dll' expect "objdump fallback: a PE image importing libcrypto-3-x64.dll FAILS" FAIL run --target "$windows" "$dir/a.dll"
  READOBJ="$dir/absent-readobj" OBJDUMP="$dir/objdump" STUB_OBJDUMP="${objdump_clean/GetLastError/EVP_DigestInit}" expect "objdump fallback: a PE image importing EVP_DigestInit FAILS" FAIL run --target "$windows" "$dir/a.dll"
  READOBJ="$dir/absent-readobj" OBJDUMP="$dir/objdump" STUB_OBJDUMP="${objdump_clean/napi_register_module_v1/OPENSSL_init_ssl}" expect "objdump fallback: a PE image exporting OPENSSL_init_ssl FAILS" FAIL run --target "$windows" "$dir/a.dll"
  READOBJ="$dir/absent-readobj" OBJDUMP="$dir/objdump" STUB_OBJDUMP="$objdump_clean" STUB_FAIL_OBJDUMP=1 expect "PE: objdump exiting non-zero FAILS" FAIL run --target "$windows" "$dir/a.dll"
  READOBJ="$dir/absent-readobj" expect "PE: no import lister on PATH FAILS" FAIL run --target "$windows" "$dir/a.dll"

  # The arguments each lister receives.
  : > "$dir/args"; run --target "$linux" "$dir/a.so" >/dev/null 2>&1 || true
  expect "ELF undefined symbols are read from the dynamic table (nm -D --undefined-only)" PASS grep -qx -- "-D --undefined-only $dir/a.so" "$dir/args"
  expect "ELF exported symbols are read from the dynamic table (nm -D --defined-only)" PASS grep -qx -- "-D --defined-only $dir/a.so" "$dir/args"
  : > "$dir/args"; run --target "$apple" "$dir/fat.dylib" >/dev/null 2>&1 || true
  expect "a Mach-O image's undefined symbols are listed with --arch=all" PASS grep -qx -- "-u --arch=all $dir/fat.dylib" "$dir/args"
  expect "a Mach-O image's global definitions are listed with --arch=all" PASS grep -qx -- "-g --defined-only --arch=all $dir/fat.dylib" "$dir/args"
  local fat_ok="$dir/fat.a(a.o) (for architecture x86_64):
_EVP_x U 0 0

$dir/fat.a(b.o) (for architecture x86_64):
_CCCrypt U 0 0

$dir/fat.a(a.o) (for architecture arm64):
_CCCrypt U 0 0
_uniffi_x T 0 0"
  : > "$dir/args"; STUB_NM="$fat_ok" run --target "$apple" "$dir/fat.a" >/dev/null 2>&1 || true
  expect "a universal archive is listed with --arch=all" PASS grep -qx -- "-g -P --arch=all $dir/fat.a" "$dir/args"
  : > "$dir/args"; STUB_NM='_CCCrypt U' run --target "$apple" "$dir/a.a" >/dev/null 2>&1 || true
  expect "a thin archive is listed without --arch" PASS grep -qx -- "-g -P $dir/a.a" "$dir/args"
  STUB_NM="${fat_ok/_EVP_x U/_CCCrypt U}" expect "a universal archive whose slices need no OpenSSL PASSES" PASS run --target "$apple" "$dir/fat.a"
  STUB_NM="$fat_ok" expect "a universal archive whose x86_64 slice leaves _EVP_x undefined FAILS" FAIL run --target "$apple" "$dir/fat.a"
  STUB_NM="${fat_ok/_EVP_x U/_CCCrypt U}"$'\n_OSSL_x T 0 0' expect "a universal archive whose arm64 slice defines _OSSL_x FAILS" FAIL run --target "$apple" "$dir/fat.a"

  # Packages, directories and the argument list.
  expect "a directory is read by content, so a library under any name is checked" PASS run --target "$linux" "$dir/pkg"
  STUB_READELF="$clean_elf"$'\n 0x1 (NEEDED) Shared library: [libcrypto.so.3]' expect "a directory holding a bad library under another name FAILS" FAIL run --target "$linux" "$dir/pkg"
  expect "a run whose only path is a directory holding no machine code FAILS" FAIL run --target "$linux" "$dir/empty"
  STUB_READELF="$android_elf" expect "a Java class file in a package beside a library is not read as a universal Mach-O image, and PASSES" PASS run --target "$android" "$dir/jar"
  STUB_READELF="$android_elf" expect "a Java class file named on the command line FAILS, because it is no format this check reads" FAIL run --target "$android" "$dir/A.class" "$dir/a.so"
  expect "a text file named on the command line FAILS, even beside a library" FAIL run --target "$linux" "$dir/a.txt" "$dir/a.so"
  expect "text files alone FAIL" FAIL run --target "$linux" "$dir/a.txt"

  # Every universal (fat) Mach-O magic is read, slice by slice.
  expect "fat magic cafebabe (big-endian, 32-bit) is read as Mach-O and PASSES clean" PASS run --target "$apple" "$dir/fat.dylib"
  expect "fat magic cafebabf (big-endian, 64-bit) is read as Mach-O and PASSES clean" PASS run --target "$apple" "$dir/fat64.dylib"
  expect "fat magic bebafeca (little-endian, 32-bit) is read as Mach-O and PASSES clean" PASS run --target "$apple" "$dir/fatle.dylib"
  expect "fat magic bfbafeca (little-endian, 64-bit) is read as Mach-O and PASSES clean" PASS run --target "$apple" "$dir/fat64le.dylib"
  for n in fat fat64 fatle fat64le; do
    STUB_OTOOL="$clean_macho"$'\n\t/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib (compatibility version 3.0.0, current version 3.0.0)' \
      expect "$n.dylib loading libcrypto.3.dylib FAILS, so its slices are read" FAIL run --target "$apple" "$dir/$n.dylib"
  done
  STUB_OTOOL="$clean_macho"$'\n\t/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib (compatibility version 3.0.0, current version 3.0.0)' \
    expect "a 64-bit universal image loading libcrypto inside a directory beside a clean one FAILS" FAIL run --target "$apple" "$dir/xcf"
  expect "a directory holding a clean image, a 64-bit universal image and a plist PASSES" PASS run --target "$apple" "$dir/xcf"
  expect "a universal file mixing an archive slice and an image slice FAILS" FAIL run --target "$apple" "$dir/fatmixed.dylib"
  expect "a universal file whose second slice is not Mach-O FAILS" FAIL run --target "$apple" "$dir/fattext.dylib"
  expect "a universal file whose slice lies past its end FAILS" FAIL run --target "$apple" "$dir/fatpast.dylib"
  expect "a Mach-O-family word no format takes FAILS when named" FAIL run --target "$apple" "$dir/odd.dylib"
  cp "$dir/odd.dylib" "$dir/xcf/odd.dylib"
  expect "a Mach-O-family word no format takes FAILS inside a directory" FAIL run --target "$apple" "$dir/xcf"
  rm -f "$dir/xcf/odd.dylib"
  if command -v python3 >/dev/null 2>&1; then
    python3 -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "w"); z.write(sys.argv[2], "pkg/_core.so"); z.write(sys.argv[3], "pkg/x.py"); z.close()' "$dir/a.whl" "$dir/a.so" "$dir/a.txt"
    expect "a wheel whose extension is clean PASSES" PASS run --target "$linux" "$dir/a.whl"
    STUB_NM_DEFINED="$clean_nm_def"$'\n0000000000002000 T EVP_EncryptInit_ex' expect "a wheel whose extension exports EVP_EncryptInit_ex FAILS" FAIL run --target "$linux" "$dir/a.whl"
    python3 -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "w"); z.write(sys.argv[2], "classes.txt"); z.close()' "$dir/b.aar" "$dir/a.txt"
    expect "a package holding no machine code FAILS" FAIL run --target "$android" "$dir/b.aar"
  else
    echo "   FAIL — python3 is not on PATH to build the ZIP cases"; failures=$((failures + 1))
  fi
  expect "a missing file FAILS" FAIL run --target "$linux" "$dir/absent.so"
  expect "an empty argument list FAILS" FAIL run --target "$linux"
  expect "a missing --target FAILS" FAIL run "$dir/a.so"
  expect "one bad library among good ones FAILS" FAIL run --target "$linux" "$dir/a.so" "$dir/a.a"

  [[ "$failures" -eq 0 ]] && echo "   SELF-TEST: all passed." && return 0
  echo "   SELF-TEST: $failures failed."; return 1
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
else
  run "$@"
fi
