#!/bin/sh

# Generates the runtime/ dir to execute tests for meson

# Not to be run manually!

set -eu

# Portable replacement for GNU 'realpath -s': absolute path of an existing
# directory, without resolving symlinks. NetBSD realpath has no -s.
abspath() {
    (cd "$1" && pwd -L)
}

# Portable replacement for 'grep -Pazo ... | grep -Pao ...' (NetBSD grep
# has no -P): print the quoted strings in a meson list, one per line.
# Usage: extract_list <variable-name> <meson.build>
extract_list() {
    awk -v name="$1" '
        $0 ~ "^[[:space:]]*" name "[[:space:]]*=" { inlist = 1 }
        inlist {
            line = $0
            while (match(line, /'\''[^'\'']*'\''/)) {
                print substr(line, RSTART + 1, RLENGTH - 2)
                line = substr(line, RSTART + RLENGTH)
            }
            if (index($0, "]")) exit
        }' "$2"
}

SOURCEROOT=$(abspath "$1")
BUILDROOT=$(abspath "$2")
OUTPUT=$(abspath "$3")/runtime

rm -rf "$OUTPUT"
mkdir -p "$OUTPUT/modules/autoload"
mkdir "$OUTPUT/bin"
mkdir "$OUTPUT/help"

ln -s "$BUILDROOT/authd/authd" "$OUTPUT/bin/authd"
ln -s "$BUILDROOT/bandb/bandb" "$OUTPUT/bin/bandb"
ln -s "$BUILDROOT/ssld/ssld" "$OUTPUT/bin/ssld"

cp -r "$SOURCEROOT/help/opers" "$OUTPUT/help"
cp -r "$SOURCEROOT/help/users" "$OUTPUT/help"

"$SOURCEROOT/help/make_index.SH" "$SOURCEROOT/help" "$OUTPUT/help"

extract_list user_symlinks "$SOURCEROOT/help/meson.build" |
while read -r link; do
    ln -s "$OUTPUT/help/opers/$link" "$OUTPUT/help/users/$link"
done

extract_list core_modules "$SOURCEROOT/modules/meson.build" |
while read -r link; do
    ln -s "$BUILDROOT/modules/$link.so" "$OUTPUT/modules/$link.so"
done

extract_list autoload_modules "$SOURCEROOT/modules/meson.build" |
while read -r link; do
    ln -s "$BUILDROOT/modules/$link.so" "$OUTPUT/modules/autoload/$link.so"
done

cp "$SOURCEROOT"/tests/*.conf "$3"

echo "Hello World!" > "$OUTPUT/motd"
