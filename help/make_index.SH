#!/bin/sh

# Generate help index files. Portable POSIX sh/awk only: no GNU or BSD
# specific options (the old version used 'column -c 65 -x', whose flags
# differ between GNU, BSD and other column implementations).

set -eu

SOURCE="$1"

: "${DESTDIR:=/}"

OUTPUT="${DESTDIR%/}/${2#/}"

echo "Writing help indexes to $OUTPUT from $SOURCE"

# Print words from stdin in columns across the page, max 65 wide,
# like 'column -c 65 -x'.
format_columns() {
    awk '
        { words[++n] = $0; if (length($0) > max) max = length($0) }
        END {
            if (n == 0) exit
            width = max + 2
            cols = int(65 / width)
            if (cols < 1) cols = 1
            for (i = 1; i <= n; i++) {
                printf "%-*s", width, words[i]
                if (i % cols == 0 || i == n) printf "\n"
            }
        }'
}

build_index() {
    # $1 = subdir (users/opers), $2 = title, rest = extra entries
    subdir="$1"
    title="$2"
    shift 2
    index="$OUTPUT/$subdir/index"
    mkdir -p "$OUTPUT/$subdir"
    rm -f "$index.tmp"
    for help in "$SOURCE/$subdir/"*; do
        if [ -f "$help" ]; then
            basename "$help" >> "$index.tmp"
        fi
    done
    for link in "$@"; do
        echo "$link" >> "$index.tmp"
    done
    echo "$title" > "$index"
    echo '' >> "$index"
    if [ -f "$index.tmp" ]; then
        LC_ALL=C sort -u "$index.tmp" | LC_ALL=C tr 'a-z' 'A-Z' |
            format_columns >> "$index"
        rm -f "$index.tmp"
    fi
}

build_index users 'Help topics available to users:' \
    topic accept admin names links away whowas version kick who invite \
    quit join list nick oper part time credits motd userhost users whois \
    ison lusers user help pass error challenge knock ping pong map trace \
    chantrace extban monitor batch

build_index opers 'Help topics available to opers:'
