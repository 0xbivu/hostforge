#!/bin/sh
# Compile and run only the bundled C bounds regression.
set -eu
cd "$(dirname "$0")"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
"${CLANG:-clang}" -std=c17 -Wall -Wextra -Werror -g -O1 -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all bounds.c -o "$scratch/bounds"
"$scratch/bounds"
