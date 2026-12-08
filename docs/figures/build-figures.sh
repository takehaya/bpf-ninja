#!/bin/sh
set -eu
# Run from the repository root; the checked-in SVGs are used by GitHub and mdBook.
mkdir -p docs/figures/svg
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for source in docs/figures/tikz/*.tex; do
  [ -f "$source" ] || continue
  name=${source##*/}
  name=${name%.tex}
  if ! lualatex -interaction=nonstopmode -halt-on-error \
      -output-directory="$tmp" "$source" > "$tmp/$name.output"; then
    cat "$tmp/$name.output" >&2
    exit 1
  fi
  pdftocairo -svg "$tmp/$name.pdf" "$tmp/$name.svg"
  sed -i 's/[[:space:]]*$//' "$tmp/$name.svg"
  cp "$tmp/$name.svg" "docs/figures/svg/$name.svg"
done
