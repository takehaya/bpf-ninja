# Diagram palette

The top row comes from the [bpf-ninja logo](../icons/bpf-ninja/logo-b.svg).
The bottom row uses the [home page colors](../website/home.css).
Use the home page colors for the guide diagrams.

![bpf-ninja color names and hex values](svg/ninja-palette.svg)

| Role | TikZ colors |
| --- | --- |
| Labels and lines | `ink` for text, `muted` and `slate` for secondary labels and connectors, `rulecolor` for dividers |
| Input or main path | `indigo` |
| Selected value or result | `bamboo` |
| Alternate path or second example | `aubergine` |
| Warning or failed comparison | `vermilion` |

Use labels or shapes to show what the colors mean. Keep explanations in the
guide so the Japanese and English pages can share a diagram.

## Draw a figure

Put the TikZ source in [tikz](tikz). Load [guide-style.inc](tikz/guide-style.inc)
for the fonts, palette, arrows and text styles. For a diagram with its own
styles, load [guide-theme.inc](tikz/guide-theme.inc) directly.
Use `luatexja-fontspec` for diagrams with Japanese labels and `fontspec`
for diagrams with only Latin text. For a translated diagram, put the layout
in a shared include and select the labels with `\figlang`, as in
[the VLAN diagram](tikz/tc-vlan-reinsert.inc).

```tex
\documentclass[tikz,border=6pt]{standalone}
\usepackage{fontspec}
\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[code,text=bamboo,fill=bamboo!10,inner sep=6pt] {status.ret};
\end{tikzpicture}
\end{document}
```

Run `make figures` at the repository root and commit the generated SVGs with
the source. The [swatches](tikz/ninja-palette.tex) read their names and hex
values from the same palette as the diagrams.

The Docker image includes the fonts for all guide diagrams.
If you run `make figures-local`, install Open Sans, DejaVu Sans Mono and
[Source Han Sans JP](https://github.com/adobe-fonts/source-han-sans/releases/tag/2.005R)
(Regular and Bold from `17_SourceHanSansJP.zip`).
The SVG files store glyph outlines, so readers need no local fonts.
