# Diagram palette

The top row comes from the [bpf-ninja logo](../icons/bpf-ninja/logo-b.svg).
The bottom row uses the [home page colors](../website/home.css).
Use the brighter colors for accents and the darker colors for text on white.

![bpf-ninja color names and hex values](svg/ninja-palette.svg)

| Role | TikZ colors |
| --- | --- |
| Labels and lines | `ink` for text, `muted` and `slate` for secondary labels and connectors, `rulecolor` for dividers |
| Input and context | `blue` for labels, `ninjaBlue` and `ninjaCyan` for accents |
| Selected value or result | `teal` for labels, `ninjaMint` for accents |
| Other outcomes | `amber` for a warning or a failed comparison, `violet` and `green` for additional categories |

Use labels or shapes to show what the colors mean. Keep explanations in the
guide so the Japanese and English pages can share a diagram.

## Draw a figure

Put the TikZ source in [tikz](tikz). Load [guide-style.inc](tikz/guide-style.inc)
for the palette, arrows and text styles. For a diagram with its own styles,
load [ninja-palette.inc](tikz/ninja-palette.inc) directly.

```tex
\documentclass[tikz,border=6pt]{standalone}
\usepackage{fontspec}
\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[code,text=teal,fill=ninjaMint!15,inner sep=6pt] {status.ret};
\end{tikzpicture}
\end{document}
```

Run `make figures` at the repository root and commit the generated SVGs with
the source. The [swatches](tikz/ninja-palette.tex) read their names and hex
values from the same palette as the diagrams.

The Docker image includes the fonts for the capture points and gated capture
diagrams. If you run `make figures-local`, install Open Sans, DejaVu Sans Mono and
[Source Han Sans JP](https://github.com/adobe-fonts/source-han-sans/releases/tag/2.005R)
(Regular and Bold from `17_SourceHanSansJP.zip`).
The SVG files store glyph outlines, so readers need no local fonts.
