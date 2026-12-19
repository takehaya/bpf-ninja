\input{docs/figures/tikz/ninja-palette.inc}
% The Japanese entry points load luatexja-fontspec before this file.
\setsansfont{Open Sans}
\renewcommand{\familydefault}{\sfdefault}
\setmonofont{DejaVu Sans Mono}[Scale=0.95]
\ifdefined\setsansjfont
  \setsansjfont{SourceHanSansJP-Regular.otf}[BoldFont=SourceHanSansJP-Bold.otf]
  \renewcommand{\kanjifamilydefault}{\gtdefault}
\fi
