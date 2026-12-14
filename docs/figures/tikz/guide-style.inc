% Shared palette for the bilingual overview figures.
\usetikzlibrary{arrows.meta}
\definecolor{ink}{HTML}{142845}
\definecolor{muted}{HTML}{435A75}
\definecolor{rulecolor}{HTML}{CDDAE9}
\definecolor{blue}{HTML}{1556C7}
\definecolor{teal}{HTML}{006F64}
\definecolor{amber}{HTML}{A44B00}
\definecolor{violet}{HTML}{663FA3}
\tikzset{
  guide/.style={font=\sffamily,text=ink,every node/.style={inner sep=0pt}},
  title/.style={anchor=west,font=\sffamily\bfseries\large},
  sub/.style={anchor=west,text=muted},
  code/.style={font=\ttfamily},
  flow/.style={-{Stealth[length=2.2mm]},draw=muted,line width=.95pt},
  panel/.style={rounded corners=4pt,fill=ink!4},
}
