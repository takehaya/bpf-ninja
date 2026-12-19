% Package and register names are shared by the Japanese and English guides.
\input{docs/figures/tikz/guide-style.inc}
\tikzset{
  internals/.style={guide,y=-1cm,flow/.append style={line width=1.1pt}},
  lane/.style={anchor=west,font=\large\bfseries,text=#1},
  note/.style={anchor=east,text=muted},
  block/.style={rounded corners=3pt,minimum height=1.04cm,
    fill=#1!8,text=#1,font=\bfseries},
  solid/.style={block=#1,fill=#1,text=white},
  link/.style={flow,draw=#1,rounded corners=5pt},
  mono/.style={font=\ttfamily},
  monohead/.style={font=\ttfamily\bfseries}
}
