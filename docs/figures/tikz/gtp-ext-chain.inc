% A four-byte extension precedes the PDU Session Container in this example.
\usetikzlibrary{arrows.meta}
\input{docs/figures/tikz/guide-theme.inc}
\begin{document}
\sffamily
\begin{tikzpicture}[
  y=-1cm,text=ink,every node/.style={inner sep=0pt},
  labelcode/.style={font=\large\ttfamily\bfseries,anchor=west},
  cell/.style={font=\ttfamily,rounded corners=3pt,minimum height=1.17cm},
  next/.style={cell,minimum width=5.23cm,fill=indigo,text=white},
  flow/.style={-{Stealth[length=2.8mm]},line width=1.3pt,rounded corners=6pt,draw=indigo}
]
\node[labelcode] at (0,0) {gtp.opt};
\node[anchor=east,text=muted] at (16.4,0) {GTP-U\quad / \quad E = 1};
\node[cell,minimum width=6.02cm,fill=ink!6] at (3.01,1.14) {seq};
\node[cell,minimum width=4.84cm,fill=ink!6] at (8.60,1.14) {npdu};
\node[next] at (13.79,1.14) {next\_ext};
% Each arrow points from a type field to the extension it describes.
\foreach \i/\y/\c in {0/3.22/indigo,1/6.44/bamboo}{
  \begin{scope}[shift={(0,\y)}]
    \node[labelcode,text=\c] at (0,0) {gtp.exts[\i]};
    \draw[flow,draw=\c] (13.79,-1.36) -- (13.79,0) -- (3.42,0);
    \node[cell,fill=ink!6,minimum width=4.04cm] at (2.02,1.14) {ext\_length = 1};
    \node[cell,fill=\c!9,text=\c,minimum width=6.82cm] at (7.61,1.14) {ext\_type\enspace (2 B)};
  \end{scope}
}
\node[next,fill=bamboo] at (13.79,4.36) {next\_ext = 0x85};
\node[fill=white,inner sep=3pt,font=\bfseries,text=bamboo] at (8.6,6.44) {PDU Session Container};
\node[next,fill=muted] at (13.79,7.58) {next\_ext = 0x00};
\draw[flow,draw=muted] (13.79,8.26) -- (13.79,9.01);
\node[font=\bfseries,text=muted] at (13.79,9.43) {\figlang{連鎖の終わり}{End of chain}};
\draw[flow,draw=bamboo] (7.61,8.26) -- (7.61,9.01);
\node[font=\bfseries,text=bamboo] at (7.61,9.43) {PDU type = 1\qquad QFI = 9};
\end{tikzpicture}
\end{document}
