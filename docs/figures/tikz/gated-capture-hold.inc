% Follow one invocation in the first example, with --emit both.
\usetikzlibrary{arrows.meta}
\input{docs/figures/tikz/capture-fonts.inc}
\input{docs/figures/tikz/ninja-palette.inc}
\colorlet{outer}{indigo}
\colorlet{inner}{bamboo}
\colorlet{verdict}{vermilion}

\begin{document}
\sffamily
\begin{tikzpicture}[
  y=-1cm, text=ink, every node/.style={inner sep=0pt},
  stagenum/.style={circle,fill=ink,text=white,minimum size=7mm,font=\large\bfseries},
  heading/.style={anchor=west,font=\Large\bfseries},
  mono/.style={font=\large\ttfamily},
  flow/.style={-{Stealth[length=2.8mm]},line width=1.25pt,draw=slate,rounded corners=7pt},
  packet/.style={font=\large\bfseries,text=white},
]
% Reuse the two shapes so the saved copy is recognizable in the output.
\newcommand{\tcp}{
  \fill[inner,rounded corners=3pt] (0,-.52) rectangle (2.65,.52);
  \node[packet] at (.88,0) {\strut TCP};
  \foreach \x in {1.75,2,2.25}
    \fill[white!55!inner,rounded corners=.6pt] (\x,-.21) rectangle ++(.115,.42);
}
\newcommand{\encap}{
  \fill[outer,rounded corners=3pt] (0,-.52) rectangle (3.25,.52);
  \node[packet] at (1.625,0) {\strut UDP 6081};
  \begin{scope}[xshift=3.35cm]\tcp\end{scope}
}

% The packet continues through the program while its entry copy waits.
\node[stagenum] at (.35,0) {1};
\node[heading] at (.95,0) {\figlang{入口}{Entry}};
\node[mono,text=muted,anchor=east] at (6,0) {fentry};
\node[stagenum] at (10.75,0) {2};
\node[heading] at (11.35,0) {\figlang{出口}{Exit}};
\node[mono,text=muted,anchor=east] at (16.4,0) {fexit};
\begin{scope}[shift={(0,1.38)}]\encap\end{scope}
\draw[flow] (6.22,1.38) -- (10.18,1.38);
\node[font=\large\bfseries] at (8.2,.93) {XDP};
\node[text=muted] at (8.2,1.87) {\figlang{デカプセル化}{Decapsulate}};
\begin{scope}[shift={(10.4,1.38)}]\tcp\end{scope}
\node[mono,text=verdict] at (14.87,1.38) {XDP\_DROP};

% The saved copy and the exit verdict must belong to the same invocation.
\draw[flow,draw=outer] (3,2.05) -- (3,2.77);
\foreach \y in {4.22,4.06,3.9}
  \filldraw[rounded corners=3pt,draw=outer,fill=outer!6,line width=.8pt]
    (1,\y) rectangle ++(4,-.97);
\node[text=outer,font=\large\bfseries] at (3,3.415) {\figlang{コピーを保持}{Hold a copy}};
\draw[flow,draw=outer] (3,4.37) -- (3,5.05) -- (5.26,5.05);
\draw[draw=inner,line width=1pt,rounded corners=3pt]
  (10.4,2.14) -- (10.4,2.40) -- (16.4,2.40) -- (16.4,2.14);
\draw[flow,draw=inner] (13.4,2.40) -- (13.4,5.05) -- (11.14,5.05);
\fill[inner!8,rounded corners=5pt] (5.42,4.13) rectangle (10.98,5.97);
\foreach \y in {4.69,5.41}
  \draw[draw=inner,line width=1.65pt,line cap=round,line join=round]
    (5.86,\y) -- ++(.13,.13) -- ++(.24,-.29);
\node[anchor=west,font=\bfseries] at (6.48,4.69) {\figlang{同じ呼び出し}{Same invocation}};
\node[anchor=west,font=\bfseries] at (6.48,5.41) {\figlang{両方の条件に一致}{Both filters match}};
\draw[flow,draw=inner] (8.2,6.04) -- (8.2,6.9);

% With space in the ring buffer, the entry goes first. Both records share an ID.
\fill[outer!5,rounded corners=6pt] (0,7.04) rectangle (16.4,11.7);
\node[stagenum] at (.68,7.75) {3};
\node[heading] at (1.28,7.75) {\figlang{リングバッファに出力}{Ring buffer output}};
\node[mono,text=outer,anchor=east] at (15.93,7.75) {--emit both};
\draw[rulecolor] (.44,8.42) -- (15.96,8.42);
\draw[inner,line width=1.1pt,densely dotted] (10.63,9.31) -- (10.63,10.77);
\foreach \y/\record in {9.31/entry,10.77/exit}{
  \node[mono,anchor=west,text=muted] at (.5,\y) {\record};
  \node[mono,text=inner,fill=inner!10,rounded corners=3pt,minimum width=2.3cm,minimum height=.82cm] at (10.63,\y) {ID 42};
  \node[mono,text=verdict] at (14.22,\y) {XDP\_DROP};
}
\begin{scope}[shift={(2.6,9.31)}]\encap\end{scope}
\begin{scope}[shift={(5.95,10.77)}]\tcp\end{scope}
\end{tikzpicture}
\end{document}
