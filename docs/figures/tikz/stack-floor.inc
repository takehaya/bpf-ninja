% The lower two rows magnify the same final 80 bytes. Offsets are relative to R10.
\input{docs/figures/tikz/guide-theme.inc}
\begin{document}
\sffamily
\begin{tikzpicture}[
  y=-1cm,text=ink,every node/.style={inner sep=0pt},
  heading/.style={anchor=west,font=\large\bfseries},
  offset/.style={font=\ttfamily,text=muted},
  block/.style={font=\large\bfseries,text=white}
]
\node[heading] at (0,0) {\figlang{スタックの末尾 80 B}{Last 80 B of the stack}};
\node[anchor=east,text=muted] at (16.4,0) {3 slots $\times$ 8 B = 24 B};
\fill[indigo!10] (.4,.72) rectangle (16,1.38);
\fill[indigo] (13.5625,.72) rectangle (16,1.38);
\node[offset] at (2.10,1.05) {R10 (0)};
\node[text=indigo,font=\bfseries] at (8.2,1.05) {512 B};
\node[text=white,font=\bfseries] at (14.78,1.05) {80 B};
\draw[slate,dashed] (13.5625,1.4) -- (.4,2.21) -- (16,2.21) -- (16,1.4);
% The function can extend up to the floor. Each green cell is a saved value.
\foreach \y/\slots/\floor/\limit in {4.12/3/-456/6,8.02/7/-488/10}{
  \begin{scope}[shift={(.4,\y)},x=1.56cm]
    \fill[indigo] (0,0) rectangle (\slots,1.25);
    \node[block] at (.5*\slots,.625) {\figlang{元の関数}{Function}};
    \foreach \i in {1,2,3}{
      \fill[bamboo] (\slots+\i-.975,0) rectangle (\slots+\i-.025,1.25);
      \node[block] at (\slots+\i-.5,.625) {8 B};
    }
    \draw[rulecolor] (0,-.17) -- (10,-.17);
    \foreach \i in {0,...,10} \draw[slate] (\i,-.29) -- (\i,-.05);
    \node[offset,anchor=west] at (0,-.57) {-432};
    \node[offset,anchor=east] at (10,-.57) {-512};
    \node[offset,text=bamboo,font=\ttfamily\bfseries] at (\slots,-.57) {floor \floor};
    \draw[bamboo,line width=1.3pt] (\slots,-.32) -- (\slots,1.35);
    \draw[ink,line width=1pt] (\limit,-.32) -- (\limit,1.35);
  \end{scope}
}
\node[heading] at (0,2.81) {\figlang{32 B 丸め}{32 B rounding}};
\node[anchor=east,text=muted] at (16.4,2.81) {\figlang{Linux 6.1・インタプリタ・不明}{Linux 6.1 / interpreter / unknown}};
\node[offset] at (9.76,3.55) {-480};
\fill[vermilion!11] (9.78,4.12) rectangle (16,5.37);
\node[text=vermilion,font=\large\bfseries] at (12.88,4.745) {hook\enspace 32 B};
\draw[rulecolor] (0,6.03) -- (16.4,6.03);
\node[heading] at (0,6.71) {\figlang{16 B 丸め}{16 B rounding}};
\node[anchor=east,text=muted] at (16.4,6.71) {Linux 6.9+ JIT\quad / \quad hook 0 B};
\end{tikzpicture}
\end{document}
