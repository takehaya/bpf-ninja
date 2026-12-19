% One language-neutral diagram. Keep both published SVG names working.
\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide,heading/.style={font=\sffamily\bfseries\Large}]
  \fill[panel] (0,0) rectangle (17,-1.95);
  \foreach \x/\label/\counter in {1.64/Probe/selected,10.66/Reader/consumed,15.37/Writer/written}{
    \node[heading] at (\x,-.64) {\label};
    \node[font=\ttfamily\large,text=muted] at (\x,-1.35) {\counter};
  }
  \foreach \x in {2.99,7.96,12.32} \draw[flow] (\x,-.96) -- ++(1.31,0);
  \foreach \i in {0,...,7}
    \filldraw[fill=white,draw=muted!62,rounded corners=1pt]
      (4.65+\i*.38,-.90) rectangle ++(.31,.55);
  \foreach \i in {0,...,3}
    \fill[indigo!88,rounded corners=1pt] (4.65+\i*.38,-.90) rectangle ++(.31,.55);
  \node[font=\sffamily\large] at (6.13,-1.39) {Ring buffer};
  % Common scales let the three peaks be compared without implying measured rates.
  \draw[flow] (.19,-3.21) -- (.19,-2.44);
  \node[anchor=west,font=\sffamily\large] at (.47,-2.86) {Backlog};
  \draw[muted,dashed,line width=1pt] (6.74,-2.86) -- ++(1.1,0);
  \node[anchor=west,font=\sffamily\large] at (8.12,-2.86) {Capacity};
  \node[anchor=east,font=\sffamily\large] at (15.26,-2.86) {Time};
  \draw[flow] (15.52,-2.86) -- (16.87,-2.86);
  \newcommand{\trace}[4]{
    \begin{scope}[shift={(#1,-6.68)}]
      \foreach \x in {1.26,2.52,3.78} \draw[ink!10] (\x,0) -- (\x,2.92);
      \foreach \y in {.73,1.46,2.19} \draw[ink!10] (0,\y) -- (5.04,\y);
      \fill[#2!13] (0,0) -- #4 |- (0,0);
      \draw[muted!65,line width=.9pt] (0,2.92) |- (5.04,0);
      \draw[muted,dashed,line width=1pt] (0,2.92) -- (5.04,2.92);
      \draw[#2,line width=1.65pt,line join=round] #4;
      \node[heading,text=#2] at (2.52,-.72) {#3};
    \end{scope}}
  \trace{.16}{bamboo}{Light}
    {(0,.18)--(.52,.37)--(.99,.16)--(1.8,.47)--(2.4,.22)--(2.93,.53)--(3.75,.15)--(4.42,.34)--(5.04,.19)}
  \trace{5.98}{indigo}{Burst}
    {(0,.16)--(.94,.31)--(1.65,2.56)--(2.07,2.41)--(3.55,.32)--(4.29,.46)--(5.04,.18)}
  \trace{11.8}{vermilion}{Overload}
    {(0,.23)--(.8,.65)--(1.52,1.94)--(2.42,2.92)--(2.88,2.69)--(3.13,2.92)--(3.83,2.92)--(4.13,2.68)--(4.35,2.92)--(5.04,2.92)}
  \foreach \x in {14.22,15.12,15.46,16.33,16.69}
    \fill[vermilion] (\x,-3.76) circle (.074);
\end{tikzpicture}
\end{document}
