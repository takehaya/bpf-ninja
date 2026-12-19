% Same diagram in both languages. Keep both published SVG filenames.
\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide,
    expr/.style={font=\ttfamily\bfseries\LARGE},
    field/.style={font=\ttfamily\bfseries\Large},
    tick/.style={font=\ttfamily\Large,text=muted}]
  \node[expr,anchor=west] at (0,0)
    {\textcolor{indigo}{q->}\textcolor{bamboo}{target.pdr\_id}=3..9};
  \node[tick,anchor=east] at (14.4,0) {struct query};

  % One subdivision per byte. The next field starts at offset 12.
  \foreach \x/\offset in {.6/0,9/8,13.2/12}{
    \node[tick] at (\x,-.95) {+\offset};
    \draw[muted,line width=1pt] (\x,-1.29) -- ++(0,-.29);
  }
  \fill[indigo!6] (.6,-1.58) rectangle (9,-3.53);
  \fill[bamboo!15] (9,-1.58) rectangle (13.2,-3.53);
  \foreach \i in {0,...,7}{
    \fill[indigo!75] (.66+1.05*\i,-3.18) rectangle ++(.93,-.22);
  }
  \foreach \i in {8,...,11}
    \fill[bamboo] (.66+1.05*\i,-3.18) rectangle ++(.93,-.22);
  \draw[indigo!62,line width=.95pt] (.6,-1.58) rectangle (9,-3.53);
  \draw[bamboo,line width=1.4pt] (9,-1.58) rectangle (13.2,-3.53);
  \node[field,text=indigo] at (4.8,-2.03) {imsi};
  \node[tick] at (4.8,-2.73) {u64 / 8 B};
  \node[field,text=bamboo] at (11.1,-2.03) {target.pdr\_id};
  \node[tick] at (11.1,-2.73) {\_\_u32 / 4 B};
  \node[field,text=muted] at (13.93,-2.53) {\ldots};

  % A read returns 5. The endpoints of the interval are inclusive.
  \draw[flow,draw=bamboo,line width=1.4pt,rounded corners=5pt]
    (11.1,-3.55) -- (11.1,-4.18) -| (6.6,-4.77);
  \node[field,anchor=west] at (.6,-4.37) {pdr\_id};
  \draw[rulecolor,line width=3pt] (.6,-5.34) -- (13.8,-5.34);
  \draw[bamboo,line width=6pt] (4.2,-5.34) -- (11.4,-5.34);
  \foreach \i in {0,...,11}
    \fill[muted] (.6+1.2*\i,-5.34) circle (.053);
  \foreach \i in {3,9}
    \fill[bamboo] (.6+1.2*\i,-5.34) circle (.115);
  \foreach \i in {0,3,9,11}
    \node[tick] at (.6+1.2*\i,-5.97) {\i};
  \node[expr,fill=bamboo,circle,minimum size=.93cm,text=white] at (6.6,-5.34) {5};
\end{tikzpicture}
\end{document}
