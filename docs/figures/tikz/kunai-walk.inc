\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[title] at (0,0) {\figlang{同じ層を繰り返す場合と、層の中をたどる場合}{Repeating a layer vs. walking the elements inside one layer}};
  \node[anchor=west,text=muted] at (0,-.72)
    {\figlang{どちらも次のヘッダーの開始位置を探す。箱の幅はバイト数と無関係。}
     {Both find where the next header begins. Box widths are not to scale.}};
  \newcommand{\field}[6]{
    \filldraw[fill=#4!8,draw=#4!55,rounded corners=2pt] (#1,#2) rectangle ++(#3,-1.55);
    \node[code,text=#4] at (#1+.5*#3,#2-.48) {#5};
    \node[font=\sffamily,text=#4] at (#1+.5*#3,#2-1.06) {#6};}
  \node[title,text=indigo] at (0,-1.68) {\figlang{MPLS のラベルを 3 枚読む}{Three MPLS labels}};
  \node[anchor=east,code] at (17,-1.68) {eth/mpls+/ipv4};
  \field{0}{-2.22}{2.37}{muted}{eth}{14 B}
  \foreach \x/\s in {2.5/0,6.2/0,9.9/1}{
    \field{\x}{-2.22}{3.57}{indigo}{mpls}{s = \s}
  }
  \field{13.60}{-2.22}{3.4}{bamboo}{ipv4}{\figlang{次の層}{Next layer}}
  \foreach \x in {4.285,7.985,11.685}
    \draw[flow,draw=indigo,rounded corners=3pt] (\x,-3.77) -- ++(0,-.48) -| (\x+3.55,-3.77);
  \node[text=indigo] at (6.06,-4.7) {\figlang{継続}{Continue}};
  \node[text=indigo] at (9.76,-4.7) {\figlang{継続}{Continue}};
  \node[text=bamboo] at (13.46,-4.7) {\figlang{終端}{End}};
  \node[sub] at (0,-5.42) {\figlang{各ラベルの s ビットが 1 になるまで、4 バイトずつ進む。}{Advance four bytes per label until the bottom-of-stack bit is set.}};
  \draw[rulecolor] (0,-6.02) -- (17,-6.02);
  \node[title,text=aubergine] at (0,-6.7) {\figlang{1 つの SRH にセグメントが 3 個}{Three segments inside one SRH}};
  \node[anchor=east,code] at (17,-6.7) {eth/ipv6/srv6/tcp};
  \field{0}{-7.36}{2.78}{muted}{eth/ipv6}{54 B}
  \field{2.91}{-7.36}{3.2}{aubergine}{last\_entry=2}{8 B}
  \foreach \x/\i in {6.24/0,8.69/1,11.14/2}{
    \field{\x}{-7.36}{2.32}{aubergine}{[\i]}{16 B}
  }
  \field{13.60}{-7.36}{3.4}{bamboo}{tcp}{\figlang{次の層}{Next layer}}
  \draw[aubergine,thick] (2.91,-9.09) -- ++(0,-.26) -| (13.46,-9.09);
  \node[text=aubergine] at (8.19,-9.86) {\figlang{SRH の長さ}{SRH length} $=8+3\times16=56$ B};
  \node[anchor=west,text=muted] at (0,-10.58)
    {\figlang{TLV がない例。セグメント数は \texttt{last\_entry + 1} で求める。}
      {Example without TLVs. The segment count is \texttt{last\_entry + 1}.}};
\end{tikzpicture}
\end{document}
