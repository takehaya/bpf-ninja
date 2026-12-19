\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[title] at (0,0) {\figlang{同じ 3 要素で比べる any と all}{How any and all read the same three segments}};
  \node[anchor=east,code] at (17,0) {addr == fc00::1};
  \node[sub] at (0,-1.1) {\texttt{srv6.segments}};
  \foreach \i/\x/\ip in {0/4.75/2,1/8.24/1,2/11.73/3}{
    \node[code,text=muted] at (\x,-.78) {[\i]};
    \node[code] at (\x,-1.36) {fc00::\ip};
    \draw[rulecolor,dashed] (\x,-1.83) -- (\x,-5.48);
  }
  \node[text=muted] at (15.58,-1.1) {\figlang{判定}{Result}};
  \draw[rulecolor] (0,-1.83) -- (17,-1.83);
  \foreach \y/\op/\c/\val in {-2.84/any/bamboo/true,-4.61/all/vermilion/false}{
    \node[title,text=\c] at (0,\y) {\texttt{\op}};
    \draw[flow] (1.39,\y) -- (3.08,\y);
    \fill[\c,rounded corners=4pt] (14.31,\y-.49) rectangle ++(2.54,.98);
    \node[font=\ttfamily\bfseries\large,text=white] at (15.58,\y) {\val};
  }
  \newcommand{\cellbox}[4]{
    \filldraw[fill=#3!8,draw=#3!70,rounded corners=3pt] (#1-1.38,#2-.49) rectangle ++(2.76,.98);
    \node[text=#3] at (#1,#2) {#4};}
  \cellbox{4.75}{-2.84}{indigo}{\figlang{不一致}{Miss}}
  \cellbox{8.24}{-2.84}{bamboo}{\figlang{一致}{Match}}
  \cellbox{4.75}{-4.61}{vermilion}{\figlang{不一致}{Miss}}
  \draw[flow] (6.18,-2.84) -- (6.8,-2.84);
  \foreach \x/\y in {11.73/-2.84,8.24/-4.61,11.73/-4.61}{
    \filldraw[fill=white,draw=rulecolor,dashed,rounded corners=3pt] (\x-1.38,\y-.49) rectangle ++(2.76,.98);
    \node[text=muted] at (\x,\y) {\figlang{読まない}{Skip}};
  }
  \draw[flow,draw=bamboo,rounded corners=3pt] (8.24,-3.33) -- ++(0,-.34) -| (15.58,-3.33);
  \draw[flow,draw=vermilion,rounded corners=3pt] (4.75,-5.1) -- ++(0,-.43) -| (15.58,-5.1);
  \node[title] at (0,-6.35) {\figlang{同じ短絡評価を生成する 2 つの方法}{Two ways to implement short-circuit evaluation}};
  \foreach \x/\c in {0/indigo,8.66/aubergine}
    \fill[\c!6,rounded corners=3pt] (\x,-6.86) rectangle ++(8.34,-3.53);
  \node[anchor=west,text=indigo,font=\sffamily\bfseries] at (.33,-7.4)
    {\figlang{静的な展開}{Static unrolling}};
  \foreach \x/\i in {1.38/0,4.13/1,6.88/2}
    \node[code,draw=indigo,fill=white,rounded corners=2pt,inner sep=4pt] at (\x,-8.54) {test[\i]};
  \foreach \x in {2.25,5} \draw[flow] (\x,-8.54) -- ++(1,0);
  \node[anchor=west] at (.33,-9.77)
    {\figlang{添字ごとに比較命令を並べる。}{Emit one test for each index.}};
  \node[anchor=west,text=aubergine,font=\sffamily\bfseries] at (8.99,-7.4) {\texttt{bpf\_loop}};
  \node[code,draw=aubergine,fill=white,rounded corners=2pt,inner sep=4pt] at (11,-8.54) {callback(i)};
  \draw[flow] (12.37,-8.54) -- (13.63,-8.54);
  \node[code] at (15.05,-8.54) {flag = 1};
  \draw[flow,draw=aubergine,rounded corners=2pt] (12.31,-8.54) -- ++(0,-.57) -| (9.66,-8.54);
  \node[anchor=west] at (8.99,-9.77)
    {\figlang{判定が決まればフラグを立てて終了。}{Set the flag and stop on a decisive test.}};
\end{tikzpicture}
\end{document}
