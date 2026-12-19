\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[title] at (0,0) {\figlang{2 つの IPv4 ヘッダーを区別する}{Distinguishing the two IPv4 headers}};
  \node[anchor=east,text=muted] at (17,0) {\texttt{resolve} $\rightarrow$ \texttt{ir.Program}};
  \fill[panel] (0,-.5) rectangle (17,-2.2);
  \node[anchor=west,code] at (.4,-1.05)
    {eth/\textcolor{indigo}{ipv4@outer}/udp/gtp/\textcolor{bamboo}{ipv4@inner}/tcp[\textcolor{aubergine}{dport==443}]};
  \node[anchor=west,code] at (.4,-1.67)
    {where \textcolor{indigo}{outer.dst} == \textcolor{bamboo}{inner.src}};

  \node[sub] at (0,-2.84) {\figlang{パケットを読む順序}{Packet order}};
  \draw[flow] (4.02,-2.84) -- (16.85,-2.84);
  \foreach \x/\w/\i/\proto/\c in {
      0/1.77/0/eth/muted,1.92/3.68/1/ipv4@outer/indigo,5.75/1.9/2/udp/muted,
      7.8/1.9/3/gtp/muted,9.85/3.68/4/ipv4@inner/bamboo,13.68/3.32/5/tcp/aubergine}{
    \filldraw[fill=\c!8,draw=\c!55,rounded corners=2pt] (\x,-3.37) rectangle ++(\w,-1.65);
    \node[code,text=\c] at (\x+.5*\w,-3.86) {\proto};
    \node[font=\sffamily\bfseries,text=\c] at (\x+.5*\w,-4.54) {[\i]};
  }
  \foreach \x/\id/\field/\c in {3.76/1/dst/indigo,11.69/4/src/bamboo,15.34/5/dport/aubergine}{
    \draw[flow,draw=\c] (\x,-5.02) -- ++(0,-.82);
    \node[code,text=\c] at (\x,-6.17) {[\id].\field};
  }
  \draw[indigo,thick] (4.67,-6.17) -- (7.11,-6.17);
  \draw[bamboo,thick] (8.34,-6.17) -- (10.78,-6.17);
  \node[font=\ttfamily\bfseries\large] at (7.73,-6.17) {==};
  \node[text=aubergine,code] at (15.34,-6.79) {== 443};
  \node[text=muted,code] at (7.73,-6.79) {Program.Where};
  \draw[rulecolor] (0,-7.38) -- (17,-7.38);
  \node[title] at (0,-8.03) {\figlang{比較に使う位置をどう求めるか}{Locating the two fields}};
  \foreach \x/\c/\id/\field/\val in {0/indigo/1/outer.dst/false,8.66/bamboo/4/inner.src/true}{
    \fill[\c!6,rounded corners=3pt] (\x,-8.52) rectangle ++(8.34,-2.52);
    \node[anchor=west,text=\c,code] at (\x+.32,-9) {\field};
    \node[anchor=west,code] at (\x+.32,-10.56) {NeedsRuntimeOffset = \val};
  }
  \node[anchor=west] at (.32,-9.76)
    {\figlang{Ethernet の直後。先頭位置は固定。}{Starts at a fixed offset after Ethernet.}};
  \node[anchor=west] at (8.98,-9.76)
    {\figlang{実行時に先頭位置をスタックに保存。}{Save the offset on the stack at run time.}};
\end{tikzpicture}
\end{document}
