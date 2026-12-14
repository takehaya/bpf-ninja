\input{docs/figures/tikz/guide-style.inc}
\begin{document}
\begin{tikzpicture}[guide]
  \node[title] at (0,0) {\figlang{リングの未読量と時間の関係}{Unread data in the ring over time}};
  \node[anchor=east,text=muted] at (17,0)
    {\figlang{模式図（実測値ではありません）}{Illustration, not measurements}};
  % A capture record passes from the probe to the ring, reader and output.
  \fill[panel] (0,-.48) rectangle (17,-2.22);
  \foreach \x/\label/\cap in {1.65/probe/selected,9.95/reader/consumed,15.1/writer/written}{
    \node[font=\bfseries\sffamily] at (\x,-1.07) {\label};
    \node[code,text=muted] at (\x,-1.68) {\cap};
  }
  \foreach \x in {2.75,7.87,11.45} \draw[flow] (\x,-1.33) -- ++(1.22,0);
  \foreach \i in {0,...,7} {
    \filldraw[fill=white,draw=rulecolor,rounded corners=1pt]
      (4.26+\i*.414,-1.32) rectangle ++(.34,.56);
  }
  \foreach \i in {0,...,3}
    \fill[blue,rounded corners=1pt] (4.26+\i*.414,-1.32) rectangle ++(.34,.56);
  \node[text=blue] at (5.89,-1.76) {\figlang{リング}{ring buffer}};
  \node[sub] at (0,-2.8) {\figlang{未読量}{Unread}};
  \draw[muted,line width=.85pt,dashed] (3.45,-2.8) -- ++(.92,0);
  \node[sub] at (4.6,-2.8) {\figlang{リング容量}{Capacity}};
  \draw[flow] (12.9,-2.8) -- (15.35,-2.8);
  \node[anchor=east,text=muted] at (17,-2.8) {\figlang{時間}{Time}};

  \newcommand{\trace}[6]{
    \begin{scope}[shift={(0,#1)}]
      \draw[rulecolor] (0,1.99) -- (17,1.99);
      \draw[rulecolor,line width=.85pt] (.12,1.58) |- (7.65,0);
      \foreach \x in {1.6,3.1,4.6,6.1} \draw[ink!9] (\x,0) -- (\x,1.58);
      \fill[#2!13] (.12,0) -- #3 -- (7.65,0) -- cycle;
      \draw[#2,line width=1.45pt,line join=round] #3;
      \draw[muted,dashed] (.12,1.58) -- (7.65,1.58);
      \node[title,text=#2] at (8.2,1.4) {#4};
      \node[anchor=west] at (8.2,.72) {#5};
      \node[anchor=west] at (8.2,.16) {#6};
    \end{scope}}
  \trace{-5.24}{teal}
    {(.12,.15)--(.9,.33)--(1.7,.13)--(2.8,.39)--(3.7,.2)--(4.4,.42)--(5.5,.13)--(6.7,.3)--(7.65,.17)}
    {\figlang{読み出しに余裕がある}{Reader keeps up}}
    {\figlang{未読量が少ないまま推移する。}{The backlog stays small.}}
    {\figlang{今の設定で基準値を記録する。}{Record a baseline.}}
  \trace{-7.78}{blue}
    {(.12,.14)--(1.75,.19)--(2.55,1.35)--(3.2,1.29)--(5.4,.18)--(6.6,.32)--(7.65,.16)}
    {\figlang{一時的に集中する}{Short burst}}
    {\figlang{集中が終わると未読量が戻る。}{The reader catches up after the burst.}}
    {\figlang{容量の余裕がピークを吸収する。}{Free space absorbs the peak.}}
  \trace{-10.32}{amber}
    {(.12,.2)--(1.2,.45)--(2.55,1.07)--(3.95,1.58)--(4.4,1.44)--(4.7,1.58)--(5.6,1.58)--(6,1.46)--(6.28,1.58)--(7.65,1.58)}
    {\figlang{入力が読み出しを上回り続ける}{Sustained overload}}
    {\figlang{空きが足りず、予約に失敗する。}{Reservations fail as free space runs out.}}
    {\texttt{ringbuf\_reserve\_fail} $\uparrow$};
  \foreach \x in {4.85,5.27,6.65,7.16}
    \fill[amber] (\x,-8.74) circle (.072);
  \fill[panel] (0,-10.79) rectangle (17,-12.42);
  \node[anchor=west,text=ink] at (.35,-11.28)
    {\figlang{同じ負荷で \texttt{--null-output} と比較する}{Compare with \texttt{--null-output} under the same load}};
  \node[sub] at (.35,-11.93)
    {\figlang{予約失敗が減れば出力先を調べる。減らなければ読み出しと保存長を調べる。}
      {Fewer failures: check output costs. Otherwise check the reader and capture length.}};
\end{tikzpicture}
\end{document}
