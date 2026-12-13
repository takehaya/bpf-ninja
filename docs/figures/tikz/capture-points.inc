% Both languages use the same coordinates. \figlang{Japanese}{English}
\usetikzlibrary{arrows.meta}
\definecolor{ink}{HTML}{152744}
\definecolor{blue}{HTML}{1559CD}
\definecolor{teal}{HTML}{007565}
\definecolor{muted}{HTML}{465B76}
\definecolor{rulecolor}{HTML}{CDDAEC}
\begin{document}
\begin{tikzpicture}[
  font=\sffamily, text=ink, every node/.style={inner sep=0pt},
  title/.style={font=\sffamily\bfseries\large,anchor=west},
  flow/.style={-{Stealth[length=2mm]},line width=.9pt,draw=muted},
  point/.style={circle,fill=blue,minimum size=3.3mm},
  injected/.style={rectangle,fill=teal,minimum size=3.1mm},
  labeltext/.style={anchor=west,font=\sffamily\bfseries,text=muted}
]
  \node[title] at (0,0) {\figlang{受信パケットの経路}{Incoming packet path}};
  \node[anchor=east,text=muted] at (17,0)
    {\figlang{NIC からソケットまでの例}{Example from NIC to socket}};

  % The filter's starting header changes between tc and netfilter.
  \foreach \x/\name/\prefix in {
    0/{L2\quad Ethernet}/{eth/...},
    8.65/{L3\quad IP}/{ipv4/...\quad ipv6/...}} {
    \fill[blue!6,rounded corners=4pt] (\x,-0.55) rectangle ++(8.35,-2.65);
    \node[anchor=west,text=blue,font=\sffamily\bfseries] at (\x+0.32,-1.05) {\name};
    \node[anchor=east,font=\ttfamily] at (\x+8.03,-1.05) {\prefix};
    \draw[rulecolor] (\x+0.32,-1.5) -- ++(7.71,0);
  }
  \foreach \x/\hook/\flag in {
    2/XDP/{-i IFACE}, 6.35/tc/{-p ID}, 10.65/netfilter/{-p ID}, 15/cgroup-skb/{--cgroup PATH}} {
    \node[font=\sffamily\bfseries\large] at (\x,-2.05) {\hook};
    \node[font=\ttfamily] at (\x,-2.7) {\flag};
  }
  \foreach \x in {4.175,8.5,12.825} \draw[flow] (\x-0.58,-2.15) -- ++(1.16,0);

  \node[title] at (0,-4.05)
    {\figlang{プログラム内の観測点}{Observation points inside a program}};
  \node[point] at (0.23,-4.85) {};
  \node[anchor=west,text=blue] at (0.62,-4.85)
    {\figlang{ロード済みの関数に fentry / fexit}{fentry / fexit on a loaded function}};
  \node[injected] at (8.85,-4.85) {};
  \node[anchor=west,text=teal] at (9.23,-4.85)
    {\figlang{inject-run でロード時に追加}{Hook added at load time by inject-run}};

  \fill[ink!5,rounded corners=2pt] (0,-5.4) rectangle (17,-6.24);
  \node[labeltext] at (0.85,-5.82) {\figlang{処理の順序}{Execution order}};
  \node[labeltext] at (6.15,-5.82) {\figlang{観測方法}{Probe}};
  \node[labeltext] at (11,-5.82) {\figlang{取得できる情報}{Captured data}};

  \draw[flow] (0.4,-6.7) -- (0.4,-9.28);
  \draw[flow] (0.4,-9.92) -- (0.4,-12.1);
  \foreach \y in {-7.22,-8.2,-10.96,-11.94}
    \draw[rulecolor] (0.85,\y) -- (17,\y);
  \newcommand{\stage}[5]{
    \node[#2] at (0.4,#1) {};
    \node[anchor=west] at (0.85,#1) {#3};
    \node[anchor=west] at (6.15,#1) {#4};
    \node[anchor=west] at (11,#1) {#5};
  }
  \stage{-6.73}{point}{\figlang{プログラム A の入口}{Program A entry}}
    {\texttt{--mode entry}}{\figlang{受信時のパケット}{Original packet}}
  \stage{-7.71}{injected}{map lookup / update / delete}
    {\figlang{map 操作直後のフック}{Hook after map operation}}{\figlang{キーと値}{Key and value}}
  \stage{-8.69}{point}{\texttt{\_\_noinline} \figlang{サブ関数}{subfunction}}
    {\texttt{--func NAME}}{\figlang{関数の引数}{Function arguments}}

  \fill[ink!5,rounded corners=2pt] (0,-9.18) rectangle (17,-9.98);
  \node[anchor=west,text=muted] at (0.85,-9.58)
    {\texttt{bpf\_tail\_call}\quad A $\rightarrow$ B\qquad
     \figlang{B の入口では fentry が動かない}{The tail call skips B's fentry probe.}};

  \stage{-10.47}{injected}{\figlang{プログラム B の開始}{Program B start}}
    {\figlang{入口フック}{Entry hook}}{\figlang{引き継いだパケット}{Packet passed to B}}
  \stage{-11.45}{injected}{\figlang{helper / kfunc 呼び出し}{Helper / kfunc call}}
    {\figlang{呼び出し直後のフック}{Hook after call}}{\figlang{引数と戻り値}{Arguments and return value}}
  \stage{-12.43}{point}{\figlang{プログラムの出口}{Program exit}}
    {\texttt{--mode exit}}{\figlang{処理後のパケットと判定}{Final packet and verdict}}
\end{tikzpicture}
\end{document}
