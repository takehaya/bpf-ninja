\usetikzlibrary{arrows.meta}
\input{docs/figures/tikz/guide-theme.inc}
\begin{document}
\sffamily
\begin{tikzpicture}[
 y=-1cm,text=ink,every node/.style={inner sep=0pt},
 action/.style={anchor=west,font=\Large\bfseries},
 sub/.style={anchor=east,text=muted},
 row/.style={font=\large\bfseries,anchor=west},
 bytes/.style={font=\large\bfseries,text=white,rounded corners=3pt,minimum height=1.02cm},
 flow/.style={-{Stealth[length=2.7mm]},draw=bamboo,line width=1.25pt,rounded corners=5pt}
]
% A single 802.1Q tag has moved into metadata on tc ingress.
\newcommand{\tagfield}[2]{\node[bytes,fill=bamboo,minimum width=3.1cm] at (#1,#2) {VLAN 100};}
\newcommand{\packetrow}[2][7.04]{
 \node[bytes,fill=indigo,minimum width=2.05cm] at (#1,#2) {MAC};
 \node[bytes,fill=indigo,minimum width=2.05cm] at (12.41,#2) {IPv4};
 \node[bytes,fill=indigo,minimum width=2.05cm] at (14.57,#2) {TCP};
}
\node[action] at (0,0) {\figlang{外側の VLAN タグの移動}{Outer VLAN tag}};
\node[sub] at (16.4,0) {802.1Q\enspace / \enspace tc ingress};
\node[row] at (.42,1.21) {\figlang{回線上}{On the wire}};
\packetrow{1.21}\tagfield{9.73}{1.21}
\draw[flow] (9.73,1.8) -- (9.73,2.53);
\node[anchor=west,text=bamboo,font=\bfseries] at (10.05,2.17) {4 B};
\node[row] at (.42,3.18) {skb metadata};
\tagfield{9.73}{3.18}
\draw[rulecolor,line width=.9pt] (0,4.14) -- (16.4,4.14);

\node[action] at (0,4.95) {\figlang{フィルタの入力}{Filter input}};

\node[row] at (.42,6.18) {\figlang{既定}{Default}};
\packetrow[10.25]{6.18}
\node[anchor=west,font=\large\ttfamily,text=bamboo] at (.42,7.68) {--tc-vlan-reinsert};
\packetrow{7.68}\tagfield{9.73}{7.68}
\fill[indigo!6,rounded corners=5pt] (0,8.85) rectangle (16.4,11.4);
\node[action] at (.42,9.58) {\figlang{キャプチャ出力}{Captured bytes}};
\node[row] at (.42,10.67) {\figlang{どちらもタグなし}{No tag in either case}};
\packetrow[10.25]{10.67}
\end{tikzpicture}
\end{document}
