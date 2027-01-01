# Changelog

## [0.41.0](https://github.com/takehaya/bpf-ninja/compare/v0.40.0...v0.41.0) (2027-01-01)


### 🎉 Features

* **kunai:** let MPLS follow a group that mixes MPLS with other protocols ([#505](https://github.com/takehaya/bpf-ninja/issues/505)) ([b83560b](https://github.com/takehaya/bpf-ninja/commit/b83560bac6b6e61e1153af3052a0558e4a3d8894))


### 🔧 Miscellaneous Chores

* **deps:** bump github.com/urfave/cli/v3 from 3.15.0 to 3.17.1 ([#459](https://github.com/takehaya/bpf-ninja/issues/459)) ([96f83a3](https://github.com/takehaya/bpf-ninja/commit/96f83a37a82ffda2a63a6d58465213910490b2c7))

## [0.40.0](https://github.com/takehaya/bpf-ninja/compare/v0.39.0...v0.40.0) (2027-01-01)


### 🎉 Features

* **kunai:** more tunnel pairs, quoted packets in more ICMP errors, and the Geneve payload type ([#499](https://github.com/takehaya/bpf-ninja/issues/499)) ([409c83d](https://github.com/takehaya/bpf-ninja/commit/409c83d55522948f2b910c03b010624fd3c9bb84))


### 🐛 Bug Fixes

* **kunai:** load filters the kernel refused: several walks on Linux 6.18 and later, and a parent read in XDP native mode ([#502](https://github.com/takehaya/bpf-ninja/issues/502)) ([0e25eab](https://github.com/takehaya/bpf-ninja/commit/0e25eabd9f3a5e07e0457001a4319510477571d8))


### 📝 Documentation

* add 0.40.0 to the release history ([#504](https://github.com/takehaya/bpf-ninja/issues/504)) ([247a1d2](https://github.com/takehaya/bpf-ninja/commit/247a1d2aa35455b6a512e54aa5e5dfe1ebc9c5b4))

## [0.39.0](https://github.com/takehaya/bpf-ninja/compare/v0.38.0...v0.39.0) (2026-12-29)


### 🎉 Features

* **kunai:** read the inner IP packet of ESP without encryption ([#496](https://github.com/takehaya/bpf-ninja/issues/496)) ([ae6d909](https://github.com/takehaya/bpf-ninja/commit/ae6d90977a03071b4321eef469c1feb23c5d2aad))


### 📝 Documentation

* add 0.39.0 to the release history ([#498](https://github.com/takehaya/bpf-ninja/issues/498)) ([2a6d6e0](https://github.com/takehaya/bpf-ninja/commit/2a6d6e03c6faa874718e4078934f5c42903818b6))

## [0.38.0](https://github.com/takehaya/bpf-ninja/compare/v0.37.0...v0.38.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **kunai:** undeclared protocol pairs such as `vxlan/ipv4`, `mpls/arp`, `geneve/nsh` and `esp/ipv4` are errors. A custom protocol needs one constant for each protocol it can follow; `KUNAI_<CHILD>_<PARENT>_NO_CHECK = true` gives the old behaviour.

### 🐛 Bug Fixes

* **kunai:** load an optional layer behind a repeated one on Linux 6.1 to 6.15 ([#494](https://github.com/takehaya/bpf-ninja/issues/494)) ([11fb83f](https://github.com/takehaya/bpf-ninja/commit/11fb83f3d0a050590bc7296489a04e4f918f887a))
* **kunai:** only chain protocols the vocabulary declares ([#492](https://github.com/takehaya/bpf-ninja/issues/492)) ([8493075](https://github.com/takehaya/bpf-ninja/commit/8493075e78a5fd09494f5a8ae951445ad34c1a3d))


### 📝 Documentation

* add 0.38.0 to the release history ([#495](https://github.com/takehaya/bpf-ninja/issues/495)) ([2000cfe](https://github.com/takehaya/bpf-ninja/commit/2000cfe779d197e37227269cc8a57b6228f102e8))

## [0.37.0](https://github.com/takehaya/bpf-ninja/compare/v0.36.3...v0.37.0) (2026-12-28)


### 🎉 Features

* **kunai:** read headers where the parser extracts them, and add QUIC ([#488](https://github.com/takehaya/bpf-ninja/issues/488)) ([48bcadf](https://github.com/takehaya/bpf-ninja/commit/48bcadfa528e9874d7de7cf4f4670f895ddd4241))


### 📝 Documentation

* add 0.37.0 to the release history ([#490](https://github.com/takehaya/bpf-ninja/issues/490)) ([febac38](https://github.com/takehaya/bpf-ninja/commit/febac3827f97a586274d65eb1b995f12e69d031f))

## [0.36.3](https://github.com/takehaya/bpf-ninja/compare/v0.36.2...v0.36.3) (2026-12-28)


### 🐛 Bug Fixes

* **kunai:** correct the verdict of filters with a loop on Linux 6.1 ([#485](https://github.com/takehaya/bpf-ninja/issues/485)) ([1b64733](https://github.com/takehaya/bpf-ninja/commit/1b6473360c6e9906b1a7510c4a6e59c609305cfa))


### 📝 Documentation

* add 0.36.3 to the release history ([a1a5da4](https://github.com/takehaya/bpf-ninja/commit/a1a5da46312729772973795ba0d952b0d41d82e8))
* add 0.36.3 to the release history ([418d8c3](https://github.com/takehaya/bpf-ninja/commit/418d8c30231a755efb95824646ed1416b7319b00))

## [0.36.2](https://github.com/takehaya/bpf-ninja/compare/v0.36.1...v0.36.2) (2026-12-27)


### 📝 Documentation

* add 0.36.2 to the release history ([d41787f](https://github.com/takehaya/bpf-ninja/commit/d41787f091c07265a90cc4b4ee5c4ab0dee96b25))
* add 0.36.2 to the release history ([0462a94](https://github.com/takehaya/bpf-ninja/commit/0462a942c1f099815741c0197af6bf2930c3ed4d))
* introduce counting beside packet capture and add counting recipes ([8e4cf13](https://github.com/takehaya/bpf-ninja/commit/8e4cf136ea7baccd9fa6f2db65092a8e1939b375))
* introduce counting beside packet capture and test the examples ([e1c55c8](https://github.com/takehaya/bpf-ninja/commit/e1c55c82857386459124c354e2e179cf6ee65bba))
* **site:** let a chapter have an introduction above its page table ([97c4591](https://github.com/takehaya/bpf-ninja/commit/97c459186f3bdab1081130988686fdeaf4a75a80))

## [0.36.1](https://github.com/takehaya/bpf-ninja/compare/v0.36.0...v0.36.1) (2026-12-27)


### 🐛 Bug Fixes

* preserve stat diagnostics when writing streamed counts fails ([62b4b6e](https://github.com/takehaya/bpf-ninja/commit/62b4b6e321da97ffea3bc56820ccd680bb0f4306))
* report inject-run counters that never attached on shutdown ([d1cce7a](https://github.com/takehaya/bpf-ninja/commit/d1cce7a6ac51c277a3414e29d7f5e9f1dfc6988e))
* **stat:** explain flag conflicts, missing targets and interrupted snapshots ([d3f295a](https://github.com/takehaya/bpf-ninja/commit/d3f295a6ec402d598b15cc77f0eb2f9f68390e3a))
* **stat:** report counters that never attached and clarify error messages ([7348d87](https://github.com/takehaya/bpf-ninja/commit/7348d87e5a686ee5cd7de7767ad8ea1e9fc18f19))
* **stat:** suggest a valid filter for unresolved packet fields ([01ac7c8](https://github.com/takehaya/bpf-ninja/commit/01ac7c8f5be6c3835b812cf6d371c64bdc62e4ac))


### 📝 Documentation

* add 0.36.1 to the release history ([b58e734](https://github.com/takehaya/bpf-ninja/commit/b58e734d78f48486121a4b1aaef5112590f08a26))
* add 0.36.1 to the release history ([e48923c](https://github.com/takehaya/bpf-ninja/commit/e48923cabbe75799cf11e010bcab5466334f47b2))
* add a release history for users ([a3b81fe](https://github.com/takehaya/bpf-ninja/commit/a3b81fe6375745043a2313a1786188a20bcc47cb))
* add a release history for users ([6781524](https://github.com/takehaya/bpf-ninja/commit/6781524c8da5837b03be22b8194a812b81a69e7e))
* **stat:** explain row limits, status output and reattaching shared versions ([4c4ff3c](https://github.com/takehaya/bpf-ninja/commit/4c4ff3c579cc9fb7dad6a087be9999c7d2f477b1))

## [0.36.0](https://github.com/takehaya/bpf-ninja/compare/v0.35.0...v0.36.0) (2026-12-27)


### 🎉 Features

* **cli:** add --stat to count calls and bytes per target ([aae902f](https://github.com/takehaya/bpf-ninja/commit/aae902fb7817524ee5e0565a9284d612846b0bc3))
* **follow:** authenticate counter requests and admit captures beside identified links ([1ea5621](https://github.com/takehaya/bpf-ninja/commit/1ea56218e119eebfe8b0dbdab07d66415705d1a7))
* **follow:** negotiate stat requests and read supervisors concurrently by PID ([feb8270](https://github.com/takehaya/bpf-ninja/commit/feb8270e83dcad65f8bb8097163e235f36039d55))
* **follow:** stream large counter snapshots in bounded chunks ([a812db7](https://github.com/takehaya/bpf-ninja/commit/a812db774d09b72eaff23bccdbc28d0483590b76))
* **inject-run:** count generated hooks from stat entries in each rule ([3c4d9d2](https://github.com/takehaya/bpf-ninja/commit/3c4d9d2a9efd207c49cdf5158fc7279e3b5d796f))
* **inject-run:** count injected hooks from load time and read with stat ([452b24a](https://github.com/takehaya/bpf-ninja/commit/452b24a5101f84318c27dbea702af75d54324532))
* **inject-run:** count packet values and report multiple tables per hook ([fb12a47](https://github.com/takehaya/bpf-ninja/commit/fb12a470da81032727b6d1ff171d2887d1921798))
* **kunai:** add AH, PIM, VRRP, RARP, PPPoED and PPPoES to the bundled vocabulary ([ab03197](https://github.com/takehaya/bpf-ninja/commit/ab031977e545bf55f691b4872be7cf34418bc53d))
* **kunai:** add AH, PIM, VRRP, RARP, PPPoED and PPPoES to the bundled vocabulary ([fe586d9](https://github.com/takehaya/bpf-ninja/commit/fe586d96f6deca683f7024b32c57229f0c006776))
* **kunai:** add DNS, WireGuard, OSPF, DHCP, and BGP protocols ([8f634f9](https://github.com/takehaya/bpf-ninja/commit/8f634f9d111623ce50369ed3eaa40785b236d176))
* **kunai:** add DNS, WireGuard, OSPF, DHCP, and BGP protocols ([8975b56](https://github.com/takehaya/bpf-ninja/commit/8975b56eb8aa279ce1d2d4196231c92745805679))
* **kunai:** add ICMP/ICMPv6 aux headers and UDP/4500 ESP NAT-T ([aa1df47](https://github.com/takehaya/bpf-ninja/commit/aa1df47954e9f00c634a7a95c642fce9bbdeff57))
* **kunai:** add ICMP/ICMPv6 aux headers and UDP/4500 ESP NAT-T ([f429727](https://github.com/takehaya/bpf-ninja/commit/f4297276c18537f1fc2e6fec8f68ce8d89dd720d))
* **kunai:** add LLC, SNAP, STP and IS-IS to the bundled vocabulary ([c1fb1d1](https://github.com/takehaya/bpf-ninja/commit/c1fb1d1c21d9d6f9ccf4c0f7093b884806a85124))
* **kunai:** add LLC, SNAP, STP and IS-IS to the bundled vocabulary ([e82a004](https://github.com/takehaya/bpf-ninja/commit/e82a00465431dd48f579be082b10403d63a9a7ce))
* **kunai:** add P4-16 boolean dispatch expressions and tuple constants ([33b7141](https://github.com/takehaya/bpf-ninja/commit/33b7141f18526e8f91ede3a1327a4bf27199455a))
* **kunai:** add P4-16 boolean dispatch expressions and tuple constants ([fbab66c](https://github.com/takehaya/bpf-ninja/commit/fbab66cb7b8cae3e251ecbe57031cc9bfb389f42))
* **kunai:** add P4-16 enum bit&lt;N&gt; named field constants and remove unimplemented has ([b313e69](https://github.com/takehaya/bpf-ninja/commit/b313e69474aa08e918f8d76253d5f3b23ec0ef24))
* **kunai:** add P4-16 enum bit&lt;N&gt; named field constants and remove unimplemented has ([43f4164](https://github.com/takehaya/bpf-ninja/commit/43f416487a4c9fd0bdeafcf5b189b6ed2bce297d))
* **kunai:** add pkt_len() builtin function for packet length in where clauses ([1cb0f9d](https://github.com/takehaya/bpf-ninja/commit/1cb0f9de5be9d881e8e9f3d563b257642960104a))
* **kunai:** add pkt_len() builtin function for packet length in where clauses ([4099712](https://github.com/takehaya/bpf-ninja/commit/4099712f655f6803b25345a37b13f5418753bbab))
* **kunai:** add SRv6/GRE dispatch edges and LLDP, LACP, BFD protocols ([2509936](https://github.com/takehaya/bpf-ninja/commit/2509936da539e510dae83272cb44bf2d702483a3))
* **kunai:** add SRv6/GRE dispatch edges and LLDP, LACP, BFD protocols ([a1fa97f](https://github.com/takehaya/bpf-ninja/commit/a1fa97f87f613dacc5ec9849507a35ccab58b18b))
* **kunai:** evaluate value expressions for the host ([8d3cd0a](https://github.com/takehaya/bpf-ninja/commit/8d3cd0a4ee35b05a6dc03457b0ff406a94a0e5f2))
* **kunai:** read byte-aligned 3-, 5-, 6- and 7-byte fields as integers ([a764731](https://github.com/takehaya/bpf-ninja/commit/a76473197b3c9a9addb4d2030b506d46e67cc430))
* **kunai:** read byte-aligned 3-, 5-, 6- and 7-byte fields as integers ([a6b8e94](https://github.com/takehaya/bpf-ninja/commit/a6b8e9463355c6a0fb4f7b96afa50199ab7f42d8))
* **output:** record capture context and preserve packet options on merge ([43b15e1](https://github.com/takehaya/bpf-ninja/commit/43b15e15c13953c9afd534e62cc5b43fb179fe36))
* **output:** write the clock, the programs and the packet's identity ([651fc58](https://github.com/takehaya/bpf-ninja/commit/651fc587968ad1558a479f2b6cb56b3f821f94a4))
* **program:** count matching calls in a map instead of capturing ([51212ee](https://github.com/takehaya/bpf-ninja/commit/51212eee54dde6849c2d221673b0fc3e630b4b68))
* **program:** reattach injected counters in their original slots ([18967ef](https://github.com/takehaya/bpf-ninja/commit/18967eff59fa3c25fba488335c1bead572a78970))
* **program:** share counter memory checks across probes and allocate injected slots on demand ([5179bd2](https://github.com/takehaya/bpf-ninja/commit/5179bd2016dd9233bcb8496f80ca31a946c62728))
* **program:** sum arguments and count failed reads per column ([a14b282](https://github.com/takehaya/bpf-ninja/commit/a14b282a75aa3281a5a3af13bba8fc0398a4a73e))
* **stat:** add --skip-existing and --replace to stat add ([94fba56](https://github.com/takehaya/bpf-ninja/commit/94fba56302ca2a93ff8be73c5f9c00cda4de119f))
* **stat:** add and remove live counters across injected loads ([b4ba205](https://github.com/takehaya/bpf-ninja/commit/b4ba205b18038ab5be7339a7148521cde012ba6d))
* **stat:** add ordered hook tables through bounded counter requests ([2455a75](https://github.com/takehaya/bpf-ninja/commit/2455a7536f85521598786656452f476494f871c7))
* **stat:** capture matching packets and count in one observer ([90a1337](https://github.com/takehaya/bpf-ninja/commit/90a1337ad1d52e7a89c3c79fdc6ad34497e8dd38))
* **stat:** count calls and bytes without saving packets ([b51ed9d](https://github.com/takehaya/bpf-ninja/commit/b51ed9dd3c483e8e9fb658b8acc29d1de0105592))
* **stat:** count log2 buckets and limit histogram keys per target ([74ada36](https://github.com/takehaya/bpf-ninja/commit/74ada36a66256ddf80f24bda8154ec04c387ab6a))
* **stat:** count shared matches in separate tables in command order ([fb1d673](https://github.com/takehaya/bpf-ninja/commit/fb1d67373367c866a53c1132aaff4dff955fc27c))
* **stat:** follow grouped hooks with a shared row limit ([cbb5f14](https://github.com/takehaya/bpf-ninja/commit/cbb5f1473cab83f1f9301cf46bf45bd1422c0731))
* **stat:** group by hook status and small packet fields ([a5d47d4](https://github.com/takehaya/bpf-ninja/commit/a5d47d4c88b99ac1b4bbfd3317f4be948a823cf0))
* **stat:** group calls by keys discovered at run time ([574d84e](https://github.com/takehaya/bpf-ninja/commit/574d84e002c3439b5efa5b40afe2e48c084cb48c))
* **stat:** group counts by verdict, set tag or hook call site ([94f6f48](https://github.com/takehaya/bpf-ninja/commit/94f6f48792af0e9e0331084240b693b96f14a34f))
* **stat:** group injected hook counts across reloads ([f66f61d](https://github.com/takehaya/bpf-ninja/commit/f66f61d236be3eeeabd15dc92f35fde73d02550b))
* **stat:** release unused inject-run programs with stat reattach ([c5cf4fa](https://github.com/takehaya/bpf-ninja/commit/c5cf4fa1df97ca37b145b7738ce01e1d32ed1c02))
* **stat:** resolve argument sums per target and report signed totals ([f96dbe8](https://github.com/takehaya/bpf-ninja/commit/f96dbe88c1c81bed39eb747b75b30df756dd74dc))
* **stat:** select, list and manage injected counters by rule and hook ([bb4d384](https://github.com/takehaya/bpf-ninja/commit/bb4d384bec6563f42d84cabbb7af5c7d71c2c2d9))
* **stat:** set and enforce key row limits per table ([1a8b1e8](https://github.com/takehaya/bpf-ninja/commit/1a8b1e8834529303529aa0a8be25aa18a1a6ccba))
* **stat:** show the busiest keys and summarize remaining rows ([e9ca43e](https://github.com/takehaya/bpf-ninja/commit/e9ca43e54bd83be49f3213dade78a2e620206584))
* **stat:** sum packet expressions alongside lengths and arguments ([594b380](https://github.com/takehaya/bpf-ninja/commit/594b380df2d41e24cafd75a5bdfd8aefc8879637))
* **stat:** sum programs and show lookup hit rates per program ([327f9df](https://github.com/takehaya/bpf-ninja/commit/327f9dfd52c367bcb9c85e1ac94aa4c1c5876ea1))
* **stat:** track cumulative minima and maxima with bounded atomic updates ([96142df](https://github.com/takehaya/bpf-ninja/commit/96142dfb5acf2e3fca499fc3e4ae87fda07c1f1e))


### 🐛 Bug Fixes

* address OCR review findings on ebpf core hardening ([95b9c75](https://github.com/takehaya/bpf-ninja/commit/95b9c75e8be9151e349ce5b7f3d1a771c9346fdd))
* **capture:** check argument positions before attaching ([7c04c05](https://github.com/takehaya/bpf-ninja/commit/7c04c058521222bf71719bc45a98795b27b3b6e5))
* **capture:** count a forwarded argument as read ([826e6c8](https://github.com/takehaya/bpf-ninja/commit/826e6c8edae5f3b68263e077c2454c5bb9cb3acd))
* **capture:** count an argument that a loop reads and then updates ([eb71763](https://github.com/takehaya/bpf-ninja/commit/eb7176304ce704559562017e962501aad9aad378))
* **capture:** count only certain register reads as argument evidence ([c155a69](https://github.com/takehaya/bpf-ninja/commit/c155a697cf67dca915a4b46903d68a89f93a1d26))
* **capture:** do not require the context to verify an argument position ([7d1a6a2](https://github.com/takehaya/bpf-ninja/commit/7d1a6a2e504f7ff63d3b137a8c0a9510c5450285))
* **capture:** find the callee of a call that is far away ([6fa4e58](https://github.com/takehaya/bpf-ninja/commit/6fa4e5875f02fd8f683dcfe5d5cef3efd11cd603))
* **capture:** follow the verifier's per-CPU move ([b782e4d](https://github.com/takehaya/bpf-ninja/commit/b782e4db4a02309943e9af2d36a31f18c3027838))
* **capture:** ignore a register that a path writes before the read ([743f21a](https://github.com/takehaya/bpf-ninja/commit/743f21afeb213e8ecd5278d2ebfcc67fdda72b7d))
* **capture:** include loop writes when checking argument reads ([2fee2e4](https://github.com/takehaya/bpf-ninja/commit/2fee2e4f0e71a18e97633deebb9d566b3d318ca5))
* **capture:** preserve relative calls when no far call is possible ([26c4436](https://github.com/takehaya/bpf-ninja/commit/26c44361a20f21b9f07cd5ade0c7500b8a626bc4))
* **capture:** refuse arguments beside a parameter that is not one register ([865fd71](https://github.com/takehaya/bpf-ninja/commit/865fd7172b6e85dcd588d80eb8f16ed69fc52e73))
* **capture:** refuse arguments beside a vector parameter ([cdabeaf](https://github.com/takehaya/bpf-ninja/commit/cdabeafadd1b7c5ed6264b3e7e967914b1bbdf82))
* **capture:** refuse only the tracing load that breaks a tail-calling function ([abba577](https://github.com/takehaya/bpf-ninja/commit/abba577741b1633715353610c6d38c56cc1c18bf))
* **capture:** refuse only the tracing load that breaks a tail-calling function ([fe73e17](https://github.com/takehaya/bpf-ninja/commit/fe73e174521c9572922c90871e5364e4cde43ff1))
* **capture:** verify static argument positions before attaching ([b226cd0](https://github.com/takehaya/bpf-ninja/commit/b226cd0a84e8ada4e9e51254a885cff97fc8d0de))
* **cli:** parse counter intervals in decimal ([9a7e9a6](https://github.com/takehaya/bpf-ninja/commit/9a7e9a6c69939aa812ce82f3a8da4b57c0e579e4))
* **convert:** read the raw header once and omit the session comment ([94c9317](https://github.com/takehaya/bpf-ninja/commit/94c9317ff0fcb999bb2a60611e84b10dd20b05e7))
* **follow:** keep stat requests independent of the terminal and of fixed deadlines ([3a6cd6f](https://github.com/takehaya/bpf-ninja/commit/3a6cd6f835a505d68ba77d8e730abf5d80180edf))
* **follow:** settle hook gaps once before publishing counter rows ([65b109c](https://github.com/takehaya/bpf-ninja/commit/65b109c95d1ddf0bc0c787135f3fe53d72b2cca6))
* harden snaplen, set filters, setmap tags, and attach/BTF handling ([58326f8](https://github.com/takehaya/bpf-ninja/commit/58326f8b5f704eb55a642e66d324928835144cd6))
* harden snaplen, set filters, setmap tags, and attach/BTF handling ([74e7f4c](https://github.com/takehaya/bpf-ninja/commit/74e7f4ce40fb77efd60eba284f8417eb906c2ebb))
* **inject,injectcheck,syscallhook:** fix eight injection, checker, and ptrace replay bugs ([4d9e1a7](https://github.com/takehaya/bpf-ninja/commit/4d9e1a7f5f1babf26539f1c0d96f719c28180ce6))
* **inject,injectcheck:** handle wire-decoded backward BPF_PSEUDO_FUNC offsets ([5aa7a98](https://github.com/takehaya/bpf-ninja/commit/5aa7a9871b32fef08809d632b866ad4c540f729f))
* **injectcheck:** require entry context spill when pass call is at instruction 0 ([24561fe](https://github.com/takehaya/bpf-ninja/commit/24561fee78e5df879cb7b5921040ccab74b15219))
* **inject:** detect tail-call reachability loss across subprograms and async callbacks ([2943887](https://github.com/takehaya/bpf-ninja/commit/2943887c0e1b18be7c6d12dd1cb1186675f21f42))
* **inject:** preserve signed helper results in counters and argument filters ([1267f8f](https://github.com/takehaya/bpf-ninja/commit/1267f8f5d39811d3131b13ce509211f71793f42b))
* **inject:** reject register fields past r10 on ELF and FrameFloors entry points ([5166c44](https://github.com/takehaya/bpf-ninja/commit/5166c44ae720e3097e0d4ab856fb684eb72bb87a))
* **inject:** skip read-only value copy reservation on miss-only lookups and refit dropped groups ([8373dfa](https://github.com/takehaya/bpf-ninja/commit/8373dfafc3fce7ea71dce63de21b0e13875df1d5))
* **inject:** track read-only map arguments across subprograms ([3970574](https://github.com/takehaya/bpf-ninja/commit/3970574604d7bbdc5077625b8701deb7dde59c5b))
* **kunai:** add P4 verify keyword guard, preserve stack field paths in errors, and tighten docs ([85b91ea](https://github.com/takehaya/bpf-ninja/commit/85b91eac17aadce1302a227accf905f62b7512f0))
* **kunai:** address enum validation, diagnostics, docs, and test coverage review feedback ([7128c11](https://github.com/takehaya/bpf-ninja/commit/7128c11653b97eccfe38b69eb53c740cc34d2010))
* **kunai:** address review of the codegen soundness fixes ([882f973](https://github.com/takehaya/bpf-ninja/commit/882f9736e79f3eddae31dad74822f2b497c83571))
* **kunai:** check parent layout and write-back in alternation child dispatch ([2c3353f](https://github.com/takehaya/bpf-ninja/commit/2c3353fe47416cfd0cc4ea04a993cc4c155906c1))
* **kunai:** clamp self-loop callback cursor at ScratchBufSize ([282bf1e](https://github.com/takehaya/bpf-ninja/commit/282bf1eb757c07961cf519bf3e04cf34cdeccdd4))
* **kunai:** close Go-to-Lean spec conformance gaps in resolver, folding, and BPF codegen ([c54d7c2](https://github.com/takehaya/bpf-ninja/commit/c54d7c20fc42e6e8a8d8396ae0713de81e706018))
* **kunai:** close remaining option-index, exists-slice, and quantifier codegen conformance gaps ([8323b1f](https://github.com/takehaya/bpf-ninja/commit/8323b1f16e1e81003976f8158efaeb96bfcbab63))
* **kunai:** codegen soundness fixes against the Lean spec ([af4660f](https://github.com/takehaya/bpf-ninja/commit/af4660ffbc7a62739d0830c9d72c07006f6c6277))
* **kunai:** enforce bracket field indexes, quantifier BoolEq rebinding, and resolver iterator binding ([b20ae9c](https://github.com/takehaya/bpf-ninja/commit/b20ae9c7b3e45f33d8d974c4ede43381b136ba56))
* **kunai:** fix dynamic CIDR /32 != inversion and /0 absent-entry check ([b31575e](https://github.com/takehaya/bpf-ninja/commit/b31575e193fec88a7874f7c5f5e99e0d09413b3c))
* **kunai:** fold mandatory guaranteed-true atoms and cap aux-loop fallback at bpfLoopChainCap ([c2d5baf](https://github.com/takehaya/bpf-ninja/commit/c2d5baf3c64e8189ce43a8d886a8eb14ee4cbf76))
* **kunai:** honor write-back index and avoid overreading 3/5/6/7-byte slices ([a8f30e3](https://github.com/takehaya/bpf-ninja/commit/a8f30e3d035be605f8801d0520f80fc85a9959ad))
* **kunai:** keep generated XDP test frame at least ETH_HLEN ([64298ac](https://github.com/takehaya/bpf-ninja/commit/64298ac59bc85c8ab2ee2ce8b322e7023eebaeeb))
* **kunai:** keep set key slots inside the host stack range ([7564438](https://github.com/takehaya/bpf-ninja/commit/756443808e75981f8273d43ad0b365ee2c0796dd))
* **kunai:** keep StrictArithLint field-only and avoid BTF lookup on global TC exit ([6b9bfb1](https://github.com/takehaya/bpf-ninja/commit/6b9bfb1827ad633973b52b0482c001772f33cabb))
* **kunai:** preserve arith eval order, bracket /0 gating, and host jump bounds ([360785e](https://github.com/takehaya/bpf-ninja/commit/360785e48d270979fa597db2dadd8406712200a3))
* **kunai:** preserve CIDR aux gating, fold option demand, and omit unreachable aux-loop blocks ([b1202cf](https://github.com/takehaya/bpf-ninja/commit/b1202cf6e669b8f77005a01fe0d277542e309ec7))
* **kunai:** preserve D-006 rejection, static validation, and bounded unrolls ([084f127](https://github.com/takehaya/bpf-ninja/commit/084f127b5d46b01bf3184425d9ec7e6697abd5d6))
* **kunai:** read select keys at their header's own offset ([1b5f341](https://github.com/takehaya/bpf-ninja/commit/1b5f341cbbecce068dbd7c85e09428b34488199f))
* **kunai:** read select keys at their header's own offset ([7669040](https://github.com/takehaya/bpf-ninja/commit/7669040cb8f4b4bccf8943c3a4eb49b6ff9fb42b))
* **kunai:** read unaligned slices of narrow fields in the field's own bytes ([8e934b5](https://github.com/takehaya/bpf-ninja/commit/8e934b506ac583858309087db92df4ba4c11be99))
* **kunai:** refuse lookahead self-loops and bound the capture total ([6888dab](https://github.com/takehaya/bpf-ninja/commit/6888dab25fc9829fe61c34afc22e0a927e5adb79))
* **kunai:** reject an any()/all() element read past the packet ([9ff8b64](https://github.com/takehaya/bpf-ninja/commit/9ff8b6401f028c7c8c4c42e6f23b582abc63673e))
* **kunai:** reject malformed/truncated headers and TransReject in parser self-loops ([2c4e401](https://github.com/takehaya/bpf-ninja/commit/2c4e40158f8a65b79371cfc2763c6b33840a3f9b))
* **kunai:** share folded condition view for runtime offsets, quantifier bodies, and dynamic index checks ([955fed4](https://github.com/takehaya/bpf-ninja/commit/955fed4ac374cec8519d6a6ac95852b9ad1c3c1d))
* **kunai:** stop capture lengths from wrapping or narrowing capture all ([25a4742](https://github.com/takehaya/bpf-ninja/commit/25a47421582826bce19620fb17cd686b95d429fe))
* **kunai:** type select arms, bound lookahead keys, bound crafted vocab ([9dc78cf](https://github.com/takehaya/bpf-ninja/commit/9dc78cf112bf72901d490fe561031712c87ddc9f))
* **kunai:** type select arms, bound lookahead keys, bound crafted vocab ([91c4f73](https://github.com/takehaya/bpf-ninja/commit/91c4f7357dea0ac492b73b03c2688486e1231345))
* **output:** check the hook section header before slicing it ([382f9d9](https://github.com/takehaya/bpf-ninja/commit/382f9d934f2a059297cf7fdab038f77d4b6508b0))
* **output:** fail the merge on mismatched link types or missing packet options ([98fe644](https://github.com/takehaya/bpf-ninja/commit/98fe6446ac1a5fe855b5e1362cfd5d86b75267c1))
* **output:** omit the session comment for multi-section shards ([08f6da5](https://github.com/takehaya/bpf-ninja/commit/08f6da599d2af7ad5a09c2aa7d4105be64448478))
* **output:** write no session comment when a merge mixes two runs ([a520f52](https://github.com/takehaya/bpf-ninja/commit/a520f520934bbd14bcef5cd5b6adfe256136ff85))
* **program:** address review feedback for pkt_len() BTF lookup and tests ([a17a336](https://github.com/takehaya/bpf-ninja/commit/a17a336c1dcaec1b49eb0f47b7e4e45e3e5fc21b))
* **program:** apply the tail call guard to --arg-echo ([d645dcc](https://github.com/takehaya/bpf-ninja/commit/d645dcc53f777c4656d318d410381f5d21864230))
* **program:** attach the flow-dissector companion fentry first and refuse busy tail-call targets ([5a5e3a7](https://github.com/takehaya/bpf-ninja/commit/5a5e3a7d1b1d9a395f7a503c9b2a161002726f40))
* **program:** count dead tail calls and keep the freplace message in the tail call guard ([86be19f](https://github.com/takehaya/bpf-ninja/commit/86be19f8a8e9848966dc0d8d69fefed593d38bbe))
* **program:** do not attach where the kernel mishandles an __int128 parameter ([b101b10](https://github.com/takehaya/bpf-ninja/commit/b101b103eef10e5688288d2c2c3e8f668b81ce06))
* **program:** do not attach where the kernel mishandles an __int128 parameter ([219b701](https://github.com/takehaya/bpf-ninja/commit/219b7012eeb57866b58d69889463d644477519ab))
* **program:** leave a cgroup's file cache out of the counter memory check ([f79659b](https://github.com/takehaya/bpf-ninja/commit/f79659b2fcca615325f1fddaf8710296b5d66126))
* **program:** refuse __int128 parameters of global functions before 6.6 too ([fe4b1b9](https://github.com/takehaya/bpf-ninja/commit/fe4b1b9e351d6563627e0c5a692c63fb0c771fc6))
* **program:** stop captures from making the failing tail-call attach on 7.0 to 7.2.5 ([86e66bb](https://github.com/takehaya/bpf-ninja/commit/86e66bb3e96f8bf63536aef44aba5ad1c507893a))
* **stat:** ask for --func when an entry has no counter arguments ([d60b270](https://github.com/takehaya/bpf-ninja/commit/d60b270693d21180e0f72709f096719703c6d259))
* **stat:** check every load before replacement and report late attaches ([c6b6d53](https://github.com/takehaya/bpf-ninja/commit/c6b6d538f016e37a3a6a577f62a114ec221a330a))
* **stat:** count failed packet copies as unreadable before filtering ([b098b02](https://github.com/takehaya/bpf-ninja/commit/b098b022fefcddd072f5634c761d97bb048fe65c))
* **stat:** deliver every final key and report stopped counters and gaps ([9e0e85c](https://github.com/takehaya/bpf-ninja/commit/9e0e85c52fccd1fd7a977a263ca836fdb1ac160d))
* **stat:** display ICMP gateways and IGMP groups as IPv4 addresses ([e7f1aa2](https://github.com/takehaya/bpf-ninja/commit/e7f1aa2a54d5f7d1accf13355ad441d5aaa4ecdd))
* **stat:** drain and merge captures independently of count output errors ([03f3f51](https://github.com/takehaya/bpf-ninja/commit/03f3f51ed05e02fc5e81bdd59993ba09906e2de3))
* **stat:** fail stat add when no loaded program can be counted ([545c559](https://github.com/takehaya/bpf-ninja/commit/545c559ee1b6603cbfd809af7d556c126a654192))
* **stat:** flag uncovered XDP replacements per followed hook ([ae623fc](https://github.com/takehaya/bpf-ninja/commit/ae623fc9e635cd58c9e3a7137a097bd9b5bcb79f))
* **stat:** follow reloads beside inject-run and print its final call totals ([efa2c75](https://github.com/takehaya/bpf-ninja/commit/efa2c75d2f63e2b930dffa0072a586296241b6e8))
* **stat:** give back the memory and row of a failed counter attach ([5717f26](https://github.com/takehaya/bpf-ninja/commit/5717f26a136af86d368b0661231dd0c0b0ddb6ff))
* **stat:** handle a skipped first point when summing programs ([a0a4a9b](https://github.com/takehaya/bpf-ninja/commit/a0a4a9ba26c67db2065deab71648c3fd863f1769))
* **stat:** honor --record when saving matching packets ([5a42073](https://github.com/takehaya/bpf-ninja/commit/5a42073ad2c98f29dbdfe92fabb839f207061d5b))
* **stat:** keep a deleted counter until its final counts are delivered ([c789134](https://github.com/takehaya/bpf-ninja/commit/c789134a2d668affbf1181d1d051efd6f35e6a4b))
* **stat:** keep packetless calls when counting constant expressions ([65c8cd4](https://github.com/takehaya/bpf-ninja/commit/65c8cd4381c09c3d8121ff60adc3ac5f860a7272))
* **stat:** let stat reattach recover from a counter link held elsewhere ([76aa189](https://github.com/takehaya/bpf-ninja/commit/76aa189afa458a83ca4ffd4f80921102ad6785ac))
* **stat:** let the last matching request decide what is counted ([33d8bdd](https://github.com/takehaya/bpf-ninja/commit/33d8bddf0f46041c035ceaf9911296db1fb935fd))
* **stat:** list a table with lost updates as incomplete ([ec8be4d](https://github.com/takehaya/bpf-ninja/commit/ec8be4df6f06beab7a9b880d7004f3f2cf703e4c))
* **stat:** name errno keys on BTF-tagged signed call results ([7b52a0b](https://github.com/takehaya/bpf-ninja/commit/7b52a0be2988020a7877fd5527789293b9f746c0))
* **stat:** preserve capture context when saving matching packets ([181f036](https://github.com/takehaya/bpf-ninja/commit/181f03679afd546fa5fd7ba484982d1dec3e576f))
* **stat:** preserve waiting requests and report which hooks still count ([ddaf9d3](https://github.com/takehaya/bpf-ninja/commit/ddaf9d3ab34dede92984d9416cdfc1d71c64ec95))
* **stat:** reduce verifier paths for grouped histograms and explain complexity refusals ([2e3c7e1](https://github.com/takehaya/bpf-ninja/commit/2e3c7e1e01446f3794b8b39919ad30603c2defbd))
* **stat:** refresh tags only for attached counter slots ([b0aa6f2](https://github.com/takehaya/bpf-ninja/commit/b0aa6f2a218b2ce04b4c39549a9c030f051e3796))
* **stat:** refund unused key rows after a follower seed fails ([8a5fe0e](https://github.com/takehaya/bpf-ninja/commit/8a5fe0ea6e91c3861a5852b7114d173298eb1552))
* **stat:** refuse global flags that a counter command would ignore ([f2ea56f](https://github.com/takehaya/bpf-ninja/commit/f2ea56ff0d5bee91376e0f0644c92d17f6e58047))
* **stat:** reject conflicting rule filters before starting the loader ([cdd1be8](https://github.com/takehaya/bpf-ninja/commit/cdd1be81a44a502ceb5bba3eadb21bec5c9a46db))
* **stat:** release queued reader slots on disconnect ([59eaf66](https://github.com/takehaya/bpf-ninja/commit/59eaf66ae98a758f7ff0606a3e6926163de8e25b))
* **stat:** replace a counter although a program it never counted cannot be counted ([652c227](https://github.com/takehaya/bpf-ninja/commit/652c2276244409880eaab11a1a407de2f20a56cf))
* **stat:** report rule counters whose loads fell back to the original program ([5caf897](https://github.com/takehaya/bpf-ninja/commit/5caf897065649802e392985c7af7cc6221efb1a8))
* **stat:** reuse waiting reservations and compare effective key limits ([8b28c9e](https://github.com/takehaya/bpf-ninja/commit/8b28c9e50b7bb32a73a4c0ec9ce47358e803f7f3))
* **stat:** verify static argument registers for filtered counts ([bd0d7b4](https://github.com/takehaya/bpf-ninja/commit/bd0d7b4d6a27abc39f4afb93b5af1a6a5ef379ff))
* **syscallhook:** handle SIGSTOP delivery stops during remote syscall replay ([60eac17](https://github.com/takehaya/bpf-ninja/commit/60eac175f65b49efaea515175b58eba527949bdb))
* **syscallhook:** ignore Linux 7.3 subprog lines in verifier stats checks ([3e8be97](https://github.com/takehaya/bpf-ninja/commit/3e8be97ba651b18aa50189454f1a1668b89af512))


### ⚡ Performance Improvements

* **output:** validate each open shard once and reuse packet option buffers ([e79e5a6](https://github.com/takehaya/bpf-ninja/commit/e79e5a63a7f6e74f927b84bf6af94556d613b7df))


### 📝 Documentation

* **capture:** explain the per-packet software fallback for rx-hwts ([4e1323a](https://github.com/takehaya/bpf-ninja/commit/4e1323a8dfd05ab63bd8f81285bad70eec228a7f))
* default to English, show the sinker inline and simplify heading links ([#436](https://github.com/takehaya/bpf-ninja/issues/436)) ([baae288](https://github.com/takehaya/bpf-ninja/commit/baae28898ea20c29ce9f0ae79d559aae9eba18b7))
* describe counting with --stat ([2a20f17](https://github.com/takehaya/bpf-ninja/commit/2a20f170e83a4c6d187b46bfa457615cf8b73a0b))
* describe the tail call guard for traced functions and the flow-dissector attach order ([ed791b5](https://github.com/takehaya/bpf-ninja/commit/ed791b5788ad23f7ef390a661705f9234ea04bbc))
* describe what the argument position check accepts and refuses ([31bee69](https://github.com/takehaya/bpf-ninja/commit/31bee69bc5f24a8452b42359c73088e958da9c42))
* distinguish summarized keys from counter overflow ([e8bf11f](https://github.com/takehaya/bpf-ninja/commit/e8bf11fe43a202dd35a6d71c2e35b3d0af80b987))
* explain argument sums, missing values and overflow ([d6671b1](https://github.com/takehaya/bpf-ninja/commit/d6671b11e4e27ebefb0266761742efa51cf5838e))
* explain counter row limits and memory costs in both guides ([003800c](https://github.com/takehaya/bpf-ninja/commit/003800cfa377c40c087ac56c5ec5ac520ebc4ff4))
* explain grouped hook counters and their limits ([7c195a7](https://github.com/takehaya/bpf-ninja/commit/7c195a7c29ef9a4559d8b8d3b655ad09d7eb32ad))
* explain lookup rates and combined program counts ([16b701a](https://github.com/takehaya/bpf-ninja/commit/16b701aa33cb2c60e507f5cca5b4210ed744c297))
* explain loop writes and limits of forwarded argument checks ([0e98870](https://github.com/takehaya/bpf-ninja/commit/0e988705da9f0d1dd8cdc694a69416b4beded47c))
* explain rule counters and the lifetime of injected hooks ([d43fe7d](https://github.com/takehaya/bpf-ninja/commit/d43fe7d433c31b06979ec58d05147475c2b6e0e6))
* explain stopped counters, retries and failed adds ([519dede](https://github.com/takehaya/bpf-ninja/commit/519deded45c4b9e3466e7e68b697b0e6b2826fb1))
* explain the refusal of functions with an __int128 parameter ([00fdd69](https://github.com/takehaya/bpf-ninja/commit/00fdd69a8319fde3fa6b6bb6d488bb4492073c1e))
* **figures:** improve Japanese and Latin type in the capture points diagram ([db614d1](https://github.com/takehaya/bpf-ninja/commit/db614d1c57f8208eca51b3d581603978dbc210ab))
* **figures:** improve readability of the capture points diagram ([5ba5f36](https://github.com/takehaya/bpf-ninja/commit/5ba5f369fcf160e97efc4633c64497fdf287188e))
* **figures:** show gated capture with a packet pair and use Source Han Sans JP ([eca16ee](https://github.com/takehaya/bpf-ninja/commit/eca16ee2dd56c229df70ca5ff8305f11b5a58946))
* **figures:** show gated capture with a packet pair and use Source Han Sans JP ([974a1a7](https://github.com/takehaya/bpf-ninja/commit/974a1a7aea35fd9b4cb82e639311d136f7e1efcd))
* **figures:** simplify capture, stack and verification diagrams across both guides ([757b681](https://github.com/takehaya/bpf-ninja/commit/757b681c269916fa015d5833c43776b6e0f591bd))
* **figures:** simplify packet, stack and verification diagrams and share guide typography ([e5917a9](https://github.com/takehaya/bpf-ninja/commit/e5917a9d7011a3f17571b63f9c78a46bf3ea2a94))
* fix mdBook strict prose density and EN/JA parity ([ea250bc](https://github.com/takehaya/bpf-ninja/commit/ea250bc6be5dcad59b4a3996adbd5878e1d9a2b2))
* **inject-run:** say that a flag before the command name is refused ([25df9ce](https://github.com/takehaya/bpf-ninja/commit/25df9ce8d92a052f80fdd1d50af6742271b33d9f))
* **kunai:** add named constant examples to guides and fix mdBook code spans ([dc43c54](https://github.com/takehaya/bpf-ninja/commit/dc43c54a5b3cdf9c6bae09caf16e18588a914ebc))
* **kunai:** clarify udp/wireguard port-51820 dispatch comment ([f46daff](https://github.com/takehaya/bpf-ninja/commit/f46dafff129084a7e0ae643b0c421415858a6f33))
* **kunai:** describe value expressions and missing results ([ba824c7](https://github.com/takehaya/bpf-ninja/commit/ba824c7ad220f0efa87e57bdd44b254f0219e4c2))
* **kunai:** document CaptureAll and correct the self-loop refusal advice ([daa05f2](https://github.com/takehaya/bpf-ninja/commit/daa05f29542d31a7c7af8c7f3c1762137ac6c361))
* **kunai:** satisfy prose density limits in dsl-vocab-authoring ([7d0fb89](https://github.com/takehaya/bpf-ninja/commit/7d0fb891fbbde1b5d2a8e65c0e1b39860d1b4196))
* **kunai:** split bundled protocol paragraph to satisfy prose density ([587c56a](https://github.com/takehaya/bpf-ninja/commit/587c56abf917a485bdece71e49cc090839898a95))
* **kunai:** sync Laws.lean proof line numbers and gtp help excerpt ([2072e39](https://github.com/takehaya/bpf-ninja/commit/2072e39d8a28b064468840434ebcaa8f717081e9))
* **kunai:** tighten prose density in dsl-types and host-abi-reference ([79f60ca](https://github.com/takehaya/bpf-ninja/commit/79f60ca6cd6c3aff4ab824f9eb86ac34a4970107))
* name the empty union among the cases the argument check misses ([b00c24c](https://github.com/takehaya/bpf-ninja/commit/b00c24c8393080ce776f3cef5c84bf957de9fa76))
* **output:** describe identity storage and which shards the merge accepts ([d307058](https://github.com/takehaya/bpf-ninja/commit/d3070588373ed361c582e64667c197083233932d))
* **output:** name the Wireshark menu without bold, as the density check asks ([bdc85fd](https://github.com/takehaya/bpf-ninja/commit/bdc85fd51359dd80391e36578587180bc89cc2a6))
* **output:** shorten the Japanese merge and hold descriptions ([808fcef](https://github.com/takehaya/bpf-ninja/commit/808fcef92efdeade5b87de3ddb4cf6760d0ce0ac))
* say that only bpf-ninja's own captures are refused on a traced function ([819d9e5](https://github.com/takehaya/bpf-ninja/commit/819d9e5814a3936632ee0e99626e4b84ec7b626f))
* say when a register read counts and that vectors are refused ([fecceea](https://github.com/takehaya/bpf-ninja/commit/fecceeac4491a23d14a4c5e19fd71c72071551aa))
* show how to choose and track counters across reloads ([361b13c](https://github.com/takehaya/bpf-ninja/commit/361b13c337b0e778d62b41017230be4b18c0f73b))
* show how to release old programs without resetting counts ([5d32b63](https://github.com/takehaya/bpf-ninja/commit/5d32b6366215b44b2af01f18b9eb9bc4c8fb1208))
* **site:** always open English at language-neutral URLs ([851e7c4](https://github.com/takehaya/bpf-ninja/commit/851e7c4ec33f7f6093aa7d45ae5462629008f60b))
* **site:** always open English at language-neutral URLs ([30baa58](https://github.com/takehaya/bpf-ninja/commit/30baa58e44e914dbbf6769551893e318495114d2))
* **site:** decode an old address before the 404 page reads it ([6dd07cf](https://github.com/takehaya/bpf-ninja/commit/6dd07cf6589e0ec7b1642b32a90a851c5ac73ef2))
* **site:** decode the site prefix of an old address too ([2b9d4e6](https://github.com/takehaya/bpf-ninja/commit/2b9d4e648169e383b114f98479ba391d4b3f7a6b))
* **site:** derive homepage buttons and cards from the icon palette ([02ddcbd](https://github.com/takehaya/bpf-ninja/commit/02ddcbd60d668c8bc3e736cbfd89c63d4d293dd9))
* **site:** drop stale archive wording from two comments ([1687928](https://github.com/takehaya/bpf-ninja/commit/16879282a9ce36c10e735f36f573dc0c054686e9))
* **site:** give the homepage an indigo and vermilion palette ([363cb63](https://github.com/takehaya/bpf-ninja/commit/363cb636b3540aba6e40fcd4613d25842fc2ecc3))
* **site:** keep README permalinks and anchor chapter pages ([67c2f0d](https://github.com/takehaya/bpf-ninja/commit/67c2f0dcb96aab09909219ed6ce02fdfe0c33bbd))
* **site:** let Intro inherit the page and sidebar backgrounds ([2d3d943](https://github.com/takehaya/bpf-ninja/commit/2d3d94371545b14cacb7ecb26c88cca7c44453fc))
* **site:** read revisions without a book on GitHub ([12e673e](https://github.com/takehaya/bpf-ninja/commit/12e673e4ae1f134f6b92778f61f5b8dc96dcd31a))
* **site:** read revisions without a book on GitHub ([e4df321](https://github.com/takehaya/bpf-ninja/commit/e4df32106929c02a1cbfecf9a08b2e0c73d19e50))
* **site:** restore the standard backgrounds on Intro ([e583dac](https://github.com/takehaya/bpf-ninja/commit/e583dac9510b4004ad7c1a48baa7c0dc06bb031f))
* **site:** treat a short hash of the book's commit as that commit ([589ca2a](https://github.com/takehaya/bpf-ninja/commit/589ca2acbfcac444a55290d500d896959e6a8fb2))
* **site:** use an indigo and vermilion palette for the homepage ([6180782](https://github.com/takehaya/bpf-ninja/commit/61807820f31779f77c759c8579ddd9dc29eb4cbc))
* **site:** use the bpf-ninja icon palette on the homepage ([516bc9f](https://github.com/takehaya/bpf-ninja/commit/516bc9f0c8970e4b18de60dd49fb45d453ecdaf1))
* **spec:** record that lookahead self-loops are refused ([789bfeb](https://github.com/takehaya/bpf-ninja/commit/789bfeb8804611f5a1607dde3d74165931a17d3d))
* state the tail call guard per function and list what it misses ([55adb98](https://github.com/takehaya/bpf-ninja/commit/55adb989f2518593e48e2fb72a7cafcf5c998de4))
* **stat:** explain counter lifetime, rule conflicts and the tail call check ([b9c479b](https://github.com/takehaya/bpf-ninja/commit/b9c479bd44cc4705d6b5feffeb4980aa8ae06563))
* **stat:** explain counter output and check the examples in both guides ([9517038](https://github.com/takehaya/bpf-ninja/commit/9517038ec0aa53a0043a456c7a80d2ffbba264dd))
* **stat:** match the finer tail call rule ([174b4b8](https://github.com/takehaya/bpf-ninja/commit/174b4b8c2878902ceac7887c1f594ef3bdf16685))
* **stat:** name what the attempt limit applies to ([09833ae](https://github.com/takehaya/bpf-ninja/commit/09833ae21bc7fe382a2cd00d99a0afaddcad3134))


### 🔧 Miscellaneous Chores

* **deps:** bump github.com/dafny-lang/DafnyRuntimeGo/v4 ([917b3ba](https://github.com/takehaya/bpf-ninja/commit/917b3ba8cacbda80160c222fd64acb5a174c006c))
* **deps:** bump the go-libraries group with 3 updates ([07d0e57](https://github.com/takehaya/bpf-ninja/commit/07d0e573501ba83edf5144869ec38626f876e9a7))
* merge main ([c426fff](https://github.com/takehaya/bpf-ninja/commit/c426fff25e4cf4ce7ae4b36a8c92cb1f136f645a))
* merge main ([d8b9d5e](https://github.com/takehaya/bpf-ninja/commit/d8b9d5e05dbbfa280b8eaf946a09fe45111441f2))
* merge main ([#468](https://github.com/takehaya/bpf-ninja/issues/468)) into fix/kunai-select-key-offsets ([126b966](https://github.com/takehaya/bpf-ninja/commit/126b966ef01be9a83e99c12319b6bf6f14ea6f0a))
* merge main ([#469](https://github.com/takehaya/bpf-ninja/issues/469)) into fix/kunai-select-key-offsets ([ef529c0](https://github.com/takehaya/bpf-ninja/commit/ef529c01d79ff871e7c7446713ca51e47cf29d0e))
* merge the argument fixes into the counters ([ffc1cc3](https://github.com/takehaya/bpf-ninja/commit/ffc1cc35c6b19d0d72202ea48d51347f45b41d86))
* merge the argument position and __int128 checks into the counters ([46ba68d](https://github.com/takehaya/bpf-ninja/commit/46ba68dfde7915c9bf42ca2f31fc234fca86798a))
* merge the argument position and tail call guards into the wide argument fix ([3980adb](https://github.com/takehaya/bpf-ninja/commit/3980adbe5895b4ed21ba298331eef266c66a1423))
* merge the finer tail call guard into the counters ([e5102cd](https://github.com/takehaya/bpf-ninja/commit/e5102cd3055f90ebfc0f517465fd05e9783e9265))
* merge the tail call guard fix ([62395a5](https://github.com/takehaya/bpf-ninja/commit/62395a55332e8f932a7f321835dd3b335b879a90))


### ♻️ Code Refactoring

* **output:** collect the session comment while detecting the shard layout ([1ea84fa](https://github.com/takehaya/bpf-ninja/commit/1ea84fae2efd3d24d69dfafbeedfb698bb488c57))
* **output:** share the multi-point writer and derive identity fields from the hook kind ([4a6447e](https://github.com/takehaya/bpf-ninja/commit/4a6447e82ea275095406d6e07e60658721395481))
* **stat:** remove lookup summaries and count each hook with --func ([4826181](https://github.com/takehaya/bpf-ninja/commit/482618105a14d6d3607650520c2b1df400108f00))

## [0.35.0](https://github.com/takehaya/bpf-ninja/compare/v0.34.2...v0.35.0) (2026-12-16)


### 🎉 Features

* **cli:** add --netns and --sockmap selectors, full hook examples, and bilingual docs ([#433](https://github.com/takehaya/bpf-ninja/issues/433)) ([a862ccc](https://github.com/takehaya/bpf-ninja/commit/a862ccc203a32059a01cb08420f39888ed99af3d))
* **hook:** add flow-dissector support for capture and inject-run ([#429](https://github.com/takehaya/bpf-ninja/issues/429)) ([b3bd883](https://github.com/takehaya/bpf-ninja/commit/b3bd883f2a6a01473648a98decb79a096d0eb588))
* **hook:** add lwt hook family and generalize static subprog check ([#428](https://github.com/takehaya/bpf-ninja/issues/428)) ([3bec7d3](https://github.com/takehaya/bpf-ninja/commit/3bec7d3ed0f3061a832d613175db7165a1170c3e))
* **hook:** add payload HostLayout and DLT_USER0 hooks for sk-skb and sk-msg ([#432](https://github.com/takehaya/bpf-ninja/issues/432)) ([fe09ed6](https://github.com/takehaya/bpf-ninja/commit/fe09ed62e9d84910a614e399785e3aee36cf439a))
* **hook:** add sk-reuseport support with L3 reconstruction ([#430](https://github.com/takehaya/bpf-ninja/issues/430)) ([4d2b02b](https://github.com/takehaya/bpf-ninja/commit/4d2b02ba84a803c2acf8988707d28ce7f097d977))
* **hook:** normalize byte-length verdicts and add socket-filter and sock-ops ([#431](https://github.com/takehaya/bpf-ninja/issues/431)) ([a27b231](https://github.com/takehaya/bpf-ninja/commit/a27b23148710db88cbb0958a6ce8402cacd08c97))


### 🐛 Bug Fixes

* **kunai:** write octal integers with 0o and refuse a bare leading zero ([#394](https://github.com/takehaya/bpf-ninja/issues/394)) ([ebfc76e](https://github.com/takehaya/bpf-ninja/commit/ebfc76ef2aa7a3447f4e32f8dc8e351a9e7139cd))
* **lean:** align Kunai checks, proofs and packet reads with the Go implementation ([#418](https://github.com/takehaya/bpf-ninja/issues/418)) ([2da3a40](https://github.com/takehaya/bpf-ninja/commit/2da3a40a1387083f5857082cb7511f1d0e1c9b56))


### ⚡ Performance Improvements

* **program:** optimize tracing filter scratch, gated early-skip, and batched static probe reads ([#435](https://github.com/takehaya/bpf-ninja/issues/435)) ([85dff39](https://github.com/takehaya/bpf-ninja/commit/85dff391944a196de5aa5d22083a157055ca2b74))


### 📝 Documentation

* add icon trivia and show real DSL help in the tunnel examples ([#420](https://github.com/takehaya/bpf-ninja/issues/420)) ([17dbe00](https://github.com/takehaya/bpf-ninja/commit/17dbe002991dc6ff3ae2167532e09d3adc826eeb))
* add internal pages and figures for inject-run's rewrite, supervisor and checks ([#383](https://github.com/takehaya/bpf-ninja/issues/383)) ([566b2bd](https://github.com/takehaya/bpf-ninja/commit/566b2bd6726221ae889ad3456777e884126e95d9))
* add Japanese pages for capture completion and inject-run ([#375](https://github.com/takehaya/bpf-ninja/issues/375)) ([c0a3162](https://github.com/takehaya/bpf-ninja/commit/c0a3162d5285aed6be0865aace6660626d349f09))
* add the English DSL and CLI references, and correct three flag help texts ([#389](https://github.com/takehaya/bpf-ninja/issues/389)) ([ada2c29](https://github.com/takehaya/bpf-ninja/commit/ada2c291a49ea1d7f7e245c0cf39da0cafef7996))
* add the English guides for capture, the Kunai DSL, recipes and operation ([#386](https://github.com/takehaya/bpf-ninja/issues/386)) ([17b5318](https://github.com/takehaya/bpf-ninja/commit/17b5318dfc4a7e2285ee19161ab7f28f5d13d3d7))
* add the English injection internals and decision records, and retire two old design documents ([#387](https://github.com/takehaya/bpf-ninja/issues/387)) ([f063f46](https://github.com/takehaya/bpf-ninja/commit/f063f460ea82fc6f4302306021370625257e6910))
* add the English internal pages for the capture path and the Kunai compiler ([#388](https://github.com/takehaya/bpf-ninja/issues/388)) ([7adb893](https://github.com/takehaya/bpf-ninja/commit/7adb89397341ba9b09d4dd9114e5728175f78158))
* add the logos and the mascot, and drop the note about the old name ([#378](https://github.com/takehaya/bpf-ninja/issues/378)) ([7a5d042](https://github.com/takehaya/bpf-ninja/commit/7a5d04201e6d3da531fded81e3428f8b23a3865d))
* align mdBook and Kunai READMEs with all 11 hook kinds ([#434](https://github.com/takehaya/bpf-ninja/issues/434)) ([b94fea5](https://github.com/takehaya/bpf-ninja/commit/b94fea591d34bdada389f9807d4901fd1bbe30f1))
* apply the selected theme before rendering archived pages ([#415](https://github.com/takehaya/bpf-ninja/issues/415)) ([f4ed593](https://github.com/takehaya/bpf-ninja/commit/f4ed5932dfe3b457d3fbffcc091b88c9f7a81db0))
* bring the Japanese inject-run pages level with the English ones and add two reference pages to both books ([#390](https://github.com/takehaya/bpf-ninja/issues/390)) ([cf5bea8](https://github.com/takehaya/bpf-ninja/commit/cf5bea85789b5972d9f2b48a818f662eca90fdb2))
* browse release tags and commit permalinks in both books ([#414](https://github.com/takehaya/bpf-ninja/issues/414)) ([81e61e7](https://github.com/takehaya/bpf-ninja/commit/81e61e7c58bc443f50de090d7858e3182510ac60))
* clarify gated capture hold/counters, cap section list volume, and clean up JA translationese ([#407](https://github.com/takehaya/bpf-ninja/issues/407)) ([b1364c1](https://github.com/takehaya/bpf-ninja/commit/b1364c149163855f8643a96402953ce432dc600c))
* connect the mascot to an eggplant-shaped fishing weight ([#424](https://github.com/takehaya/bpf-ninja/issues/424)) ([9bdd4ff](https://github.com/takehaya/bpf-ninja/commit/9bdd4ffc834963c6d21bbbfb4516764a03755fdd))
* correct and clarify the places a first read found wrong or unclear ([#400](https://github.com/takehaya/bpf-ninja/issues/400)) ([aea66bf](https://github.com/takehaya/bpf-ninja/commit/aea66bf642ef7c15cc98b6933bca972297e2f0f2))
* correct descriptions that disagree with the implementation ([#368](https://github.com/takehaya/bpf-ninja/issues/368)) ([d89d110](https://github.com/takehaya/bpf-ninja/commit/d89d11011108704852b196ebb554513b5714d14d))
* correct stale facts in the Kunai reference pages ([#374](https://github.com/takehaya/bpf-ninja/issues/374)) ([6e89d43](https://github.com/takehaya/bpf-ninja/commit/6e89d43f0acfbf9ab1d0756e0ed0f5513c1b181b))
* describe the 0o prefix and the address re-read in the Kunai lexer internals ([#395](https://github.com/takehaya/bpf-ninja/issues/395)) ([e924a75](https://github.com/takehaya/bpf-ninja/commit/e924a7536e3fec0830ca33580bce56d960b2457e))
* end Japanese headings on a predicate and drop emoji marks from the type tables ([#402](https://github.com/takehaya/bpf-ninja/issues/402)) ([0b2d52c](https://github.com/takehaya/bpf-ninja/commit/0b2d52c05d7867193ad58f2f09cc3e32a7440753))
* enforce prose density in site build and add protocol, arg-filter, and regionval figures ([#405](https://github.com/takehaya/bpf-ninja/issues/405)) ([0a63a06](https://github.com/takehaya/bpf-ninja/commit/0a63a0618cb8e4a3781e8fb091e637d0f3fe4e6b))
* even out sentence splits, link texts and table style left over from the prose polish ([#403](https://github.com/takehaya/bpf-ninja/issues/403)) ([7fa1582](https://github.com/takehaya/bpf-ninja/commit/7fa1582963b5f998b6a78c971b77b9063136641a))
* explain the idea behind each logo first and standardize eBPF Map terminology ([#422](https://github.com/takehaya/bpf-ninja/issues/422)) ([3b8732f](https://github.com/takehaya/bpf-ninja/commit/3b8732f665967285d5e6e35aae31e035bcafad39))
* finish the polite form in the Japanese DSL and usage pages ([#393](https://github.com/takehaya/bpf-ninja/issues/393)) ([1b9d1b5](https://github.com/takehaya/bpf-ninja/commit/1b9d1b5e2baca3e447f033991d88e74b1b7ff2a6))
* fix the Japanese usage and DSL pages where they disagreed with the code, and add the Japanese attach troubleshooting page ([#391](https://github.com/takehaya/bpf-ninja/issues/391)) ([e99b64b](https://github.com/takehaya/bpf-ninja/commit/e99b64bf2e447c463b771b67c85fbdae18c416fc))
* group Kunai guides, language reference and Go APIs in one section ([#419](https://github.com/takehaya/bpf-ninja/issues/419)) ([db1d4b7](https://github.com/takehaya/bpf-ninja/commit/db1d4b7b2fbfe6bfdf1f9b28c22cd4d2f20f9fb4))
* illustrate member reads and hook results with a shared bpf-ninja palette ([#427](https://github.com/takehaya/bpf-ninja/issues/427)) ([bdff72a](https://github.com/takehaya/bpf-ninja/commit/bdff72a2a00972f3f5c1ea294da672de2f5cab35))
* illustrate split-core placement and clarify the logo stories ([#423](https://github.com/takehaya/bpf-ninja/issues/423)) ([47dc870](https://github.com/takehaya/bpf-ninja/commit/47dc870402ea5970f29f652dd2ff0cc5afd3e1bf))
* illustrate tuning and split Kunai compiler guides and decision history ([#421](https://github.com/takehaya/bpf-ninja/issues/421)) ([17df63d](https://github.com/takehaya/bpf-ninja/commit/17df63d6de42b9b11e692e2de1cd6a6d068dde08))
* improve site readability, navigation and diagram zoom in both languages ([#409](https://github.com/takehaya/bpf-ninja/issues/409)) ([697d534](https://github.com/takehaya/bpf-ninja/commit/697d534e59141a1d5e7d321b7bb190296b82179e))
* **inject-run:** correct statements that are broader or narrower than the code ([#376](https://github.com/takehaya/bpf-ninja/issues/376)) ([1efbff6](https://github.com/takehaya/bpf-ninja/commit/1efbff6ca15d6e818b744dc89849ac4e2cc6aa5c))
* link capture recipes and both test guides from the home pages ([#413](https://github.com/takehaya/bpf-ninja/issues/413)) ([b72c8c8](https://github.com/takehaya/bpf-ninja/commit/b72c8c8abc6ee78c3d1d8982612446aa28586a8e))
* link Kunai semantics to Lean definitions and checked proofs by revision ([#417](https://github.com/takehaya/bpf-ninja/issues/417)) ([8da62d0](https://github.com/takehaya/bpf-ninja/commit/8da62d0f107d3ae84762ba01ea6760f68d4e9162))
* make Kunai DSL judgments readable on desktop and mobile ([#416](https://github.com/takehaya/bpf-ninja/issues/416)) ([6d44e10](https://github.com/takehaya/bpf-ninja/commit/6d44e10986a7fc62484239bcd06c864ce7689bce))
* make the root README a short entry page ([#397](https://github.com/takehaya/bpf-ninja/issues/397)) ([3cb9158](https://github.com/takehaya/bpf-ninja/commit/3cb9158757008284befe86a23f30ca6157796bc3))
* move manual XDP capture to Usage and align guide titles ([#412](https://github.com/takehaya/bpf-ninja/issues/412)) ([1c0c474](https://github.com/takehaya/bpf-ninja/commit/1c0c47446dc688735e10a7020e2160f95b96f244))
* overhaul runnable examples, fix website link bugs, and unify CLI and JA/EN consistency ([#408](https://github.com/takehaya/bpf-ninja/issues/408)) ([4bd017b](https://github.com/takehaya/bpf-ninja/commit/4bd017be8664b5afc942b8ce5eb5afee31c22764))
* polish Japanese and English prose and add capture-points figure ([#401](https://github.com/takehaya/bpf-ninja/issues/401)) ([8578be1](https://github.com/takehaya/bpf-ninja/commit/8578be1e2a293b366575573dd6c1c03b113d8bee))
* put the remaining plain-form Japanese pages into polite form ([#392](https://github.com/takehaya/bpf-ninja/issues/392)) ([433e124](https://github.com/takehaya/bpf-ninja/commit/433e1248edcc8d64e3c9e21f25a60adb1e6bfcd8))
* remove moved-section stubs from the DSL guide and sync the Japanese guides ([#369](https://github.com/takehaya/bpf-ninja/issues/369)) ([c8bd412](https://github.com/takehaya/bpf-ninja/commit/c8bd41205e6685706952145fd6f09cae1edcec25))
* reorganise the Japanese guides and reference by subject ([#382](https://github.com/takehaya/bpf-ninja/issues/382)) ([d8ff586](https://github.com/takehaya/bpf-ninja/commit/d8ff5864f971521bec6fe74de3add61bec87fe53))
* replace the ASCII diagrams in the Japanese internal pages with figures ([#385](https://github.com/takehaya/bpf-ninja/issues/385)) ([241e31f](https://github.com/takehaya/bpf-ninja/commit/241e31f068197777d5d63f28f9cd9df8a8555998))
* restructure dense prose to STE-100 limits and add tc VLAN figure ([#404](https://github.com/takehaya/bpf-ninja/issues/404)) ([513681b](https://github.com/takehaya/bpf-ninja/commit/513681bb3f55e141a96e705677e4a7076412cf69))
* rewrite the Japanese capture datapath page against the current code ([#377](https://github.com/takehaya/bpf-ninja/issues/377)) ([f021f28](https://github.com/takehaya/bpf-ninja/commit/f021f288f0d6e5f1a5463ae3c010f9f40757bb76))
* rewrite the Kunai compiler internals from the current code ([#381](https://github.com/takehaya/bpf-ninja/issues/381)) ([322e35e](https://github.com/takehaya/bpf-ninja/commit/322e35e32271c9e1c203c978898086fc7257334c))
* separate common capture recipes from isolated network checks ([#411](https://github.com/takehaya/bpf-ninja/issues/411)) ([5903107](https://github.com/takehaya/bpf-ninja/commit/5903107f5b9d58d36b6c36f0414333a6abd07ecc))
* split dense leaf sections, add stack-floor figure, and polish Japanese prose with yomiyasu ([#406](https://github.com/takehaya/bpf-ninja/issues/406)) ([fe66d73](https://github.com/takehaya/bpf-ninja/commit/fe66d73053460ab072abb77ad468f327c1a1fcc0))
* split long sentences and drop end-of-sentence parentheses ([#398](https://github.com/takehaya/bpf-ninja/issues/398)) ([991d227](https://github.com/takehaya/bpf-ninja/commit/991d227ea301a4f97444373d8ee09a274f232a45))
* split the English inject-run page into the seven pages of the Japanese book ([#384](https://github.com/takehaya/bpf-ninja/issues/384)) ([36e6508](https://github.com/takehaya/bpf-ninja/commit/36e65085b08492697b018c93b78018c734a295d7))
* use the bundled Open Sans face throughout the site ([#426](https://github.com/takehaya/bpf-ninja/issues/426)) ([51b1545](https://github.com/takehaya/bpf-ninja/commit/51b154542817c9cacb8cdf718bd503031983e098))
* use the wordmark logos and move the logo files to docs/icons ([#396](https://github.com/takehaya/bpf-ninja/issues/396)) ([bbdec0e](https://github.com/takehaya/bpf-ninja/commit/bbdec0efbb6f52df3bb46f9a9bb1204ea31cf71f))
* version theme and diagram URLs to refresh cached assets ([#410](https://github.com/takehaya/bpf-ninja/issues/410)) ([2b3a064](https://github.com/takehaya/bpf-ninja/commit/2b3a06444585be547eb433104ebae6d19df7564e))
* **website:** add mdBook + TikZ figure pipeline and GitHub Pages workflow ([#366](https://github.com/takehaya/bpf-ninja/issues/366)) ([a4d0b36](https://github.com/takehaya/bpf-ninja/commit/a4d0b36d7d4d311e9e0dd98f588c96383a363ad1))
* **website:** build a Japanese and an English book for each version ([#379](https://github.com/takehaya/bpf-ninja/issues/379)) ([aaab2cd](https://github.com/takehaya/bpf-ninja/commit/aaab2cd70a742303e00708ce0de62332f68431a9))
* **website:** build each release tag as its own version with a selector ([#371](https://github.com/takehaya/bpf-ninja/issues/371)) ([068aa0a](https://github.com/takehaya/bpf-ninja/commit/068aa0a01e0df3e112d406ce0ad2a1ad3ad7543c))
* **website:** group Part 4 into three chapters ([#373](https://github.com/takehaya/bpf-ninja/issues/373)) ([3b91f8a](https://github.com/takehaya/bpf-ninja/commit/3b91f8a44dd92fd7b68a8f82b3cf027f3cc779d2))
* **website:** make sidebar parts and chapters collapsible ([#370](https://github.com/takehaya/bpf-ninja/issues/370)) ([59aaf0e](https://github.com/takehaya/bpf-ninja/commit/59aaf0e3c04df56c26e13ff6821023216eddda03))
* **website:** open the sidebar by default and remember collapsed sections ([#380](https://github.com/takehaya/bpf-ninja/issues/380)) ([b91cd86](https://github.com/takehaya/bpf-ninja/commit/b91cd86f04bb9c454e257b67760463c49a04af19))

## [0.34.2](https://github.com/takehaya/bpf-ninja/compare/v0.34.1...v0.34.2) (2026-12-08)


### 🐛 Bug Fixes

* **helpergen:** sort joined prototype names when reporting return-type errors ([#359](https://github.com/takehaya/bpf-ninja/issues/359)) ([b510270](https://github.com/takehaya/bpf-ninja/commit/b510270b82f78cd2cb482985684daeaa75a20a6f))
* **inject-run:** validate --lookups-kinds before creating --hooks-json ([#356](https://github.com/takehaya/bpf-ninja/issues/356)) ([ba4b2b4](https://github.com/takehaya/bpf-ninja/commit/ba4b2b49d344e368dbecb1916fc9eb9ac6ef924f))
* **injectcheck:** reject unsupported argument roles in wrapperArm ([#364](https://github.com/takehaya/bpf-ninja/issues/364)) ([e30a360](https://github.com/takehaya/bpf-ninja/commit/e30a360f34cb31e90843468877440462ea201d5a))
* **injectcheck:** share format version checks between UnmarshalJSON and Validate ([#354](https://github.com/takehaya/bpf-ninja/issues/354)) ([2571509](https://github.com/takehaya/bpf-ninja/commit/2571509715033f7691209aaf4347700bfe05435e))
* **injectcheck:** traverse pointer types when checking canonical JSON field names ([#353](https://github.com/takehaya/bpf-ninja/issues/353)) ([01fdeb7](https://github.com/takehaya/bpf-ninja/commit/01fdeb71e2839f72e69ba075aad232f90ae61963))
* **output:** preserve shard interface table in standalone exit-mode merge ([#358](https://github.com/takehaya/bpf-ninja/issues/358)) ([24c4d8e](https://github.com/takehaya/bpf-ninja/commit/24c4d8ee034d02d7ec6cbceec2a0979ff5cc918a))
* **output:** stop multi-point fast batch when lazy interface creation fails ([#357](https://github.com/takehaya/bpf-ninja/issues/357)) ([e97b8b5](https://github.com/takehaya/bpf-ninja/commit/e97b8b5e93cc63d4a4045d625f35c5c326382e6d))
* **output:** validate pcap-ng block bodies and options before gopacket reads a shard ([#352](https://github.com/takehaya/bpf-ninja/issues/352)) ([fe0b61a](https://github.com/takehaya/bpf-ninja/commit/fe0b61a961fe1d13bccc80a6a0e1eea94d78c087))
* **p4lite:** reject trailing commas in annotations, parameter lists, and select lists ([#363](https://github.com/takehaya/bpf-ninja/issues/363)) ([06c94a5](https://github.com/takehaya/bpf-ninja/commit/06c94a58d7bc5f3e00bd2b4b69e160a482cf1368))
* **syscallhook:** include pending newborn children in the target-exit wait log ([#355](https://github.com/takehaya/bpf-ninja/issues/355)) ([67b1de4](https://github.com/takehaya/bpf-ninja/commit/67b1de477022387549db453d1ee2369858716cff))
* **test:** send frames directly in the tail call subfunction test ([#349](https://github.com/takehaya/bpf-ninja/issues/349)) ([fb17947](https://github.com/takehaya/bpf-ninja/commit/fb1794754f45b6e6f9e3fdc2e17976e9a6c6a4e4))


### 📝 Documentation

* **codegen:** move emitInSetPredicate doc comment above its function ([#360](https://github.com/takehaya/bpf-ninja/issues/360)) ([cda08b0](https://github.com/takehaya/bpf-ninja/commit/cda08b0ee8f8052c25afafb163d25cda24033447))


### ♻️ Code Refactoring

* bring every function to cognitive complexity 25 or below and gate it at 30 ([#350](https://github.com/takehaya/bpf-ninja/issues/350)) ([95b6a95](https://github.com/takehaya/bpf-ninja/commit/95b6a95a73e34bf03cb819ddd945f1b2c809f667))
* **cli:** drop unreachable error return from resolveFilterSyntax ([#361](https://github.com/takehaya/bpf-ninja/issues/361)) ([bbf6a36](https://github.com/takehaya/bpf-ninja/commit/bbf6a36eda9c0df342a2a920cbc9d1511b51a20b))
* **ctxflow:** drop unreachable callerless branch in refuseUnsettled ([#362](https://github.com/takehaya/bpf-ninja/issues/362)) ([e7abb30](https://github.com/takehaya/bpf-ninja/commit/e7abb3097c2548af6d5cd1f4835449f0fa436f56))

## [0.34.1](https://github.com/takehaya/bpf-ninja/compare/v0.34.0...v0.34.1) (2026-12-01)


### 🐛 Bug Fixes

* **ci:** lint every changed file, including files at the repository root ([#344](https://github.com/takehaya/bpf-ninja/issues/344)) ([181874e](https://github.com/takehaya/bpf-ninja/commit/181874eded237d5e0e2a26235c182ef725fba437))
* **inject-run:** stop waiting for validator output held by a descendant ([#348](https://github.com/takehaya/bpf-ninja/issues/348)) ([7f18cf9](https://github.com/takehaya/bpf-ninja/commit/7f18cf90651dc416864728b1de7320929a02d53b))
* **test:** number the integration veth pair outside 10.0.0.0/24 ([#347](https://github.com/takehaya/bpf-ninja/issues/347)) ([98243c9](https://github.com/takehaya/bpf-ninja/commit/98243c9e231def91bcbf9e0c59e74690840871f5))

## [0.34.0](https://github.com/takehaya/bpf-ninja/compare/v0.33.1...v0.34.0) (2026-12-01)


### 🎉 Features

* **inject-run:** validate each rewrite with the region validator before it loads ([#343](https://github.com/takehaya/bpf-ninja/issues/343)) ([8c00cbc](https://github.com/takehaya/bpf-ninja/commit/8c00cbc3dbd24caa70b6a7a677d7703ee4c9b851))

## [0.33.1](https://github.com/takehaya/bpf-ninja/compare/v0.33.0...v0.33.1) (2026-11-24)


### 🐛 Bug Fixes

* **cli:** refuse --ringbuf-size values that do not fit in 32 bits ([#341](https://github.com/takehaya/bpf-ninja/issues/341)) ([0bc5757](https://github.com/takehaya/bpf-ninja/commit/0bc5757a11591714dc01ac85ac7bdcbbc8085b5b))
* **inject:** keep R10 read-only in packet analysis ([#340](https://github.com/takehaya/bpf-ninja/issues/340)) ([d35dd50](https://github.com/takehaya/bpf-ninja/commit/d35dd50457d204cec4f80604348bf4360fc46d7c))

## [0.33.0](https://github.com/takehaya/bpf-ninja/compare/v0.32.0...v0.33.0) (2026-11-22)


### 🎉 Features

* **arg-filter:** select array elements and the halves of status ([#314](https://github.com/takehaya/bpf-ninja/issues/314)) ([8277294](https://github.com/takehaya/bpf-ninja/commit/8277294524e187354a5d3af1d9f0127b0664a4b2))
* **capture:** follow a generated hook across program loads ([#333](https://github.com/takehaya/bpf-ninja/issues/333)) ([a2b1b28](https://github.com/takehaya/bpf-ninja/commit/a2b1b28a36c6db7f7a9ac8e5779757812e94b6b2))
* **capture:** record hook decision state in pcapng comments ([#296](https://github.com/takehaya/bpf-ninja/issues/296)) ([959acc3](https://github.com/takehaya/bpf-ninja/commit/959acc36ec0005e9c9d4992b179a0d03345a8e2c))
* **filter:** select calls by pointer members and scalar pointees ([#281](https://github.com/takehaya/bpf-ninja/issues/281)) ([43900b4](https://github.com/takehaya/bpf-ninja/commit/43900b413f20b33e78571ce780ebdbbfbde3a743))
* **inject-run:** derive stack floors from the verifier and remove manual stack inputs ([#313](https://github.com/takehaya/bpf-ninja/issues/313)) ([bbbc52a](https://github.com/takehaya/bpf-ninja/commit/bbbc52a3114f20aaa92626e3cd93ee034f77cd4b))
* **inject-run:** hook device-bound XDP programs and report loads outside the equivalence claim ([#337](https://github.com/takehaya/bpf-ninja/issues/337)) ([6940f5f](https://github.com/takehaya/bpf-ninja/commit/6940f5f71bf727a925ce01287e99c0fca0afe895))
* **inject-run:** hook helper and kernel-function calls named by a rule ([#334](https://github.com/takehaya/bpf-ninja/issues/334)) ([00e7158](https://github.com/takehaya/bpf-ninja/commit/00e7158f266ceedcc3e279e181edc68d15704c4d))
* **inject-run:** list every call of a program and hook all of it by default ([#335](https://github.com/takehaya/bpf-ninja/issues/335)) ([e468f43](https://github.com/takehaya/bpf-ninja/commit/e468f433999f000b1df3222c68dfeaac21398133))
* **inject-run:** select static hooks when untrusted args are unsupported ([#293](https://github.com/takehaya/bpf-ninja/issues/293)) ([5d2c83d](https://github.com/takehaya/bpf-ninja/commit/5d2c83d0cfeacc88fd11c1101d3df01499f3e837))
* **inject-run:** stop only on program and BTF loads by default ([#324](https://github.com/takehaya/bpf-ninja/issues/324)) ([fe2128d](https://github.com/takehaya/bpf-ninja/commit/fe2128d8198436b5ee2907f58d1e19ab179db1c0))
* **inject:** check substituted loads and restrict observers ([#307](https://github.com/takehaya/bpf-ninja/issues/307)) ([2977519](https://github.com/takehaya/bpf-ninja/commit/29775198532c997a2ab5e9b480fe2b63314e374a))
* **injectcheck:** independently validate injected instruction diffs ([#286](https://github.com/takehaya/bpf-ninja/issues/286)) ([67dd943](https://github.com/takehaya/bpf-ninja/commit/67dd94362a2069891997b6623b639010cf03f075))
* **inject:** devmap lookups went to the generic hook; give them the read-only typed hook ([#319](https://github.com/takehaya/bpf-ninja/issues/319)) ([cf067dd](https://github.com/takehaya/bpf-ninja/commit/cf067dd94a5eec0534c4d8c658ebbb1a1d79dc82))
* **inject:** instrument lookups in frames with no room for slots ([#321](https://github.com/takehaya/bpf-ninja/issues/321)) ([3da054c](https://github.com/takehaya/bpf-ninja/commit/3da054c297a5d37016616f1f61c38127a7cecffa))
* **inject:** observe map sites in bpf_loop and for_each callbacks ([#320](https://github.com/takehaya/bpf-ninja/issues/320)) ([c56f928](https://github.com/takehaya/bpf-ninja/commit/c56f9281f296b0cb0e5cdbac3a8e941286a1ee89))
* **inject:** observe map sites in subprograms with a proven context ([#311](https://github.com/takehaya/bpf-ninja/issues/311)) ([96e421c](https://github.com/takehaya/bpf-ninja/commit/96e421ce49f7e05ff8ed084a09f10d78a4800560))
* **inject:** pass the context down to static callees that lack one ([#322](https://github.com/takehaya/bpf-ninja/issues/322)) ([0c6cd93](https://github.com/takehaya/bpf-ninja/commit/0c6cd9332bc430c3e81fab4d3f647206077589a2))
* **inject:** rewrite cgroup_skb programs ([#316](https://github.com/takehaya/bpf-ninja/issues/316)) ([e8fb76d](https://github.com/takehaya/bpf-ninja/commit/e8fb76d3e99e668741e5fe0a3e76d43523a078b7))
* **inject:** rewrite netfilter programs ([#317](https://github.com/takehaya/bpf-ninja/issues/317)) ([5446c6b](https://github.com/takehaya/bpf-ninja/commit/5446c6b263fdcc369a8a0b990a58d49ddbd0a1a8))
* **inject:** supply missing map types from a hash-pinned ELF ([#287](https://github.com/takehaya/bpf-ninja/issues/287)) ([ec2b5eb](https://github.com/takehaya/bpf-ninja/commit/ec2b5eb0ae833d7b58b20da9f4a225ba3961a4a4))
* **kunai:** add PFCP, SCTP, ARP, NSH, ERSPAN and IGMP to the bundled vocabulary ([#332](https://github.com/takehaya/bpf-ninja/issues/332)) ([0a70790](https://github.com/takehaya/bpf-ninja/commit/0a7079090150d023be7d579e40635200f2e20ba9))
* **list:** show loaded function availability ([#289](https://github.com/takehaya/bpf-ninja/issues/289)) ([d2399fb](https://github.com/takehaya/bpf-ninja/commit/d2399fbdec8ce2bf5aa1d90bcaed2424dfa6bf6f))
* **output:** preserve hook interfaces and run ids in pcapng ([#291](https://github.com/takehaya/bpf-ninja/issues/291)) ([a64cce8](https://github.com/takehaya/bpf-ninja/commit/a64cce8f5b9b604fc3aa618b75da24f209501c5e))
* **regionval:** add an offline region validator with a Dafny-verified core ([#325](https://github.com/takehaya/bpf-ninja/issues/325)) ([05af9f1](https://github.com/takehaya/bpf-ninja/commit/05af9f1d8b02d6e3127be7a17d8084889dc87825))
* **regionval:** prove whole-program preservation in Dafny ([#331](https://github.com/takehaya/bpf-ninja/issues/331)) ([3aece56](https://github.com/takehaya/bpf-ninja/commit/3aece56f31061a28ece76067208405c650f6dcd9))


### 🐛 Bug Fixes

* **attach:** explain functions absent from loaded func_info ([#288](https://github.com/takehaya/bpf-ninja/issues/288)) ([4bc8bb3](https://github.com/takehaya/bpf-ninja/commit/4bc8bb3c49965f2b1db102fbb03bebf17d413744))
* **capture:** accept static tc hooks in programs that use callbacks ([#297](https://github.com/takehaya/bpf-ninja/issues/297)) ([b2dba63](https://github.com/takehaya/bpf-ninja/commit/b2dba6370027e4d931607120c900cc5ea2377f8e))
* **capture:** block idle fast-reader shards until data or stop ([#301](https://github.com/takehaya/bpf-ninja/issues/301)) ([6ddc48a](https://github.com/takehaya/bpf-ninja/commit/6ddc48a5919b93e69ee6e476f9dd80dab43bab0b))
* **capture:** block idle shard readers and wake them on stop ([#284](https://github.com/takehaya/bpf-ninja/issues/284)) ([092c7dd](https://github.com/takehaya/bpf-ninja/commit/092c7dd7b579a1c82bd265f08b88ab2cdf5d8fd8))
* **capture:** keep attachable targets and size stack checks from the program ([#308](https://github.com/takehaya/bpf-ninja/issues/308)) ([68d3d2b](https://github.com/takehaya/bpf-ninja/commit/68d3d2bf04afe225f6b474f08396521b360488cc))
* **capture:** keep cBPF scratch memory off the host stack slots ([#303](https://github.com/takehaya/bpf-ninja/issues/303)) ([6e943cd](https://github.com/takehaya/bpf-ninja/commit/6e943cd491e9dd8c72aa0c92c575be3542a6fcfe))
* **capture:** read packet context at static tc hooks ([#294](https://github.com/takehaya/bpf-ninja/issues/294)) ([fba6ce7](https://github.com/takehaya/bpf-ninja/commit/fba6ce7991fbd512cbab7a21c11e949c0ab18582))
* **capture:** wake the reader once per quarter ring, not per record ([#306](https://github.com/takehaya/bpf-ninja/issues/306)) ([25b4440](https://github.com/takehaya/bpf-ninja/commit/25b44407f3311381b5e9353636f2eff4934b9cd9))
* **capture:** write the original packet length to pcapng ([#302](https://github.com/takehaya/bpf-ninja/issues/302)) ([1baaa24](https://github.com/takehaya/bpf-ninja/commit/1baaa24293d0587c2bf33372dd3985de4f1d40c0))
* **inject-run:** harden call hooks and read fields behind a pointer result ([#336](https://github.com/takehaya/bpf-ninja/issues/336)) ([25a101f](https://github.com/takehaya/bpf-ninja/commit/25a101f7d316cabc5a7103370765551769912a1c))
* **inject-run:** lookup guards pushed programs past the verifier jump limit ([#318](https://github.com/takehaya/bpf-ninja/issues/318)) ([d70b448](https://github.com/takehaya/bpf-ninja/commit/d70b448bd831ad099799a94e6672b36ae35b882c))
* **inject-run:** name the bpf_skb_pull_data call the kernel adds in front of tc programs ([#339](https://github.com/takehaya/bpf-ninja/issues/339)) ([bed42a8](https://github.com/takehaya/bpf-ninja/commit/bed42a87aa5e3e0e710c4f8fb23506af1b68e34e))
* **inject-run:** recognise refused trials by their log, key review records by definition, and give typed map-call hooks site_param ([#338](https://github.com/takehaya/bpf-ninja/issues/338)) ([2b51b8d](https://github.com/takehaya/bpf-ninja/commit/2b51b8d0a12038a6ef97d81249ca24d34e4192a5))
* **injectcheck:** validate planned site calls ([#305](https://github.com/takehaya/bpf-ninja/issues/305)) ([c709c3e](https://github.com/takehaya/bpf-ninja/commit/c709c3ec1cfb7bc1d292f8838e049f43bc8218c2))
* **inject:** rebuild declaration tags while preserving original BTF IDs ([#283](https://github.com/takehaya/bpf-ninja/issues/283)) ([5c58a4d](https://github.com/takehaya/bpf-ninja/commit/5c58a4d0379d3c804c24aa1f9c1665f55b394723))
* **inject:** refuse hook calls that create a kernel-crashing tail-call shape ([#309](https://github.com/takehaya/bpf-ninja/issues/309)) ([7698742](https://github.com/takehaya/bpf-ninja/commit/76987422b710a337ebeffd7b7a4dfb7ec04f3d1b))
* **inject:** refuse programs with an indirect jump ([#315](https://github.com/takehaya/bpf-ninja/issues/315)) ([37874ac](https://github.com/takehaya/bpf-ninja/commit/37874acd9048a194474d2fd49e5581a65da8d952))
* **inject:** small follow-ups from the callback-floor, stack-wrapper and ctx-pass reviews ([#323](https://github.com/takehaya/bpf-ninja/issues/323)) ([cf2715c](https://github.com/takehaya/bpf-ninja/commit/cf2715c4550f22db6ae445a55f334a8d2d046620))


### 📝 Documentation

* **architecture:** show how capture and inject-run fit together ([#298](https://github.com/takehaya/bpf-ninja/issues/298)) ([246d50f](https://github.com/takehaya/bpf-ninja/commit/246d50f73489902e535a7fe299f639532d4f2661))
* **dsl:** explain where GTP-U extension types live ([#295](https://github.com/takehaya/bpf-ninja/issues/295)) ([50a232c](https://github.com/takehaya/bpf-ninja/commit/50a232cc70ba9da8b2a0d3027e346c10ea1294c2))
* fix the entry points and CLI guides ([#299](https://github.com/takehaya/bpf-ninja/issues/299)) ([45b6f5d](https://github.com/takehaya/bpf-ninja/commit/45b6f5ddfec9ae779d866c12f5262782893a544e))
* **inject-run:** lead with tasks and reference tables ([#300](https://github.com/takehaya/bpf-ninja/issues/300)) ([f94046c](https://github.com/takehaya/bpf-ninja/commit/f94046c1770706ff7a662944403d0609af0a8d51))
* **inject-run:** say what happens to pre-6.8 functions without a stack floor ([#326](https://github.com/takehaya/bpf-ninja/issues/326)) ([ba4b2c3](https://github.com/takehaya/bpf-ninja/commit/ba4b2c3e7274e569ab557345fed598bf68210530))
* **inject:** add focused observer examples and separate capture from echo ([#282](https://github.com/takehaya/bpf-ninja/issues/282)) ([6045521](https://github.com/takehaya/bpf-ninja/commit/6045521ebb522e98fafe6d8e6769266efce8ab59))
* **record:** clarify hook-dependent entry fields ([#304](https://github.com/takehaya/bpf-ninja/issues/304)) ([b71a8ca](https://github.com/takehaya/bpf-ninja/commit/b71a8ca73a6158526c94e450da3ea7d347d882a0))

## [0.32.0](https://github.com/takehaya/bpf-ninja/compare/v0.31.0...v0.32.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **build:** ship a static default binary; --cbpf needs the enable_libpcap build

### 🎉 Features

* **build:** ship a static default binary; --cbpf needs the enable_libpcap build ([359eeb0](https://github.com/takehaya/bpf-ninja/commit/359eeb0f04646b858b56f44132ad97c382751525))


### 🐛 Bug Fixes

* **program:** compile cgroup-skb legacy filters for raw IP ([#278](https://github.com/takehaya/bpf-ninja/issues/278)) ([2d705d7](https://github.com/takehaya/bpf-ninja/commit/2d705d765df694fe374ceb14ac95fda696b3012f))


### 📝 Documentation

* **inject:** capture the packets at a hook with --func ([#277](https://github.com/takehaya/bpf-ninja/issues/277)) ([15ca345](https://github.com/takehaya/bpf-ninja/commit/15ca345ff820d581bcc2209b4814ece0c1cff3f5))

## [0.31.0](https://github.com/takehaya/bpf-ninja/compare/v0.30.0...v0.31.0) (2026-10-28)


### 🎉 Features

* **attach:** capture at freplace (EXT) programs ([#251](https://github.com/takehaya/bpf-ninja/issues/251)) ([43752fa](https://github.com/takehaya/bpf-ninja/commit/43752fa9c40016e580edb4b9d2c654d7baeabf43))
* **attach:** show each function's map uses as a tree, with injection status ([#267](https://github.com/takehaya/bpf-ninja/issues/267)) ([481bc06](https://github.com/takehaya/bpf-ninja/commit/481bc0657cef1df8c8a9cf260a34f715dba8f418))
* **inject:** add inject-run, a ptrace launcher that injects hooks into unmodified loaders ([#257](https://github.com/takehaya/bpf-ninja/issues/257)) ([e104d69](https://github.com/takehaya/bpf-ninja/commit/e104d69d18ee6b52df776b5b95494908e69bd8d3))
* **inject:** add load-time lookup observation hooks for XDP ELF objects ([#256](https://github.com/takehaya/bpf-ninja/issues/256)) ([cb1afaf](https://github.com/takehaya/bpf-ninja/commit/cb1afafab2248909d98f1972c7032a24af640136))
* **inject:** generic hooks for socket maps, inject-run hooks JSON, stack-check follow-ups ([#265](https://github.com/takehaya/bpf-ninja/issues/265)) ([e36ccb0](https://github.com/takehaya/bpf-ninja/commit/e36ccb01e7097a34df506c391fd8c7c5e74737d5))
* **inject:** instrument every lookup of a program and its tail-call boundaries ([#262](https://github.com/takehaya/bpf-ninja/issues/262)) ([da800e9](https://github.com/takehaya/bpf-ninja/commit/da800e9c0de6e13d9b62ea869931f0e98f9817d0))
* **inject:** instrument lookups in tc programs ([#264](https://github.com/takehaya/bpf-ninja/issues/264)) ([7a73f45](https://github.com/takehaya/bpf-ninja/commit/7a73f45bb750e1a10c5c74e19d0609c2a85a008f))
* **inject:** observe lookup misses with ops lookup:miss and lookup:any ([#268](https://github.com/takehaya/bpf-ninja/issues/268)) ([2a9be83](https://github.com/takehaya/bpf-ninja/commit/2a9be8379d30b300b5edfb7e18b061828eaa6e4b))
* **inject:** observe map updates and deletes with ops update and delete ([#269](https://github.com/takehaya/bpf-ninja/issues/269)) ([1cbb1d6](https://github.com/takehaya/bpf-ninja/commit/1cbb1d6500cb70f9571fef351f0b7195562a46cd))
* **inject:** observe queue, stack and bloom filter pushes, pops and peeks ([#271](https://github.com/takehaya/bpf-ninja/issues/271)) ([284bb03](https://github.com/takehaya/bpf-ninja/commit/284bb0313e77911e452a1686c6d6a7218caf2527))
* **inject:** pick the maps an auto rule instruments, and list them first ([#266](https://github.com/takehaya/bpf-ninja/issues/266)) ([948839f](https://github.com/takehaya/bpf-ninja/commit/948839f524e910015c71f086253e601bbb4c42d5))
* **inject:** route special-field values and socket map updates to untyped hooks ([#270](https://github.com/takehaya/bpf-ninja/issues/270)) ([88018fd](https://github.com/takehaya/bpf-ninja/commit/88018fda1f1955d40aefd51723d838b397e2ec23))
* **inject:** send every site of a program to one dispatch hook ([#263](https://github.com/takehaya/bpf-ninja/issues/263)) ([772ab81](https://github.com/takehaya/bpf-ninja/commit/772ab81fa96456dfbf5846e08d19c3f3a3e74c4c))


### 🐛 Bug Fixes

* **inject:** bound local stack aliases per function ([#272](https://github.com/takehaya/bpf-ninja/issues/272)) ([e29e0de](https://github.com/takehaya/bpf-ninja/commit/e29e0de40dd2225cdf8a2e7f68180c354b978886))
* **program:** count gated holds lost to synchronous re-entry ([#252](https://github.com/takehaya/bpf-ninja/issues/252)) ([d3abf7b](https://github.com/takehaya/bpf-ninja/commit/d3abf7b552fc3014801d3a7da91885cbe7e3053a))
* **program:** give each nesting depth its own gated hold ([#254](https://github.com/takehaya/bpf-ninja/issues/254)) ([e1f3c67](https://github.com/takehaya/bpf-ninja/commit/e1f3c67c34e431e01e239d96ea6c388167b2ee11))


### 📝 Documentation

* add documentation entry points and offline examples ([#258](https://github.com/takehaya/bpf-ninja/issues/258)) ([14587d9](https://github.com/takehaya/bpf-ninja/commit/14587d9d13308c02f96bcc0c4c3bb08d343588f4))
* **cli:** generate complete command and protocol references ([#259](https://github.com/takehaya/bpf-ninja/issues/259)) ([8a7f7ff](https://github.com/takehaya/bpf-ninja/commit/8a7f7ff11b84b47bb1f6b080783c03573649e71f))
* index architecture and research evidence with scoped tuning guidance ([#260](https://github.com/takehaya/bpf-ninja/issues/260)) ([ebfefef](https://github.com/takehaya/bpf-ninja/commit/ebfefefbd31cf1e18d16b48659505b2d053fc3c7))
* separate capture guides and verify isolated recipes ([#261](https://github.com/takehaya/bpf-ninja/issues/261)) ([ef6e1d0](https://github.com/takehaya/bpf-ninja/commit/ef6e1d04ca35b0c801aad4f7314a37f6ebfe0ea9))

## [0.30.0](https://github.com/takehaya/bpf-ninja/compare/v0.29.0...v0.30.0) (2026-10-16)


### 🎉 Features

* **kunai:** read unsliced fields whose bits straddle 9 bytes ([#249](https://github.com/takehaya/bpf-ninja/issues/249)) ([9f8e1a3](https://github.com/takehaya/bpf-ninja/commit/9f8e1a31f123eb06c298e77161d262a4b0d5fc09))

## [0.29.0](https://github.com/takehaya/bpf-ninja/compare/v0.28.0...v0.29.0) (2026-10-16)


### 🎉 Features

* **kunai:** read aux fields that start off a byte boundary ([#245](https://github.com/takehaya/bpf-ninja/issues/245)) ([9a636b3](https://github.com/takehaya/bpf-ninja/commit/9a636b35f8c2cd216bcfaab6e58211b6d782ad5d))

## [0.28.0](https://github.com/takehaya/bpf-ninja/compare/v0.27.0...v0.28.0) (2026-10-16)


### 🎉 Features

* **kunai:** read slices of fields that start off a byte boundary ([#243](https://github.com/takehaya/bpf-ninja/issues/243)) ([97888ae](https://github.com/takehaya/bpf-ninja/commit/97888ae4e205f8f5fd86dfbbc2a3454b1ad4fa53))

## [0.27.0](https://github.com/takehaya/bpf-ninja/compare/v0.26.3...v0.27.0) (2026-10-16)


### 🎉 Features

* **kunai:** key in-set predicates on load windows for 3- and 6-byte fields and full-width slices ([#239](https://github.com/takehaya/bpf-ninja/issues/239)) ([9c8e159](https://github.com/takehaya/bpf-ninja/commit/9c8e159331e550af66a8df4c28015b2d45f40bc2))
* **setmap:** accept a MAC address for a u64 key field ([#241](https://github.com/takehaya/bpf-ninja/issues/241)) ([9fa5285](https://github.com/takehaya/bpf-ninja/commit/9fa52850b7a334bcd1ae236c398f549df999f83f))


### 📝 Documentation

* **spec:** record the in-set key width rules ([#242](https://github.com/takehaya/bpf-ninja/issues/242)) ([8797d6f](https://github.com/takehaya/bpf-ninja/commit/8797d6fd748bb723d92f0c3b6c0ba9e00a1db50b))

## [0.26.3](https://github.com/takehaya/bpf-ninja/compare/v0.26.2...v0.26.3) (2026-10-15)


### 🐛 Bug Fixes

* **kunai:** treat a full-width [0:128] slice as its field in 128-bit arithmetic ([#237](https://github.com/takehaya/bpf-ninja/issues/237)) ([f272847](https://github.com/takehaya/bpf-ninja/commit/f272847b4fb50cac508571c9c3d4a39ff5b2083f))

## [0.26.2](https://github.com/takehaya/bpf-ninja/compare/v0.26.1...v0.26.2) (2026-10-15)


### 📝 Documentation

* **adr:** record the 6.x verifier history of the TCP option walk ([#236](https://github.com/takehaya/bpf-ninja/issues/236)) ([f25a94f](https://github.com/takehaya/bpf-ninja/commit/f25a94f9fe5ff89689f14a3e3a501e5c2bbd7bb4))


### ♻️ Code Refactoring

* **program:** share the CPU affinity helpers across the pinned tests ([#231](https://github.com/takehaya/bpf-ninja/issues/231)) ([f0084d7](https://github.com/takehaya/bpf-ninja/commit/f0084d71e8900b13ae84709e84d53386a1639294))

## [0.26.1](https://github.com/takehaya/bpf-ninja/compare/v0.26.0...v0.26.1) (2026-10-15)


### 🐛 Bug Fixes

* **kunai:** mask the bpf_loop cursor before writing it back ([#228](https://github.com/takehaya/bpf-ninja/issues/228)) ([0b707ee](https://github.com/takehaya/bpf-ninja/commit/0b707ee77734c5c3a70ea70ef4bf58bc92a68280))


### 🔧 Miscellaneous Chores

* **ci:** move the release workflow to the Node 24 majors of its actions ([#223](https://github.com/takehaya/bpf-ninja/issues/223)) ([19f8854](https://github.com/takehaya/bpf-ninja/commit/19f8854597a73ad268fbad10e16bc9386aa38357))
* **ci:** move workflows to the Node 24 majors of their actions ([#222](https://github.com/takehaya/bpf-ninja/issues/222)) ([e835ae8](https://github.com/takehaya/bpf-ninja/commit/e835ae88b379c3ce96ad74bcfb193e0cd5b3a19e))

## [0.26.0](https://github.com/takehaya/bpf-ninja/compare/v0.25.0...v0.26.0) (2026-10-14)


### 🎉 Features

* **capture:** export accounting, and a guard for the 7.0 tail-call attach failure ([#113](https://github.com/takehaya/bpf-ninja/issues/113)) ([45e365a](https://github.com/takehaya/bpf-ninja/commit/45e365a8ef2733245c63e663359adfe6869451c9))
* **capture:** gated entry+exit capture (repeatable --mode, --emit) ([#112](https://github.com/takehaya/bpf-ninja/issues/112)) ([2fa4279](https://github.com/takehaya/bpf-ninja/commit/2fa427910b14b3cb4e7dac6799d71d79216baab5))
* **kunai:** --tc-vlan-reinsert makes the tc wire frame opt-in ([#161](https://github.com/takehaya/bpf-ninja/issues/161)) ([8ea5890](https://github.com/takehaya/bpf-ninja/commit/8ea58908eec5ec737b6adebd22425360c4e8fa68))
* **kunai:** [@kunai](https://github.com/kunai)_option_region[on_fault=skip|fail] decides the D-029 rule per P4 parser ([#154](https://github.com/takehaya/bpf-ninja/issues/154)) ([8135f3c](https://github.com/takehaya/bpf-ninja/commit/8135f3c8b82f54479ca94423c3bd9d71bdd79540))
* **kunai:** [options.valid] as a bracket predicate ([#156](https://github.com/takehaya/bpf-ninja/issues/156)) ([2030540](https://github.com/takehaya/bpf-ninja/commit/20305401d6c4d3f7a28a35d98a4050dc96009c9f))
* **kunai:** &lt;layer&gt;.options.valid reports a malformed option region ([#153](https://github.com/takehaya/bpf-ninja/issues/153)) ([372837d](https://github.com/takehaya/bpf-ninja/commit/372837d28502fed12dc993b3769b45fa903586e4))
* **kunai:** 128-bit arithmetic on aux fields ([#172](https://github.com/takehaya/bpf-ninja/issues/172)) ([210fd65](https://github.com/takehaya/bpf-ninja/commit/210fd6584afd1695658b3444c4f0039ccdc1c9d6))
* **kunai:** 128-bit expression on the right of + and - ([#143](https://github.com/takehaya/bpf-ninja/issues/143)) ([1944d59](https://github.com/takehaya/bpf-ninja/commit/1944d590c01a6f758c278fe59b53f89dadeb5ee1))
* **kunai:** 128-bit expressions on both sides of + and - ([#152](https://github.com/takehaya/bpf-ninja/issues/152)) ([bd57fb6](https://github.com/takehaya/bpf-ninja/commit/bd57fb68f6397eab967aaaa01a25cbeb08fe80c0))
* **kunai:** a malformed option region leaves the layer with no options ([#150](https://github.com/takehaya/bpf-ninja/issues/150)) ([0125e8f](https://github.com/takehaya/bpf-ninja/commit/0125e8fe47ad191606452b14699f375181360ffe))
* **kunai:** a stack that fills up inside a declared region keeps what fits ([#155](https://github.com/takehaya/bpf-ninja/issues/155)) ([18b6aac](https://github.com/takehaya/bpf-ninja/commit/18b6aacf5a42184d0eee608da4790b2d8bc4e866))
* **kunai:** accept address and CIDR alternatives in a bracket in-list ([#184](https://github.com/takehaya/bpf-ninja/issues/184)) ([c1dc8b5](https://github.com/takehaya/bpf-ninja/commit/c1dc8b529d064905820b1c7601c3f26751e665e5))
* **kunai:** accumulator takes a never-holding literal and another layer's options.valid ([#171](https://github.com/takehaya/bpf-ninja/issues/171)) ([e98b3cd](https://github.com/takehaya/bpf-ninja/commit/e98b3cd2aa6e5cf380fe228999b5e815a50d54ca))
* **kunai:** bracket predicates on push-counted stacks without write-back ([#136](https://github.com/takehaya/bpf-ninja/issues/136)) ([14a50c4](https://github.com/takehaya/bpf-ninja/commit/14a50c4ffc9ba00be1f1a66716f2d92999fa2cea))
* **kunai:** define arithmetic above 64 bits as + and - modulo 2^128 ([#132](https://github.com/takehaya/bpf-ninja/issues/132)) ([ef8876a](https://github.com/takehaya/bpf-ninja/commit/ef8876ab10e85313fa0c5d6aaa3a37ba20205721))
* **kunai:** dispatch against the runtime parent after consecutive optionals ([#129](https://github.com/takehaya/bpf-ninja/issues/129)) ([9350d99](https://github.com/takehaya/bpf-ninja/commit/9350d997e48ea3091cf8b6afd39a5a07f800e008))
* **kunai:** dynamic index into variable-length stack entries ([#131](https://github.com/takehaya/bpf-ninja/issues/131)) ([9b835e1](https://github.com/takehaya/bpf-ninja/commit/9b835e15b507787b27c7490ae19a4e02e960980e))
* **kunai:** fold bracket option equalities into the TCP option accumulator ([#196](https://github.com/takehaya/bpf-ninja/issues/196)) ([a772f0e](https://github.com/takehaya/bpf-ninja/commit/a772f0e281b6ede59dba55d458681372569cb3b3))
* **kunai:** int&lt;128&gt;(n) literal for integers above 64 bits ([#159](https://github.com/takehaya/bpf-ninja/issues/159)) ([dda1d84](https://github.com/takehaya/bpf-ninja/commit/dda1d84544c887456e9b6a1e37f919ebbebd92f8))
* **kunai:** model in [@set](https://github.com/set) in the Lean spec ([#134](https://github.com/takehaya/bpf-ninja/issues/134)) ([100b0b0](https://github.com/takehaya/bpf-ninja/commit/100b0b01ac996f23b1047508856d20dd7be462e7))
* **kunai:** name options the long way inside a bracket ([#193](https://github.com/takehaya/bpf-ninja/issues/193)) ([3b87e72](https://github.com/takehaya/bpf-ninja/commit/3b87e72ccf17b83ca73cae507eb781c71f197e76))
* **kunai:** only the outer VLAN tag is in metadata at tc hosts ([#157](https://github.com/takehaya/bpf-ninja/issues/157)) ([0beba2f](https://github.com/takehaya/bpf-ninja/commit/0beba2fba8c2d452c868acd01820071aa431739d))
* **kunai:** optional continuation of a chain-end protocol ([#128](https://github.com/takehaya/bpf-ninja/issues/128)) ([c5eaa0d](https://github.com/takehaya/bpf-ninja/commit/c5eaa0df28ab6ff780a887709997fa81006380c9))
* **kunai:** optional variable-length and self-validating layers ([#138](https://github.com/takehaya/bpf-ninja/issues/138)) ([8067470](https://github.com/takehaya/bpf-ninja/commit/806747023f52eab85e538fe76270768723214b2f))
* **kunai:** options.valid alongside two option equalities ([#165](https://github.com/takehaya/bpf-ninja/issues/165)) ([5f59a95](https://github.com/takehaya/bpf-ninja/commit/5f59a955f9bd6c7581bc554b0e223a271181e84b))
* **kunai:** ordered comparisons of ipv4, ipv6 and mac literals in a bracket ([#187](https://github.com/takehaya/bpf-ninja/issues/187)) ([7fbf073](https://github.com/takehaya/bpf-ninja/commit/7fbf0739197b14b7c8b6bfa11da4f770b19b27a4))
* **kunai:** plan runtime entry and dynamic aux slots from one pool ([#135](https://github.com/takehaya/bpf-ninja/issues/135)) ([b64e298](https://github.com/takehaya/bpf-ninja/commit/b64e298a991ae923fae7c34f80232d21a1a4fade))
* **kunai:** range alternatives in bracket in predicates ([#130](https://github.com/takehaya/bpf-ninja/issues/130)) ([27ec15d](https://github.com/takehaya/bpf-ninja/commit/27ec15d3d258c9db53c20b2364987d594f5301a6))
* **kunai:** read a set key from a walked variable-length entry ([#185](https://github.com/takehaya/bpf-ninja/issues/185)) ([520beb5](https://github.com/takehaya/bpf-ninja/commit/520beb521ecfeeceee82c3d1d15aaf6b91ecf01f))
* **kunai:** read an optional outer VLAN tag at a metadata host ([#173](https://github.com/takehaya/bpf-ninja/issues/173)) ([7d1fde1](https://github.com/takehaya/bpf-ninja/commit/7d1fde173e89108e93f27a1755c7d47872dd9d86))
* **kunai:** read options located by the walk in bracket predicates ([#191](https://github.com/takehaya/bpf-ninja/issues/191)) ([b75b1f9](https://github.com/takehaya/bpf-ninja/commit/b75b1f95123777f679ed9db82e26a2989ef1d92e))
* **kunai:** read the outer VLAN tag from skb metadata so the tc host can hand DSL filters the wire frame ([#160](https://github.com/takehaya/bpf-ninja/issues/160)) ([6acf94a](https://github.com/takehaya/bpf-ninja/commit/6acf94a30d5bf2633db55fccf19f21b6c71b9b4a))
* **kunai:** repeat a variable-length layer up to four times ([#174](https://github.com/takehaya/bpf-ninja/issues/174)) ([7e40f3f](https://github.com/takehaya/bpf-ninja/commit/7e40f3f5cde3ecd2e217be3604db1f68faa3e9f2))
* **kunai:** slice a 16-byte aux field behind a static stack index ([#179](https://github.com/takehaya/bpf-ninja/issues/179)) ([707283e](https://github.com/takehaya/bpf-ninja/commit/707283e2f1fbfc8d644dd99b9d79d2aaba447459))
* **kunai:** sub-64-bit operands in 128-bit arithmetic, and two where-arith fixes ([#140](https://github.com/takehaya/bpf-ninja/issues/140)) ([9097b32](https://github.com/takehaya/bpf-ninja/commit/9097b32a26141d94dd441675509fad3bc155153a))
* **kunai:** unroll `+`, `*` and `{n,}` on a parser-machine layer to MAX_DEPTH instances ([#186](https://github.com/takehaya/bpf-ninja/issues/186)) ([5b1a3b1](https://github.com/takehaya/bpf-ninja/commit/5b1a3b13ebcc2e3de18e2516687da31f4ed4af9f))
* **kunai:** where and capture references to optional and quantified layers ([#126](https://github.com/takehaya/bpf-ninja/issues/126)) ([5967f7e](https://github.com/takehaya/bpf-ninja/commit/5967f7ef2fb04a410e4ce38802f908a983129e9b))
* **lean:** bracket and where forms accept the same packets under eval ([#142](https://github.com/takehaya/bpf-ninja/issues/142)) ([4e002db](https://github.com/takehaya/bpf-ninja/commit/4e002db8677c40dec3df9e4a318e41f69f0650e9))
* **lean:** prove bracket_eq_where ([#139](https://github.com/takehaya/bpf-ninja/issues/139)) ([872ed68](https://github.com/takehaya/bpf-ninja/commit/872ed68f5cd2bcd127d47767f6ee294094b61c00))
* **lean:** the where form type-checks when the bracket form does ([#145](https://github.com/takehaya/bpf-ninja/issues/145)) ([f63fc5e](https://github.com/takehaya/bpf-ninja/commit/f63fc5e5ae0a041e7682265984e2040ce7d427cd))
* **spec:** Lean 4 formal specification of the kunai DSL ([#117](https://github.com/takehaya/bpf-ninja/issues/117)) ([aea0830](https://github.com/takehaya/bpf-ninja/commit/aea0830d9a383f73671bd6d3149866280e940458))
* **spec:** Phase 5 — parser machines, aux headers, generated vectors ([#119](https://github.com/takehaya/bpf-ninja/issues/119)) ([76b1ae4](https://github.com/takehaya/bpf-ninja/commit/76b1ae44cc24a4efb71aa1a4c9904301648caae8))


### 🐛 Bug Fixes

* **cli:** address the review of the --dump-asm warnings change ([#205](https://github.com/takehaya/bpf-ninja/issues/205)) ([6c06ba0](https://github.com/takehaya/bpf-ninja/commit/6c06ba08fdec9d8d48014ba313079236a64c025d))
* **cli:** build fresh root flags for every newRootCommand ([#204](https://github.com/takehaya/bpf-ninja/issues/204)) ([0278793](https://github.com/takehaya/bpf-ninja/commit/027879344ae89c2bdb2fd06b9d5f13d81a3c7fba))
* **cli:** build fresh subcommands for every newRootCommand ([#210](https://github.com/takehaya/bpf-ninja/issues/210)) ([4608adc](https://github.com/takehaya/bpf-ninja/commit/4608adcc3f18085e74c69ebd375cfb5c88f2d6c2))
* **cli:** print compiler warnings on stderr for --dump-asm ([#203](https://github.com/takehaya/bpf-ninja/issues/203)) ([3525c6f](https://github.com/takehaya/bpf-ninja/commit/3525c6f690164450aa94c85567de54528059f751))
* harden DSL matching and capture completion accounting ([#115](https://github.com/takehaya/bpf-ninja/issues/115)) ([97be2b6](https://github.com/takehaya/bpf-ninja/commit/97be2b658b5086c5a6baf700ed776193c1c04044))
* **kunai:** a mandatory qinq layer is the same type error as vlan where the tag is in metadata ([#148](https://github.com/takehaya/bpf-ninja/issues/148)) ([c18e66e](https://github.com/takehaya/bpf-ninja/commit/c18e66eaf6337f0c6aa1fe92598f6284ad40f073))
* **kunai:** a mandatory vlan layer is a type error where the tag is in metadata ([#144](https://github.com/takehaya/bpf-ninja/issues/144)) ([bfe6f47](https://github.com/takehaya/bpf-ninja/commit/bfe6f47a3768812b250f54cd87cb5b4d60592112))
* **kunai:** a repeated layer needs a dispatch constant under itself ([#141](https://github.com/takehaya/bpf-ninja/issues/141)) ([8323972](https://github.com/takehaya/bpf-ninja/commit/8323972e41affe8a26148780882354841dc2e840))
* **kunai:** align quantifier and alternation codegen with the spec ([#118](https://github.com/takehaya/bpf-ninja/issues/118)) ([c7e8864](https://github.com/takehaya/bpf-ninja/commit/c7e8864f5324dbc36eec98703e63589450da7a8d))
* **kunai:** arith nesting limit counts binary nodes; document the 512-byte window ([#163](https://github.com/takehaya/bpf-ninja/issues/163)) ([ab35283](https://github.com/takehaya/bpf-ninja/commit/ab352837323c6accdbe2c38c59fcaa5b4b3e0a41))
* **kunai:** bound srv6 stack indexes by the header's count byte ([#176](https://github.com/takehaya/bpf-ninja/issues/176)) ([366e926](https://github.com/takehaya/bpf-ninja/commit/366e92667e2eb0c7bf07b4acc1010834afd9edda))
* **kunai:** bpf_loop over-run signal and push-counted stacks ([#121](https://github.com/takehaya/bpf-ninja/issues/121)) ([eb250df](https://github.com/takehaya/bpf-ninja/commit/eb250df2aa959f47637a80113c74b8b30af3784e))
* **kunai:** compare bracket constants above int32 through a register ([#216](https://github.com/takehaya/bpf-ninja/issues/216)) ([eed1274](https://github.com/takehaya/bpf-ninja/commit/eed12746e06135d4e56c02c32b7cbeb4f30d00f5))
* **kunai:** compare integers with 48- and 128-bit fields as addresses ([#211](https://github.com/takehaya/bpf-ninja/issues/211)) ([51427d6](https://github.com/takehaya/bpf-ninja/commit/51427d6024c17f5685cbe0027973e5945871450f))
* **kunai:** compare network literals with slices off byte boundaries ([#207](https://github.com/takehaya/bpf-ninja/issues/207)) ([9957976](https://github.com/takehaya/bpf-ninja/commit/9957976112e856020256c6f19725b167b548194f))
* **kunai:** compare ranges in `in` lists on MAC and IPv6 fields ([#214](https://github.com/takehaya/bpf-ninja/issues/214)) ([15bf3c8](https://github.com/takehaya/bpf-ninja/commit/15bf3c81d30ee9318e75c9e88129e3e056c7cd69))
* **kunai:** dispatch after skipped layers, absent options as false, option .exists ([#120](https://github.com/takehaya/bpf-ninja/issues/120)) ([afe9d90](https://github.com/takehaya/bpf-ninja/commit/afe9d90c3ebf7f95027d5e686b18953eb275bb70))
* **kunai:** fold option brackets of a layer that may be absent ([#209](https://github.com/takehaya/bpf-ninja/issues/209)) ([841a675](https://github.com/takehaya/bpf-ninja/commit/841a6758ec03bec274c38874bf1fa37f5125764d))
* **kunai:** guard dropped pre-walk predicates and pin the no-push bracket ([#137](https://github.com/takehaya/bpf-ninja/issues/137)) ([7acb76c](https://github.com/takehaya/bpf-ninja/commit/7acb76c84150d729d36da3e1ecc55db96378359e))
* **kunai:** honour ext_length on GTP-U extension headers ([#123](https://github.com/takehaya/bpf-ninja/issues/123)) ([247b63a](https://github.com/takehaya/bpf-ninja/commit/247b63ae4e3da05f23478f42c3a7f4522e901127))
* **kunai:** keep a slice's load window inside the field ([#213](https://github.com/takehaya/bpf-ninja/issues/213)) ([832f90f](https://github.com/takehaya/bpf-ninja/commit/832f90f4fb3b3c3c9825a2b2a2814fc431fa343b))
* **kunai:** keep the ipv6 write-back in a stack slot instead of the packet ([#177](https://github.com/takehaya/bpf-ninja/issues/177)) ([16a5e3f](https://github.com/takehaya/bpf-ninja/commit/16a5e3f5d7cbe4382f561f3f3bbfbdcc30fb4ace))
* **kunai:** lower a {0,0} layer as the chain without it ([#208](https://github.com/takehaya/bpf-ninja/issues/208)) ([553138f](https://github.com/takehaya/bpf-ninja/commit/553138fbf3e8c45296c11a19a857f529bfde9279))
* **kunai:** read slices whose bytes span nine ([#215](https://github.com/takehaya/bpf-ninja/issues/215)) ([822d5ac](https://github.com/takehaya/bpf-ninja/commit/822d5ac43bb8918fb08b8bb6d82217540f8583c0))
* **kunai:** read the flag byte of a flag-gated layer through the bounded idiom ([#175](https://github.com/takehaya/bpf-ninja/issues/175)) ([2a05c01](https://github.com/takehaya/bpf-ninja/commit/2a05c014dd344c4db10a65743cf2a894f4c96f50))
* **kunai:** read the slice in any()/all() over a large stack ([#212](https://github.com/takehaya/bpf-ninja/issues/212)) ([7cbd64f](https://github.com/takehaya/bpf-ninja/commit/7cbd64f723f47a4e994a66c2a967a46c7e20b548))
* **kunai:** refuse a bracket predicate on an option found by the parser's walk ([#188](https://github.com/takehaya/bpf-ninja/issues/188)) ([bebd805](https://github.com/takehaya/bpf-ninja/commit/bebd80582e29f9a498752ba4fae3dc2123a522f3))
* **kunai:** reject a vocabulary whose children share a dispatch value ([#202](https://github.com/takehaya/bpf-ninja/issues/202)) ([0aa3217](https://github.com/takehaya/bpf-ninja/commit/0aa321718996b28c5a6836a599bb386f9d89a9bd))
* **kunai:** say in the accumulator refusal why the second tcp member never matches ([#201](https://github.com/takehaya/bpf-ninja/issues/201)) ([18ae374](https://github.com/takehaya/bpf-ninja/commit/18ae374f10c0c3fd061851f9ba8e18e7423540f4))
* **kunai:** say why the accumulator refuses two layers or too many equalities ([#199](https://github.com/takehaya/bpf-ninja/issues/199)) ([5d0ab20](https://github.com/takehaya/bpf-ninja/commit/5d0ab207e9110b83e7742d5441bd5b84943bd095))
* **kunai:** type a network literal against the width of a sliced field ([#181](https://github.com/takehaya/bpf-ninja/issues/181)) ([d5843df](https://github.com/takehaya/bpf-ninja/commit/d5843df1d06b200fa6b1a0b27a98aa8931e47e89))
* **kunai:** type-check chain shapes in the resolver ([#127](https://github.com/takehaya/bpf-ninja/issues/127)) ([e6e4c58](https://github.com/takehaya/bpf-ninja/commit/e6e4c58a1941144e7461e17e182baae5a1c2d066))
* **kunai:** variable-length stack entries and aux fields in bracket predicates ([#122](https://github.com/takehaya/bpf-ninja/issues/122)) ([164b9d1](https://github.com/takehaya/bpf-ninja/commit/164b9d1ea7fb9655e376a54f38ad02b957eb9575))
* **kunai:** warn on an alternation that names one protocol twice ([#200](https://github.com/takehaya/bpf-ninja/issues/200)) ([c5a9a46](https://github.com/takehaya/bpf-ninja/commit/c5a9a46c060d05800a425168479cddd92c639015))
* **kunai:** warn on mpls?/mpls like mpls{0,1}/mpls and spell the fold ([#195](https://github.com/takehaya/bpf-ninja/issues/195)) ([910edc4](https://github.com/takehaya/bpf-ninja/commit/910edc44fec57a83e266e3adcb691641dbd0f78d))
* **kunai:** where reads of alternation members, and consecutive alternations ([#146](https://github.com/takehaya/bpf-ninja/issues/146)) ([7929c60](https://github.com/takehaya/bpf-ninja/commit/7929c605f4c4fc8c0017de5086c7522cbc6c4652))
* **make:** golden-diff drops instruction indexes and keeps its exit codes ([#197](https://github.com/takehaya/bpf-ninja/issues/197)) ([493d360](https://github.com/takehaya/bpf-ninja/commit/493d360c4c3210b1dff50e3f6a92834349111dbc))
* **spec:** define capture headers as the fixed-header bound of the chain ([#182](https://github.com/takehaya/bpf-ninja/issues/182)) ([52f7569](https://github.com/takehaya/bpf-ninja/commit/52f7569acaad13d0a13e81edfccc5ed0aada22a2))


### 📝 Documentation

* add Apache License 2.0 ([#114](https://github.com/takehaya/bpf-ninja/issues/114)) ([2263498](https://github.com/takehaya/bpf-ninja/commit/22634988d8806461b7d95680317b1dc2a8136ef4))
* align TCP option examples with length validation ([#116](https://github.com/takehaya/bpf-ninja/issues/116)) ([08ebcfc](https://github.com/takehaya/bpf-ninja/commit/08ebcfc52cd421b3bfd83d1afec7bee0b0097668))
* clarify where private documents live ([#108](https://github.com/takehaya/bpf-ninja/issues/108)) ([626f85e](https://github.com/takehaya/bpf-ninja/commit/626f85ec512655c38945cf8d22c04b68cc2a5c65))
* explain multi-option filters, tc VLAN tags, stack over-run and netfilter ([#167](https://github.com/takehaya/bpf-ninja/issues/167)) ([44705a5](https://github.com/takehaya/bpf-ninja/commit/44705a5a4a792dd5e71100749f9bf0161c24ab97))
* fix DSL examples and stale limits that no longer match the compiler ([#166](https://github.com/takehaya/bpf-ninja/issues/166)) ([9d1dc35](https://github.com/takehaya/bpf-ninja/commit/9d1dc3538311089d0109d15ca60cf0d98c65ccf5))
* **kunai:** give ErrNotImplemented reasons as examples and fix stale slice and alternation notes ([#220](https://github.com/takehaya/bpf-ninja/issues/220)) ([570421b](https://github.com/takehaya/bpf-ninja/commit/570421b11509ae72f555be2a4cfb905e30806c2c))
* **kunai:** list the current ErrNotImplemented groups and drop dead doc pointers ([#217](https://github.com/takehaya/bpf-ninja/issues/217)) ([b8a8953](https://github.com/takehaya/bpf-ninja/commit/b8a89534d6b66be737304e888e3cdb28d05cf94c))
* **lean:** capture of an alternation member follows D-020 ([#147](https://github.com/takehaya/bpf-ninja/issues/147)) ([e983d19](https://github.com/takehaya/bpf-ninja/commit/e983d19d63c2707e81f92b2c600e043366aaab91))
* publish workshop paper sources and measurement artifacts ([#111](https://github.com/takehaya/bpf-ninja/issues/111)) ([a65fa43](https://github.com/takehaya/bpf-ninja/commit/a65fa433727947af3ea3179710b49ac5165becd8))
* **readme:** list every CLI flag ([#169](https://github.com/takehaya/bpf-ninja/issues/169)) ([cf2c426](https://github.com/takehaya/bpf-ninja/commit/cf2c4261c2099eb57087c07d82965190219d8ef7))
* remove private workspace locations from public guides ([#109](https://github.com/takehaya/bpf-ninja/issues/109)) ([5b8f2b6](https://github.com/takehaya/bpf-ninja/commit/5b8f2b6b3e4f4508d3270e0a3410554f5a493d58))
* spec and vocab-author docs catch up with D-008, D-024 and D-037 ([#168](https://github.com/takehaya/bpf-ninja/issues/168)) ([33184d6](https://github.com/takehaya/bpf-ninja/commit/33184d605943e640c97e38113c96a66854139d1a))
* **spec:** D-024 approved (option b) ([#162](https://github.com/takehaya/bpf-ninja/issues/162)) ([697e6d3](https://github.com/takehaya/bpf-ninja/commit/697e6d3338321cd8ca1dad1eed6a05b4682a4edb))
* **spec:** rewrite the Lean spec README in plain prose ([#124](https://github.com/takehaya/bpf-ninja/issues/124)) ([0faf2f7](https://github.com/takehaya/bpf-ninja/commit/0faf2f7bca3ff436931b3442ad7c5274a90311c1))
* track shared agent instructions ([#110](https://github.com/takehaya/bpf-ninja/issues/110)) ([c05dfc2](https://github.com/takehaya/bpf-ninja/commit/c05dfc2148a84d24c0ddf90848d4474c524a07a8))


### 🔧 Miscellaneous Chores

* **docs:** separate private material and guard public content ([#106](https://github.com/takehaya/bpf-ninja/issues/106)) ([b87f0cb](https://github.com/takehaya/bpf-ninja/commit/b87f0cb31fc984f504d6a4c8504769e583e6a964))


### ♻️ Code Refactoring

* **kunai:** alternation member guards are the member's own dispatch ([#149](https://github.com/takehaya/bpf-ninja/issues/149)) ([b0f7103](https://github.com/takehaya/bpf-ninja/commit/b0f71030795b0e818ccd47ee9c172ff1e6b76bc0))
* **kunai:** an alternation member runs its dispatch once ([#151](https://github.com/takehaya/bpf-ninja/issues/151)) ([b299057](https://github.com/takehaya/bpf-ninja/commit/b2990578d4c7a65a00bd7d119b51f21a5389bdb6))
* **kunai:** fold offsets in place without a self-copy and route emitBoundedLoad through emitFieldLoadTo ([#183](https://github.com/takehaya/bpf-ninja/issues/183)) ([a000594](https://github.com/takehaya/bpf-ninja/commit/a000594cf3502b3510eb2656dd42649ed81e7856))
* **kunai:** number codegen labels per compile ([#198](https://github.com/takehaya/bpf-ninja/issues/198)) ([55c1778](https://github.com/takehaya/bpf-ninja/commit/55c177845605228103b7c47e36ddb3df1efb68cc))
* **kunai:** one scalar field read for bracket and where emitters ([#189](https://github.com/takehaya/bpf-ninja/issues/189)) ([17b605f](https://github.com/takehaya/bpf-ninja/commit/17b605fc10dd58196b037848aeb54797f0905b5f))
* **kunai:** quantifier bounds, repetition and spelling on ir.LayerInstance ([#190](https://github.com/takehaya/bpf-ninja/issues/190)) ([44284da](https://github.com/takehaya/bpf-ninja/commit/44284da4fe802ae3b200cabcd1649c08acd4c8c6))
* **kunai:** read a stack's header count field in one place ([#178](https://github.com/takehaya/bpf-ninja/issues/178)) ([3ac4aa6](https://github.com/takehaya/bpf-ninja/commit/3ac4aa65f3a6582180dabd3af05de655588d32c7))
* **spec:** one helper for the .valid region rule ([#164](https://github.com/takehaya/bpf-ninja/issues/164)) ([aa804be](https://github.com/takehaya/bpf-ninja/commit/aa804be56d178368a544f8e532a68e9f5b14bf0b))

## [0.25.0](https://github.com/takehaya/bpf-ninja/compare/v0.24.0...v0.25.0) (2026-08-23)


### 🎉 Features

* **hook:** add netfilter (BPF_PROG_TYPE_NETFILTER) hook adapter ([#103](https://github.com/takehaya/bpf-ninja/issues/103)) ([0cc5a2b](https://github.com/takehaya/bpf-ninja/commit/0cc5a2b8dc00354d8b951ddf68c4a530ee3ec2d0))


### 📝 Documentation

* **tuning:** note the per-packet wakeup cost at low capture rates ([#104](https://github.com/takehaya/bpf-ninja/issues/104)) ([918ef58](https://github.com/takehaya/bpf-ninja/commit/918ef588033c9d74faffa34c3224dccc746997e3))

## [0.24.0](https://github.com/takehaya/bpf-ninja/compare/v0.23.1...v0.24.0) (2026-08-22)


### 🎉 Features

* **kunai:** accept multiple dispatch values per edge via _ALT consts ([#101](https://github.com/takehaya/bpf-ninja/issues/101)) ([e2b2a05](https://github.com/takehaya/bpf-ninja/commit/e2b2a05199ff27dab8ff08793c30ff407d29acc4))

## [0.23.1](https://github.com/takehaya/bpf-ninja/compare/v0.23.0...v0.23.1) (2026-08-09)


### 📝 Documentation

* **kunai:** refresh READMEs against current code and prose style ([#99](https://github.com/takehaya/bpf-ninja/issues/99)) ([eb9f598](https://github.com/takehaya/bpf-ninja/commit/eb9f598a06cb4728e36ea5c13ea30051aa3e0df7))
* **protocols:** correct the stale s-bit comment in mpls.p4 ([#98](https://github.com/takehaya/bpf-ninja/issues/98)) ([c321815](https://github.com/takehaya/bpf-ninja/commit/c321815a29f27bd8234eb8683c1c47f69416af7d))

## [0.23.0](https://github.com/takehaya/bpf-ninja/compare/v0.22.0...v0.23.0) (2026-07-24)


### ⚠ BREAKING CHANGES

* the process-global --max-bytes-per-tag flag is removed. Per-tag caps now live on the set entries:

### 🎉 Features

* finalize a tag's output when its last set entry is removed ([#90](https://github.com/takehaya/bpf-ninja/issues/90)) ([#91](https://github.com/takehaya/bpf-ninja/issues/91)) ([a0bf27b](https://github.com/takehaya/bpf-ninja/commit/a0bf27b8d15c3f096308cd6cb69fb97e28582aa9))
* move per-tag byte caps to set entries; add entry state lifecycle ([#89](https://github.com/takehaya/bpf-ninja/issues/89)) ([#93](https://github.com/takehaya/bpf-ninja/issues/93)) ([346e435](https://github.com/takehaya/bpf-ninja/commit/346e435f906d914fc230b0eb5383542225be052f))

## [0.22.0](https://github.com/takehaya/bpf-ninja/compare/v0.21.0...v0.22.0) (2026-07-23)


### 🎉 Features

* add per-tag and aggregate output byte caps ([#86](https://github.com/takehaya/bpf-ninja/issues/86)) ([#88](https://github.com/takehaya/bpf-ninja/issues/88)) ([fe070e0](https://github.com/takehaya/bpf-ninja/commit/fe070e0209ff85a89e8748a06bc53dc1102c7fa4))
* generalize attach-target hooks and add cgroup-skb support ([#85](https://github.com/takehaya/bpf-ninja/issues/85)) ([bf0ac09](https://github.com/takehaya/bpf-ninja/commit/bf0ac099d6fb25a9345cfb669b4746028ae84a3c))

## [0.21.0](https://github.com/takehaya/bpf-ninja/compare/v0.20.0...v0.21.0) (2026-07-22)


### ⚠ BREAKING CHANGES

* the Go module path is now github.com/takehaya/bpf-ninja (GitHub redirects the repository URL, but Go imports do not follow redirects), the binary and cmd/ directory are renamed, and new set maps are created under the bpfninja_ object name. The XDP_NINJA_* environment variables are no longer read; use BPF_NINJA_*. CHANGELOG.md keeps historical entries under the old name.

### 🎉 Features

* rename the project to bpf-ninja ([#83](https://github.com/takehaya/bpf-ninja/issues/83)) ([08893d4](https://github.com/takehaya/bpf-ninja/commit/08893d405c8356d4e742f784a368cae9ed63a7ae))


### 🔧 Miscellaneous Chores

* **release:** bump minor for pre-1.0 breaking changes ([2bec945](https://github.com/takehaya/bpf-ninja/commit/2bec945da7f297c77674d1e9c8dc8dfcfabeaf18))

## [0.20.0](https://github.com/takehaya/bpf-ninja/compare/v0.19.1...v0.20.0) (2026-07-10)


### 🎉 Features

* **setmap:** add `set resize` to change a pinned set's capacity ([#80](https://github.com/takehaya/bpf-ninja/issues/80)) ([37e5ee9](https://github.com/takehaya/bpf-ninja/commit/37e5ee9b32b5b5e3af477d492fc9afc088f32fe2))

## [0.19.1](https://github.com/takehaya/bpf-ninja/compare/v0.19.0...v0.19.1) (2026-07-06)


### 🐛 Bug Fixes

* **cli:** stop comma-splitting root slice flags so --set key(...) works ([#74](https://github.com/takehaya/bpf-ninja/issues/74)) ([be2d194](https://github.com/takehaya/bpf-ninja/commit/be2d194e87e1d98e443511d56a4c073b13c9f3b6))

## [0.19.0](https://github.com/takehaya/bpf-ninja/compare/v0.18.0...v0.19.0) (2026-07-04)


### 🎉 Features

* **cli:** --prog-name, --json for list-*, and combined list-progs/list-funcs ([#71](https://github.com/takehaya/bpf-ninja/issues/71)) ([16a7825](https://github.com/takehaya/bpf-ninja/commit/16a782564aa33331ca69f2903b42f5ea2814a5e5))
* split capture into per-tag pcaps with --split-by-tag ([#72](https://github.com/takehaya/bpf-ninja/issues/72)) ([84c36e2](https://github.com/takehaya/bpf-ninja/commit/84c36e28c978c7ee26f776fdeb66f0557f317062))


### 📝 Documentation

* **usage:** hand-test walkthrough for the set map CLI ([#69](https://github.com/takehaya/bpf-ninja/issues/69)) ([6b5407d](https://github.com/takehaya/bpf-ninja/commit/6b5407dcb340541fcf76007aea57526e02b9e855))

## [0.18.0](https://github.com/takehaya/bpf-ninja/compare/v0.17.0...v0.18.0) (2026-07-04)


### 🎉 Features

* 128-bit (IPv6/SRv6 SID) packet-field set matching (ipv6[dst in [@sids](https://github.com/sids)]) ([#67](https://github.com/takehaya/bpf-ninja/issues/67)) ([bd718d5](https://github.com/takehaya/bpf-ninja/commit/bd718d5ceb852cee26ec22d3fc0e05ecf5cf8b59))
* static [N] aux-stack index in bracket predicates (srv6[segments[0].addr in [@sids](https://github.com/sids)]) ([#68](https://github.com/takehaya/bpf-ninja/issues/68)) ([a73346a](https://github.com/takehaya/bpf-ninja/commit/a73346ad1bc510035afc4159a4f4e6ce73eb9b6e))


### 🐛 Bug Fixes

* **kunai:** clamp parser-machine self-loop cursor (gtp entry-mode on kernels &lt;=6.6) ([#65](https://github.com/takehaya/bpf-ninja/issues/65)) ([81c7f35](https://github.com/takehaya/bpf-ninja/commit/81c7f35f5c36ea90576457c8d4c166cea046cc4a))

## [0.17.0](https://github.com/takehaya/bpf-ninja/compare/v0.16.0...v0.17.0) (2026-07-04)


### 🎉 Features

* **kunai:** DSL packet-field set matching (layer[field in @NAME]) ([#61](https://github.com/takehaya/bpf-ninja/issues/61)) ([e2dd172](https://github.com/takehaya/bpf-ninja/commit/e2dd172b2d7055982f83cdc6648008148451ff1d))


### 📝 Documentation

* naturalize the internal-reference Japanese docs (natural-ja) ([#63](https://github.com/takehaya/bpf-ninja/issues/63)) ([8ac3ffd](https://github.com/takehaya/bpf-ninja/commit/8ac3ffdf90d934ffa71a1b0d515c7627723a2dc8))
* naturalize the user-facing Japanese guides (natural-ja) ([#62](https://github.com/takehaya/bpf-ninja/issues/62)) ([98633e4](https://github.com/takehaya/bpf-ninja/commit/98633e4908793315e26e4dfa4dec782dec340c8f))

## [0.16.0](https://github.com/takehaya/bpf-ninja/compare/v0.15.0...v0.16.0) (2026-07-03)


### 🎉 Features

* **filter:** pinned-map match sets (--set / @NAME + set subcommand) ([#58](https://github.com/takehaya/bpf-ninja/issues/58)) ([7de0eaa](https://github.com/takehaya/bpf-ninja/commit/7de0eaa490cbbcaa142f5cee3fd979be3a4aad38))

## [0.15.0](https://github.com/takehaya/bpf-ninja/compare/v0.14.0...v0.15.0) (2026-07-03)


### 🎉 Features

* **attach:** attach multiple (program, func) pairs in one run ([#56](https://github.com/takehaya/bpf-ninja/issues/56)) ([61aca63](https://github.com/takehaya/bpf-ninja/commit/61aca63deb864f26a2d0d2fc41b576d39c646747))

## [0.14.0](https://github.com/takehaya/bpf-ninja/compare/v0.13.1...v0.14.0) (2026-07-02)


### 🎉 Features

* **capture:** merge per-CPU shards into a single pcap-ng file ([#53](https://github.com/takehaya/bpf-ninja/issues/53)) ([e40929c](https://github.com/takehaya/bpf-ninja/commit/e40929c485364f714bcccd78b2c139492461df60))

## [0.13.1](https://github.com/takehaya/bpf-ninja/compare/v0.13.0...v0.13.1) (2026-07-01)


### 🐛 Bug Fixes

* **capture:** round per-shard ringbuf size to a power of two ([#51](https://github.com/takehaya/bpf-ninja/issues/51)) ([7bf1c3d](https://github.com/takehaya/bpf-ninja/commit/7bf1c3d09a9fccd2775f582a88a0ad6ffa01cdd8))

## [0.13.0](https://github.com/takehaya/bpf-ninja/compare/v0.12.0...v0.13.0) (2026-07-01)


### 🎉 Features

* **attach:** follow redirect/tail-call chains transitively in --list-progs ([#49](https://github.com/takehaya/bpf-ninja/issues/49)) ([b4e2f2a](https://github.com/takehaya/bpf-ninja/commit/b4e2f2a8afc452d2d2d3c27adca640e212eedc92))

## [0.12.0](https://github.com/takehaya/bpf-ninja/compare/v0.11.1...v0.12.0) (2026-07-01)


### 🎉 Features

* **attach:** list CPUMAP/DEVMAP redirect targets in --list-progs ([#47](https://github.com/takehaya/bpf-ninja/issues/47)) ([c5a7595](https://github.com/takehaya/bpf-ninja/commit/c5a75958242ef7e7500cecf02da708c1b164682d))

## [0.11.1](https://github.com/takehaya/bpf-ninja/compare/v0.11.0...v0.11.1) (2026-06-29)


### 🐛 Bug Fixes

* **capture:** copy packet payload into a per-shard arena to stop batch aliasing ([#43](https://github.com/takehaya/bpf-ninja/issues/43)) ([24463fa](https://github.com/takehaya/bpf-ninja/commit/24463fa83805e3fa90440b40563a662d8b9c5bd1))


### 📝 Documentation

* **todo:** drop resolved items from the backlog ([#46](https://github.com/takehaya/bpf-ninja/issues/46)) ([7dc9016](https://github.com/takehaya/bpf-ninja/commit/7dc9016d762955e597630bb13e0b3c8189422736))

## [0.11.0](https://github.com/takehaya/bpf-ninja/compare/v0.10.2...v0.11.0) (2026-06-24)


### 🎉 Features

* **codegen:** multi-option TCP where-clauses via a converging accumulator loop ([#40](https://github.com/takehaya/bpf-ninja/issues/40)) ([80bab43](https://github.com/takehaya/bpf-ninja/commit/80bab430492c6ecaa0fbbe67b848510feec123ee))
* **kunai:** bpf_loop aux-walks, annotation-free SRv6, and the KUNAI_ dispatch convention ([#42](https://github.com/takehaya/bpf-ninja/issues/42)) ([4915d9b](https://github.com/takehaya/bpf-ninja/commit/4915d9bb48435f6eed884d5b5e0774f5dbb29da4))
* **kunai:** Geneve option-TLV filtering, sub-byte field reads, and optional VLAN at tc ([#38](https://github.com/takehaya/bpf-ninja/issues/38)) ([76bf81c](https://github.com/takehaya/bpf-ninja/commit/76bf81c66cf70c5f1cd6b85153c9107af0a061b2))
* **vocab:** skip Geneve option section to resolve inner offset ([#36](https://github.com/takehaya/bpf-ninja/issues/36)) ([1db3507](https://github.com/takehaya/bpf-ninja/commit/1db3507a5e4cac3d4dda13cdc2622d6022a142c5))


### 🐛 Bug Fixes

* **codegen:** chain-quantifier termination + nested bool-eq, with a packet-level corpus suite ([#37](https://github.com/takehaya/bpf-ninja/issues/37)) ([cad3b19](https://github.com/takehaya/bpf-ninja/commit/cad3b19966758e5c872f0fe088aed0a19e48162d))
* **resolve:** reject any/all over two distinct aux stacks ([#34](https://github.com/takehaya/bpf-ninja/issues/34)) ([47d01a0](https://github.com/takehaya/bpf-ninja/commit/47d01a0917f940affc044e4563fc8f1a3f2f37a3))

## [0.10.2](https://github.com/takehaya/bpf-ninja/compare/v0.10.1...v0.10.2) (2026-06-11)


### 🐛 Bug Fixes

* **codegen:** make dispatch reads PTR_TO_PACKET-safe for native XDP ([#33](https://github.com/takehaya/bpf-ninja/issues/33)) ([cdff69f](https://github.com/takehaya/bpf-ninja/commit/cdff69ff194cfc52214da43d2682b7df8332aa88))


### 📝 Documentation

* **ja:** add vocab authoring guide, unify prose style, fix stale claims ([#31](https://github.com/takehaya/bpf-ninja/issues/31)) ([563dd6b](https://github.com/takehaya/bpf-ninja/commit/563dd6b5446f500a887cc0559445da7c8b24c607))

## [0.10.1](https://github.com/takehaya/bpf-ninja/compare/v0.10.0...v0.10.1) (2026-05-24)


### 🐛 Bug Fixes

* **codegen:** reject vlan/qinq layers at the tc host ([#28](https://github.com/takehaya/bpf-ninja/issues/28)) ([601f423](https://github.com/takehaya/bpf-ninja/commit/601f423e1faed7f59773775908d71b2fbcd70f6f))


### ♻️ Code Refactoring

* **kunai:** split Capabilities into phase-scoped groups ([#30](https://github.com/takehaya/bpf-ninja/issues/30)) ([7bdfe3f](https://github.com/takehaya/bpf-ninja/commit/7bdfe3ff0743140abd2a06b9026c4d22fd60754d))

## [0.10.0](https://github.com/takehaya/bpf-ninja/compare/v0.9.0...v0.10.0) (2026-05-20)


### 🎉 Features

* **capture:** split-core capture mode + tuning docs ([#24](https://github.com/takehaya/bpf-ninja/issues/24)) ([deb4ce9](https://github.com/takehaya/bpf-ninja/commit/deb4ce964253f3f425900f92076410fefb971c1f))


### 🔧 Miscellaneous Chores

* untrack local instruction files ([ec9343b](https://github.com/takehaya/bpf-ninja/commit/ec9343b06699e820c4ad4a74979146c81cf513e0))

## [0.9.0](https://github.com/takehaya/bpf-ninja/compare/v0.8.0...v0.9.0) (2026-05-18)


### 🎉 Features

* sharded ringbuf hoist, kunai filter-min-prefix, snaplen Option A, perf flags ([#20](https://github.com/takehaya/bpf-ninja/issues/20)) ([3809df6](https://github.com/takehaya/bpf-ninja/commit/3809df6b96c30afe8335e6db85e51b02825ee55a))

## [0.8.0](https://github.com/takehaya/bpf-ninja/compare/v0.7.0...v0.8.0) (2026-05-06)


### 🎉 Features

* **cli:** --dump-asm hand-test + --mode xdp standalone capture ([2ef87ba](https://github.com/takehaya/bpf-ninja/commit/2ef87bae2896957b26b7373947af369da42fde01))
* **codegen:** aux-targeted IPv4/IPv6/MAC/CIDR literal predicates (B-3 PR-1) ([8fcf307](https://github.com/takehaya/bpf-ninja/commit/8fcf3079e05dbb6f366a6c0901b7c43f724b4ffc))
* **codegen:** demand-driven AuxLayout slot region (Phase 2 land) ([aa29b4f](https://github.com/takehaya/bpf-ninja/commit/aa29b4fc537b2ddec3a0287be7c5ce2b3d2c337e))
* **codegen:** demand-driven bulk-advance fallback for counter walks ([e784c74](https://github.com/takehaya/bpf-ninja/commit/e784c74bcf8f704b4d22f974672107d6354977e8))
* **codegen:** land 10b arith depth 8→16 + B-2a malformed TCP test pin ([b2ca32c](https://github.com/takehaya/bpf-ninja/commit/b2ca32ce43d9ca49df3b1244b87e45b4e8a7f701))
* **dsl:** alt expansion (F3 + P3-12 + P3-13 + het-alt where/capture) ([791918b](https://github.com/takehaya/bpf-ninja/commit/791918b1dd77b2f212b70be9c0ebdac0dc14d48a))
* **dsl:** aux header system — gating, stacks, dynamic indices, option walk ([ff3acd5](https://github.com/takehaya/bpf-ninja/commit/ff3acd5588c43660cb984a67c7b4bece9976b29d))
* **dsl:** F1-F13 follow-up landings (bit-slice, bitwise, Int&lt;128&gt;, etc.) ([e8a1d0f](https://github.com/takehaya/bpf-ninja/commit/e8a1d0fafae08deaa338643f6f757897ae5c4c32))
* **dsl:** kunai — embedded DSL → eBPF compiler for layered packet filters ([3507cb8](https://github.com/takehaya/bpf-ninja/commit/3507cb8c7082eb2306f7029a0d5919ef27a00b45))
* **dsl:** kunai DSL compiler — scaffolding through multi-protocol vocab ([28cd871](https://github.com/takehaya/bpf-ninja/commit/28cd871d4d49ac7a5709be3f909f44dc180859cf))
* **dsl:** static type system + formal spec (PR-1 ~ D8) ([f2287cd](https://github.com/takehaya/bpf-ninja/commit/f2287cdbb8ba67d415ab8d97f48360df2bed0e14))
* **host,attach,cmd:** tc clsact host adapter (F15) ([53beb5d](https://github.com/takehaya/bpf-ninja/commit/53beb5d1bee4e9170463ab87bb1d6893cfd73847))
* **p4lite,vocab,codegen:** pkt.advance migration (PR-2 — templates A wire + tcp/ipv4 cutover + retire HDRLEN_*) ([d98150d](https://github.com/takehaya/bpf-ninja/commit/d98150d9d9525ab3c7ba2d213e321779e6efe54f))
* **p4lite,vocab,codegen:** TLV-walk migration (PR-3 — lookahead + bit-slice + multi-state TCP options) ([be1d537](https://github.com/takehaya/bpf-ninja/commit/be1d53759f5b7c41eb457e0d4b6301baa0b53b45))
* **p4lite:** ParserCounter extern + counter ops + bool match-key ([488290c](https://github.com/takehaya/bpf-ninja/commit/488290c667a2072f0ccb3b25af0f3314516f6e27))
* **vocab,codegen:** pc.decrement(&lt;aux&gt;.&lt;field&gt;) field-expr (B-4a PR-2) ([3566c00](https://github.com/takehaya/bpf-ninja/commit/3566c00257ffeaa0352aea3ffae97c01f17a95a3))
* **vocab,dsltest:** IPIP / IP6IP6 layered dispatch ([#11](https://github.com/takehaya/bpf-ninja/issues/11) Option H) ([5c3525a](https://github.com/takehaya/bpf-ninja/commit/5c3525a2c2fc04a1b60351eb8ce7cf4c6c6e8032))
* **vocab:** B-1b — cross-check HDRLEN_* against the primary header layout ([fb38fb1](https://github.com/takehaya/bpf-ninja/commit/fb38fb12ea4c2b6de742abbdc33f6cc6b5dba641))
* **vocab:** owner-bound HeaderStack for option-internal arrays (B-4 PR-1) ([5298834](https://github.com/takehaya/bpf-ninja/commit/52988346dd21450e26733216ba2406048988add5))


### 🐛 Bug Fixes

* **codegen,host:** TC_ACT_UNSPEC + boundary leaks (round-2 blockers) ([38de3e6](https://github.com/takehaya/bpf-ninja/commit/38de3e6e6bc1287a7e11f6cf79ff146b91ac3c0a))
* **codegen:** elide unqueried-aux dispatch cases in TLV-walk cascade ([a200a5b](https://github.com/takehaya/bpf-ninja/commit/a200a5b3703aee47ead20ffc55a8f42d391fe22b))


### 📝 Documentation

* sync grammar / usage / internals to the landed branch state ([121408e](https://github.com/takehaya/bpf-ninja/commit/121408e90af07638630851c5f93ab356f1857cf5))


### ♻️ Code Refactoring

* **codegen:** shift bpf_loop ctx down 16 bytes to free arith slots ([2bc329f](https://github.com/takehaya/bpf-ninja/commit/2bc329fcd8e6aeb3d053aba0d247ade22440e379))
* **dsl:** rename VAREXT_LEN family to HDRLEN — network-conventional ([97a093b](https://github.com/takehaya/bpf-ninja/commit/97a093bbe5d324a74b5c46c2f6326d4d5e55f27c))
* **dsl:** vocab maintenance — self-validating dispatch + p4c interop ([59e6ab9](https://github.com/takehaya/bpf-ninja/commit/59e6ab969f2f75433d0a80386e960ad734cc61a0))

## [0.7.0](https://github.com/takehaya/bpf-ninja/compare/v0.6.0...v0.7.0) (2026-04-08)


### 🎉 Features

* add --arg-filter and --list-params for fentry/fexit argument filtering ([139c568](https://github.com/takehaya/bpf-ninja/commit/139c5683cb5322ecd4aecf57ca3473e1fa584a48))
* add --arg-filter and --list-params for function argument filtering ([ffb5c80](https://github.com/takehaya/bpf-ninja/commit/ffb5c80df3848916f86d3139aff605edbb911efb))


### 🐛 Bug Fixes

* address Copilot review on signed arg filter correctness ([98bb76a](https://github.com/takehaya/bpf-ninja/commit/98bb76ac4921b4dcf36026c7710f41754ce8d637))
* address Copilot review round 2 ([9ea8d78](https://github.com/takehaya/bpf-ninja/commit/9ea8d785df87c6ad80799e9242303b2a6dc25751))
* allow negative values for signed 64-bit arg filter parameters ([52df696](https://github.com/takehaya/bpf-ninja/commit/52df6969f67bf62e2fa8f800a8dad9f20e5ee624))
* update golangci-lint install path to v2 ([a79a40c](https://github.com/takehaya/bpf-ninja/commit/a79a40c011d836a17b1d9855d3e79fdaa280f54a))
* validate signed range min&lt;=max after BTF signedness is resolved ([237fe4a](https://github.com/takehaya/bpf-ninja/commit/237fe4aec6621e47a3ba9b47b9447de887b32178))


### 📝 Documentation

* rename handtest-func-tailcall.md to handtest.md ([4128c03](https://github.com/takehaya/bpf-ninja/commit/4128c03ba4f4ccb10bdabfee4f33de2e19574198))
* rename handtest-func-tailcall.md to handtest.md ([3dab58f](https://github.com/takehaya/bpf-ninja/commit/3dab58fe7291aaba20dfbd76635af0c4064e74f5))


### ♻️ Code Refactoring

* remove dead code, noise comment, and test boilerplate ([ac2c6d6](https://github.com/takehaya/bpf-ninja/commit/ac2c6d6b7af8484bc4d18cb585c3266e09aab266))

## [0.6.0](https://github.com/takehaya/bpf-ninja/compare/v0.5.0...v0.6.0) (2026-04-04)


### 🎉 Features

* add --func, --list-funcs, --list-progs for __noinline subfunction probing ([cd7cb27](https://github.com/takehaya/bpf-ninja/commit/cd7cb27ef0041d78484c6113c4da144625db655b))
* add --func/--list-funcs/--list-progs for __noinline subfunction probing ([15484b1](https://github.com/takehaya/bpf-ninja/commit/15484b1341420a0f3a9151ab55025578342ae530))
* add --version flag ([aad7541](https://github.com/takehaya/bpf-ninja/commit/aad754152a6ea254a684e4198bc947028b1c745e))
* add --version flag Set via -ldflags "-X main.version=X.Y.Z" at build time. Defaults to "dev" for development builds. ([33b16f5](https://github.com/takehaya/bpf-ninja/commit/33b16f5fedbb8d180785f5622b91452cdf502b02))
* add CLI ([3080e9a](https://github.com/takehaya/bpf-ninja/commit/3080e9ae8133b77c02f1b95c3c17aa001b0337a3))
* add core eBPF program generation and packet capture ([4403c86](https://github.com/takehaya/bpf-ninja/commit/4403c8664d9bde91bb4e719d79bc38cde40579cf))
* add install script for one-liner installation ([6b3976f](https://github.com/takehaya/bpf-ninja/commit/6b3976f6c5d7b1f6c76650e8b9cd07781f95b2fd))
* BTF func resolution, exit mode pcapng, version flag & CI fixes ([f464819](https://github.com/takehaya/bpf-ninja/commit/f464819b449775c0ea5bca94616b1316ee7440b5))
* embed XDP action as pcapng interface names in exit mode ([1ca525f](https://github.com/takehaya/bpf-ninja/commit/1ca525f76cffee591d961eb73ac6055738f2fc8b))
* embed XDP action as pcapng interface names in exit mode ([5eedd7b](https://github.com/takehaya/bpf-ninja/commit/5eedd7be439cd2d947a471178cc51ffc240d8715))
* resolve XDP entry function name via BTF and update tail call notes ([eb52cb0](https://github.com/takehaya/bpf-ninja/commit/eb52cb0e1f93b93c20896865f3d0356ac9dc4c35))


### 🐛 Bug Fixes

* add libbpf-dev to CI, skip tests when bpftool unavailable ([5f26824](https://github.com/takehaya/bpf-ninja/commit/5f26824ff3aa57d9323cecf2d7f1f8ca9eb1716b))
* address Copilot review feedback on error handling, safety, and docs ([b8d42a2](https://github.com/takehaya/bpf-ninja/commit/b8d42a2af87eccf3127e188c5f403a0008eec054))
* correct project root path in run_tests.sh after move to scripts/test/ ([47b7386](https://github.com/takehaya/bpf-ninja/commit/47b7386bac64118983929b57c8587e861834455c))
* install bpftool in CI and remove set -e from test runner ([aea8ff2](https://github.com/takehaya/bpf-ninja/commit/aea8ff2e331a46819fc395cc1dddeb18902560b5))
* remove arm64 from goreleaser (CGO cross-compile not available) ([fc019d9](https://github.com/takehaya/bpf-ninja/commit/fc019d9733ac97dee098b7ea893947044dbf48e6))
* resolve -v flag conflict between --verbose and --version ([baad18e](https://github.com/takehaya/bpf-ninja/commit/baad18e69fc3e799ac30a26bba740099ca664af8))
* skip bpftool-dependent tests when bpftool is not functional ([ba25ae8](https://github.com/takehaya/bpf-ninja/commit/ba25ae8146a497f7e9e5c0e72af21836d64eb3d9))


### 📝 Documentation

* add handtest guide and TODO ([a644840](https://github.com/takehaya/bpf-ninja/commit/a64484058c14d6a9ab266146dc2a8edbf4e64188))
* add manual test guide for --func and tail call probing (ja/en) ([27013ba](https://github.com/takehaya/bpf-ninja/commit/27013ba9141580fc82476cc28e75a5661a968392))
* add README, Makefile, and gitignore ([e63930f](https://github.com/takehaya/bpf-ninja/commit/e63930f6b4a77303a4179eed93b2618627c25048))
* note jq requirement for install script ([13a00ff](https://github.com/takehaya/bpf-ninja/commit/13a00ffddc6a2d91376fc0046f0e950aa0b21710))


### 🔧 Miscellaneous Chores

* add goreleaser snapshot target to Makefile ([91a52fb](https://github.com/takehaya/bpf-ninja/commit/91a52fb8c19e1a9f73af8d0936169640a4cddc6e))
* add lefthook pre-commit hooks and conventional commit check ([95205a4](https://github.com/takehaya/bpf-ninja/commit/95205a4fd39d325ace8f18bc7b8f0b6306ece525))
* add lefthook pre-commit, golangci-lint errcheck, and lint CI workflow ([4f0f934](https://github.com/takehaya/bpf-ninja/commit/4f0f93452362364aa22011a9aecc738b77a2e6e6))
* **main:** release 0.1.0 ([6d39854](https://github.com/takehaya/bpf-ninja/commit/6d39854f0b02b74db7ee2ee6336c97e21a9886bc))
* **main:** release 0.1.0 ([f1ec845](https://github.com/takehaya/bpf-ninja/commit/f1ec8458de9e88f54c3e37176eef7bc2e8099b9c))
* **main:** release 0.1.0 ([ee01b99](https://github.com/takehaya/bpf-ninja/commit/ee01b991b69a337102f68b21081ba71316fe3fec))
* **main:** release 0.1.0 ([398bb9b](https://github.com/takehaya/bpf-ninja/commit/398bb9bf7e4970696bf65a10c047ac9a3044ab5a))
* **main:** release 0.1.1 ([0e13c8c](https://github.com/takehaya/bpf-ninja/commit/0e13c8caeaf31a66816bfeeff517dfaa0090a001))
* **main:** release 0.1.1 ([5253ee8](https://github.com/takehaya/bpf-ninja/commit/5253ee8440ae566086d7a01cc141a7f70a086784))
* **main:** release 0.2.0 ([15bda8a](https://github.com/takehaya/bpf-ninja/commit/15bda8a9a411a424d5b78e99f5e540a3ac56806e))
* **main:** release 0.2.0 ([c952939](https://github.com/takehaya/bpf-ninja/commit/c952939424849f0369591952619b19914f2f60f3))
* **main:** release 0.2.0 ([e67f60e](https://github.com/takehaya/bpf-ninja/commit/e67f60ec877fd37a66b495363133e6c997739c2a))
* **main:** release 0.2.0 ([0f029b9](https://github.com/takehaya/bpf-ninja/commit/0f029b9a92a30704cba37266a5a64f02656587de))
* **main:** release 0.3.0 ([2ec55a3](https://github.com/takehaya/bpf-ninja/commit/2ec55a3c35264c0958fd80f9ea306e9ba576a2a5))
* **main:** release 0.3.0 ([76f4abf](https://github.com/takehaya/bpf-ninja/commit/76f4abfc7e95e4d7f01c099079eaadd34dc56b70))
* **main:** release 0.4.0 ([79486d4](https://github.com/takehaya/bpf-ninja/commit/79486d4e499697e5c413c3c3deca87d0c253aaab))
* **main:** release 0.4.0 ([da00fa8](https://github.com/takehaya/bpf-ninja/commit/da00fa8b599cd18194900abea2d9c14691710e81))
* **main:** release 0.5.0 ([32e7d52](https://github.com/takehaya/bpf-ninja/commit/32e7d528920d601b71aaeb97caa4d100c1276353))
* **main:** release 0.5.0 ([d30d98d](https://github.com/takehaya/bpf-ninja/commit/d30d98d4a93b9eaf2f4d2c17a7b953e3701f8231))
* reset version to 0.0.1 ([36a6ae3](https://github.com/takehaya/bpf-ninja/commit/36a6ae358e4d1dbeb3e0b10adfa2476040960dab))


### ♻️ Code Refactoring

* move test/ to scripts/test/ ([396133a](https://github.com/takehaya/bpf-ninja/commit/396133add0f0d18f5ded21a91e9d4076584935c1))

## [0.5.0](https://github.com/takehaya/bpf-ninja/compare/v0.4.0...v0.5.0) (2026-04-04)


### 🎉 Features

* add --func, --list-funcs, --list-progs for __noinline subfunction probing ([cd7cb27](https://github.com/takehaya/bpf-ninja/commit/cd7cb27ef0041d78484c6113c4da144625db655b))
* add --func/--list-funcs/--list-progs for __noinline subfunction probing ([15484b1](https://github.com/takehaya/bpf-ninja/commit/15484b1341420a0f3a9151ab55025578342ae530))


### 🐛 Bug Fixes

* address Copilot review feedback on error handling, safety, and docs ([b8d42a2](https://github.com/takehaya/bpf-ninja/commit/b8d42a2af87eccf3127e188c5f403a0008eec054))


### 📝 Documentation

* add manual test guide for --func and tail call probing (ja/en) ([27013ba](https://github.com/takehaya/bpf-ninja/commit/27013ba9141580fc82476cc28e75a5661a968392))


### 🔧 Miscellaneous Chores

* add lefthook pre-commit hooks and conventional commit check ([95205a4](https://github.com/takehaya/bpf-ninja/commit/95205a4fd39d325ace8f18bc7b8f0b6306ece525))
* add lefthook pre-commit, golangci-lint errcheck, and lint CI workflow ([4f0f934](https://github.com/takehaya/bpf-ninja/commit/4f0f93452362364aa22011a9aecc738b77a2e6e6))

## [0.4.0](https://github.com/takehaya/bpf-ninja/compare/v0.3.0...v0.4.0) (2026-03-30)


### 🎉 Features

* BTF func resolution, exit mode pcapng, version flag & CI fixes ([f464819](https://github.com/takehaya/bpf-ninja/commit/f464819b449775c0ea5bca94616b1316ee7440b5))
* resolve XDP entry function name via BTF and update tail call notes ([eb52cb0](https://github.com/takehaya/bpf-ninja/commit/eb52cb0e1f93b93c20896865f3d0356ac9dc4c35))


### 🐛 Bug Fixes

* resolve -v flag conflict between --verbose and --version ([baad18e](https://github.com/takehaya/bpf-ninja/commit/baad18e69fc3e799ac30a26bba740099ca664af8))

## [0.3.0](https://github.com/takehaya/bpf-ninja/compare/v0.2.0...v0.3.0) (2026-03-29)


### 🎉 Features

* add --version flag ([aad7541](https://github.com/takehaya/bpf-ninja/commit/aad754152a6ea254a684e4198bc947028b1c745e))
* add --version flag Set via -ldflags "-X main.version=X.Y.Z" at build time. Defaults to "dev" for development builds. ([33b16f5](https://github.com/takehaya/bpf-ninja/commit/33b16f5fedbb8d180785f5622b91452cdf502b02))


### 🔧 Miscellaneous Chores

* add goreleaser snapshot target to Makefile ([91a52fb](https://github.com/takehaya/bpf-ninja/commit/91a52fb8c19e1a9f73af8d0936169640a4cddc6e))

## [0.2.0](https://github.com/takehaya/bpf-ninja/compare/v0.1.0...v0.2.0) (2026-03-29)


### 🎉 Features

* embed XDP action as pcapng interface names in exit mode ([1ca525f](https://github.com/takehaya/bpf-ninja/commit/1ca525f76cffee591d961eb73ac6055738f2fc8b))
* embed XDP action as pcapng interface names in exit mode ([5eedd7b](https://github.com/takehaya/bpf-ninja/commit/5eedd7be439cd2d947a471178cc51ffc240d8715))

## [0.1.0](https://github.com/takehaya/bpf-ninja/compare/v0.0.1...v0.1.0) (2026-03-24)


### 🎉 Features

* add CLI ([3080e9a](https://github.com/takehaya/bpf-ninja/commit/3080e9ae8133b77c02f1b95c3c17aa001b0337a3))
* add core eBPF program generation and packet capture ([4403c86](https://github.com/takehaya/bpf-ninja/commit/4403c8664d9bde91bb4e719d79bc38cde40579cf))
* add install script for one-liner installation ([6b3976f](https://github.com/takehaya/bpf-ninja/commit/6b3976f6c5d7b1f6c76650e8b9cd07781f95b2fd))


### 🐛 Bug Fixes

* add libbpf-dev to CI, skip tests when bpftool unavailable ([5f26824](https://github.com/takehaya/bpf-ninja/commit/5f26824ff3aa57d9323cecf2d7f1f8ca9eb1716b))
* correct project root path in run_tests.sh after move to scripts/test/ ([47b7386](https://github.com/takehaya/bpf-ninja/commit/47b7386bac64118983929b57c8587e861834455c))
* install bpftool in CI and remove set -e from test runner ([aea8ff2](https://github.com/takehaya/bpf-ninja/commit/aea8ff2e331a46819fc395cc1dddeb18902560b5))
* remove arm64 from goreleaser (CGO cross-compile not available) ([fc019d9](https://github.com/takehaya/bpf-ninja/commit/fc019d9733ac97dee098b7ea893947044dbf48e6))
* skip bpftool-dependent tests when bpftool is not functional ([ba25ae8](https://github.com/takehaya/bpf-ninja/commit/ba25ae8146a497f7e9e5c0e72af21836d64eb3d9))


### 📝 Documentation

* add handtest guide and TODO ([a644840](https://github.com/takehaya/bpf-ninja/commit/a64484058c14d6a9ab266146dc2a8edbf4e64188))
* add README, Makefile, and gitignore ([e63930f](https://github.com/takehaya/bpf-ninja/commit/e63930f6b4a77303a4179eed93b2618627c25048))
* note jq requirement for install script ([13a00ff](https://github.com/takehaya/bpf-ninja/commit/13a00ffddc6a2d91376fc0046f0e950aa0b21710))


### 🔧 Miscellaneous Chores

* **main:** release 0.1.0 ([ee01b99](https://github.com/takehaya/bpf-ninja/commit/ee01b991b69a337102f68b21081ba71316fe3fec))
* **main:** release 0.1.0 ([398bb9b](https://github.com/takehaya/bpf-ninja/commit/398bb9bf7e4970696bf65a10c047ac9a3044ab5a))
* **main:** release 0.1.1 ([0e13c8c](https://github.com/takehaya/bpf-ninja/commit/0e13c8caeaf31a66816bfeeff517dfaa0090a001))
* **main:** release 0.1.1 ([5253ee8](https://github.com/takehaya/bpf-ninja/commit/5253ee8440ae566086d7a01cc141a7f70a086784))
* **main:** release 0.2.0 ([e67f60e](https://github.com/takehaya/bpf-ninja/commit/e67f60ec877fd37a66b495363133e6c997739c2a))
* **main:** release 0.2.0 ([0f029b9](https://github.com/takehaya/bpf-ninja/commit/0f029b9a92a30704cba37266a5a64f02656587de))
* reset version to 0.0.1 ([36a6ae3](https://github.com/takehaya/bpf-ninja/commit/36a6ae358e4d1dbeb3e0b10adfa2476040960dab))


### ♻️ Code Refactoring

* move test/ to scripts/test/ ([396133a](https://github.com/takehaya/bpf-ninja/commit/396133add0f0d18f5ded21a91e9d4076584935c1))

## [0.2.0](https://github.com/takehaya/bpf-ninja/compare/v0.1.1...v0.2.0) (2026-03-24)


### 🎉 Features

* add install script for one-liner installation ([42643ff](https://github.com/takehaya/bpf-ninja/commit/42643ffb0696c9d600f494966e1c0248dac3a49c))


### 🐛 Bug Fixes

* correct project root path in run_tests.sh after move to scripts/test/ ([1ed7844](https://github.com/takehaya/bpf-ninja/commit/1ed78444062782d5e07288b923f2c8f105968f80))


### 📝 Documentation

* note jq requirement for install script ([82a38cc](https://github.com/takehaya/bpf-ninja/commit/82a38cc63f3dd8299697040a98ba2f1dbea801e7))


### ♻️ Code Refactoring

* move test/ to scripts/test/ ([a8aed03](https://github.com/takehaya/bpf-ninja/commit/a8aed034808a9baa594056afc3d06a0452ebbb21))

## [0.1.1](https://github.com/takehaya/bpf-ninja/compare/v0.1.0...v0.1.1) (2026-03-24)


### 🐛 Bug Fixes

* remove arm64 from goreleaser (CGO cross-compile not available) ([6ca90f7](https://github.com/takehaya/bpf-ninja/commit/6ca90f7340766b65991e29e1718f00e2e889a26e))

## [0.1.0](https://github.com/takehaya/bpf-ninja/compare/v0.0.1...v0.1.0) (2026-03-24)


### 🎉 Features

* add CLI ([3080e9a](https://github.com/takehaya/bpf-ninja/commit/3080e9ae8133b77c02f1b95c3c17aa001b0337a3))
* add core eBPF program generation and packet capture ([4403c86](https://github.com/takehaya/bpf-ninja/commit/4403c8664d9bde91bb4e719d79bc38cde40579cf))


### 🐛 Bug Fixes

* add libbpf-dev to CI, skip tests when bpftool unavailable ([5f26824](https://github.com/takehaya/bpf-ninja/commit/5f26824ff3aa57d9323cecf2d7f1f8ca9eb1716b))
* install bpftool in CI and remove set -e from test runner ([aea8ff2](https://github.com/takehaya/bpf-ninja/commit/aea8ff2e331a46819fc395cc1dddeb18902560b5))
* skip bpftool-dependent tests when bpftool is not functional ([ba25ae8](https://github.com/takehaya/bpf-ninja/commit/ba25ae8146a497f7e9e5c0e72af21836d64eb3d9))


### 📝 Documentation

* add handtest guide and TODO ([a644840](https://github.com/takehaya/bpf-ninja/commit/a64484058c14d6a9ab266146dc2a8edbf4e64188))
* add README, Makefile, and gitignore ([e63930f](https://github.com/takehaya/bpf-ninja/commit/e63930f6b4a77303a4179eed93b2618627c25048))
