# host: xdp_entry
# expr: eth/ipv4@outer/udp/geneve/eth/ipv4@inner/tcp where inner.dst == 10.0.0.1
# sets: -
== Main
	  0: MovImm dst: r4 imm: 0
	  1: MovReg dst: r3 src: r0
	  2: AddReg dst: r3 src: r4
	  3: AddImm dst: r3 imm: 14
	  4: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	  5: AddImm dst: r4 imm: 14
	  6: MovReg dst: r3 src: r0
	  7: AddReg dst: r3 src: r4
	  8: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	  9: JNEImm dst: r3 off: -1 imm: 8 <dsl_reject>
	 10: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 11: MovImm dst: r3 imm: 0
	 12: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 13: MovReg dst: r3 src: r0
	 14: AddReg dst: r3 src: r4
	 15: AddImm dst: r3 imm: 20
	 16: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 17: AddImm dst: r4 imm: 20
	 18: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 19: MovReg dst: r3 src: r4
	 20: SubImm dst: r3 imm: 20
	 21: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 22: MovReg dst: r5 src: r0
	 23: AddReg dst: r5 src: r3
	 24: AddImm dst: r5 imm: 1
	 25: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 26: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 27: AndImm dst: r5 imm: 15
	 28: LShImm dst: r5 imm: 2
	 29: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 30: SubImm dst: r5 imm: 20
	 31: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	 32: MovReg dst: r3 src: r0
	 33: AddReg dst: r3 src: r4
	 34: LdXMemB dst: r3 src: r3 off: -20 imm: 0
	 35: RShImm dst: r3 imm: 4
	 36: AndImm dst: r3 imm: 15
	 37: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_1_0_case_1_skip>
	 38: Ja off: -1 <dsl_pm_ipv4_1_0_walk>
dsl_pm_ipv4_1_0_case_1_skip:
	 39: MovReg dst: r3 src: r3
	 40: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_1_0_walk:
	 41: MovReg dst: r3 src: r3
	 42: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 43: MovReg dst: r3 src: r4
	 44: SubImm dst: r3 imm: 20
	 45: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 46: MovReg dst: r5 src: r0
	 47: AddReg dst: r5 src: r3
	 48: AddImm dst: r5 imm: 1
	 49: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 50: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 51: AndImm dst: r5 imm: 15
	 52: LShImm dst: r5 imm: 2
	 53: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 54: SubImm dst: r5 imm: 20
	 55: AddReg dst: r4 src: r5
	 56: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 57: MovReg dst: r3 src: r0
	 58: AddReg dst: r3 src: r4
	 59: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 60: Ja off: -1 <dsl_pm_ipv4_1_0_done>
dsl_pm_ipv4_1_0_done:
	 61: MovReg dst: r0 src: r0
	 62: MovReg dst: r3 src: r0
	 63: AddReg dst: r3 src: r4
	 64: AddImm dst: r3 imm: 8
	 65: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 66: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	 67: AddReg dst: r3 src: r0
	 68: LdXMemB dst: r3 src: r3 off: 9 imm: 0
	 69: JNEImm dst: r3 off: -1 imm: 17 <dsl_reject>
	 70: AddImm dst: r4 imm: 8
	 71: JLTImm dst: r4 off: -1 imm: 6 <dsl_reject>
	 72: MovReg dst: r5 src: r4
	 73: SubImm dst: r5 imm: 6
	 74: JGTImm dst: r5 off: -1 imm: 510 <dsl_reject>
	 75: MovReg dst: r3 src: r0
	 76: AddReg dst: r3 src: r5
	 77: AddImm dst: r3 imm: 2
	 78: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 79: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	 80: JNEImm dst: r3 off: -1 imm: 49431 <dsl_reject>
	 81: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 82: MovImm dst: r3 imm: 0
	 83: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 84: MovReg dst: r3 src: r0
	 85: AddReg dst: r3 src: r4
	 86: AddImm dst: r3 imm: 8
	 87: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 88: AddImm dst: r4 imm: 8
	 89: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	 90: MovReg dst: r3 src: r4
	 91: SubImm dst: r3 imm: 8
	 92: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 93: MovReg dst: r5 src: r0
	 94: AddReg dst: r5 src: r3
	 95: AddImm dst: r5 imm: 1
	 96: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 97: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 98: AndImm dst: r5 imm: 63
	 99: LShImm dst: r5 imm: 2
	100: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	101: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	102: MovReg dst: r5 src: r4
	103: SubImm dst: r5 imm: 8
	104: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	105: MovReg dst: r3 src: r0
	106: AddReg dst: r3 src: r5
	107: AddImm dst: r3 imm: 1
	108: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	109: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	110: RShImm dst: r3 imm: 6
	111: AndImm dst: r3 imm: 3
	112: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_geneve_3_0_case_1_skip>
	113: Ja off: -1 <dsl_pm_geneve_3_0_walk>
dsl_pm_geneve_3_0_case_1_skip:
	114: MovReg dst: r3 src: r3
	115: Ja off: -1 <dsl_reject>
dsl_pm_geneve_3_0_walk:
	116: MovReg dst: r3 src: r3
	117: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	118: MovReg dst: r3 src: r4
	119: SubImm dst: r3 imm: 8
	120: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	121: MovReg dst: r5 src: r0
	122: AddReg dst: r5 src: r3
	123: AddImm dst: r5 imm: 1
	124: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	125: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	126: AndImm dst: r5 imm: 63
	127: LShImm dst: r5 imm: 2
	128: AddReg dst: r4 src: r5
	129: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	130: MovReg dst: r3 src: r0
	131: AddReg dst: r3 src: r4
	132: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	133: Ja off: -1 <dsl_pm_geneve_3_0_done>
dsl_pm_geneve_3_0_done:
	134: MovReg dst: r0 src: r0
	135: MovReg dst: r3 src: r0
	136: AddReg dst: r3 src: r4
	137: AddImm dst: r3 imm: 14
	138: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	139: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	140: MovReg dst: r5 src: r3
	141: AddImm dst: r5 imm: 2
	142: JGTImm dst: r5 off: -1 imm: 510 <dsl_reject>
	143: MovReg dst: r3 src: r0
	144: AddReg dst: r3 src: r5
	145: AddImm dst: r3 imm: 2
	146: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	147: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	148: JNEImm dst: r3 off: -1 imm: 22629 <dsl_reject>
	149: AddImm dst: r4 imm: 14
	150: JLTImm dst: r4 off: -1 imm: 2 <dsl_reject>
	151: MovReg dst: r5 src: r4
	152: SubImm dst: r5 imm: 2
	153: JGTImm dst: r5 off: -1 imm: 510 <dsl_reject>
	154: MovReg dst: r3 src: r0
	155: AddReg dst: r3 src: r5
	156: AddImm dst: r3 imm: 2
	157: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	158: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	159: JNEImm dst: r3 off: -1 imm: 8 <dsl_reject>
	160: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	161: StXMemDW dst: rfp src: r4 off: -232 imm: 0
	162: MovImm dst: r3 imm: 0
	163: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	164: MovReg dst: r3 src: r0
	165: AddReg dst: r3 src: r4
	166: AddImm dst: r3 imm: 20
	167: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	168: AddImm dst: r4 imm: 20
	169: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	170: MovReg dst: r3 src: r4
	171: SubImm dst: r3 imm: 20
	172: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	173: MovReg dst: r5 src: r0
	174: AddReg dst: r5 src: r3
	175: AddImm dst: r5 imm: 1
	176: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	177: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	178: AndImm dst: r5 imm: 15
	179: LShImm dst: r5 imm: 2
	180: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	181: SubImm dst: r5 imm: 20
	182: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	183: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	184: MovReg dst: r5 src: r4
	185: SubImm dst: r5 imm: 20
	186: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	187: MovReg dst: r3 src: r0
	188: AddReg dst: r3 src: r5
	189: AddImm dst: r3 imm: 1
	190: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	191: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	192: RShImm dst: r3 imm: 4
	193: AndImm dst: r3 imm: 15
	194: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_5_1_case_1_skip>
	195: Ja off: -1 <dsl_pm_ipv4_5_1_walk>
dsl_pm_ipv4_5_1_case_1_skip:
	196: MovReg dst: r3 src: r3
	197: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_5_1_walk:
	198: MovReg dst: r3 src: r3
	199: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	200: MovReg dst: r3 src: r4
	201: SubImm dst: r3 imm: 20
	202: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	203: MovReg dst: r5 src: r0
	204: AddReg dst: r5 src: r3
	205: AddImm dst: r5 imm: 1
	206: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	207: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	208: AndImm dst: r5 imm: 15
	209: LShImm dst: r5 imm: 2
	210: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	211: SubImm dst: r5 imm: 20
	212: AddReg dst: r4 src: r5
	213: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	214: MovReg dst: r3 src: r0
	215: AddReg dst: r3 src: r4
	216: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	217: Ja off: -1 <dsl_pm_ipv4_5_1_done>
dsl_pm_ipv4_5_1_done:
	218: MovReg dst: r0 src: r0
	219: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	220: MovReg dst: r5 src: r3
	221: AddImm dst: r5 imm: 9
	222: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	223: MovReg dst: r3 src: r0
	224: AddReg dst: r3 src: r5
	225: AddImm dst: r3 imm: 1
	226: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	227: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	228: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	229: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	230: MovImm dst: r3 imm: 0
	231: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	232: MovReg dst: r3 src: r0
	233: AddReg dst: r3 src: r4
	234: AddImm dst: r3 imm: 20
	235: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	236: AddImm dst: r4 imm: 20
	237: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	238: MovReg dst: r3 src: r4
	239: SubImm dst: r3 imm: 8
	240: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	241: MovReg dst: r5 src: r0
	242: AddReg dst: r5 src: r3
	243: AddImm dst: r5 imm: 1
	244: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	245: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	246: AndImm dst: r5 imm: 240
	247: RShImm dst: r5 imm: 4
	248: LShImm dst: r5 imm: 2
	249: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	250: SubImm dst: r5 imm: 20
	251: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	252: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	253: MovReg dst: r5 src: r4
	254: SubImm dst: r5 imm: 8
	255: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	256: MovReg dst: r3 src: r0
	257: AddReg dst: r3 src: r5
	258: AddImm dst: r3 imm: 1
	259: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	260: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	261: RShImm dst: r3 imm: 4
	262: AndImm dst: r3 imm: 15
	263: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_6_0_case_1_skip>
	264: Ja off: -1 <dsl_pm_tcp_6_0_done>
dsl_pm_tcp_6_0_case_1_skip:
	265: MovReg dst: r3 src: r3
	266: Ja off: -1 <dsl_pm_tcp_6_0_parse_options>
dsl_pm_tcp_6_0_parse_options:
	267: MovReg dst: r3 src: r3
	268: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	269: MovReg dst: r3 src: r4
	270: SubImm dst: r3 imm: 8
	271: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	272: MovReg dst: r5 src: r0
	273: AddReg dst: r5 src: r3
	274: AddImm dst: r5 imm: 1
	275: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	276: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	277: AndImm dst: r5 imm: 240
	278: RShImm dst: r5 imm: 4
	279: LShImm dst: r5 imm: 2
	280: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	281: SubImm dst: r5 imm: 20
	282: AddReg dst: r4 src: r5
	283: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	284: MovReg dst: r3 src: r0
	285: AddReg dst: r3 src: r4
	286: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	287: Ja off: -1 <dsl_pm_tcp_6_0_done>
dsl_pm_tcp_6_0_done:
	288: MovReg dst: r0 src: r0
	289: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	290: AddImm dst: r3 imm: 16
	291: JGTImm dst: r3 off: -1 imm: 508 <dsl_reject>
	292: AddReg dst: r3 src: r0
	293: AddImm dst: r3 imm: 4
	294: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	295: LdXMemW dst: r3 src: r3 off: -4 imm: 0
	296: LdImmDW dst: r5 imm: 16777226
	298: JNEReg dst: r3 off: -1 src: r5 <dsl_reject>
	299: MovImm dst: r2 imm: 1
	300: Ja off: -1 <filter_result>
dsl_reject:
	301: MovImm dst: r2 imm: 0
== Callbacks
== Funcs
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
