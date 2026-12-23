# host: xdp_entry
# expr: eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where inner.dst == 10.0.0.1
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
	 80: JNEImm dst: r3 off: -1 imm: 26632 <dsl_reject>
	 81: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 82: MovReg dst: r3 src: r0
	 83: AddReg dst: r3 src: r4
	 84: AddImm dst: r3 imm: 8
	 85: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 86: AddImm dst: r4 imm: 8
	 87: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	 88: MovReg dst: r5 src: r4
	 89: SubImm dst: r5 imm: 8
	 90: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 91: MovReg dst: r3 src: r0
	 92: AddReg dst: r3 src: r5
	 93: AddImm dst: r3 imm: 1
	 94: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 95: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 96: RShImm dst: r3 imm: 2
	 97: AndImm dst: r3 imm: 1
	 98: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_gtp_3_0_case_1_skip>
	 99: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	100: MovReg dst: r5 src: r4
	101: SubImm dst: r5 imm: 8
	102: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	103: MovReg dst: r3 src: r0
	104: AddReg dst: r3 src: r5
	105: AddImm dst: r3 imm: 1
	106: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	107: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	108: RShImm dst: r3 imm: 1
	109: AndImm dst: r3 imm: 1
	110: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_gtp_3_0_case_1_skip>
	111: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	112: MovReg dst: r5 src: r4
	113: SubImm dst: r5 imm: 8
	114: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	115: MovReg dst: r3 src: r0
	116: AddReg dst: r3 src: r5
	117: AddImm dst: r3 imm: 1
	118: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	119: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	120: AndImm dst: r3 imm: 1
	121: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_gtp_3_0_case_1_skip>
	122: Ja off: -1 <dsl_pm_gtp_3_0_done>
dsl_pm_gtp_3_0_case_1_skip:
	123: MovReg dst: r3 src: r3
	124: Ja off: -1 <dsl_pm_gtp_3_0_parse_opt>
dsl_pm_gtp_3_0_parse_opt:
	125: MovReg dst: r3 src: r3
	126: MovReg dst: r3 src: r0
	127: AddReg dst: r3 src: r4
	128: AddImm dst: r3 imm: 4
	129: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	130: AddImm dst: r4 imm: 4
	131: JLTImm dst: r4 off: -1 imm: 1 <dsl_reject>
	132: MovReg dst: r5 src: r4
	133: SubImm dst: r5 imm: 1
	134: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	135: MovReg dst: r3 src: r0
	136: AddReg dst: r3 src: r5
	137: AddImm dst: r3 imm: 1
	138: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	139: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	140: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_gtp_3_0_case_2_skip>
	141: Ja off: -1 <dsl_pm_gtp_3_0_done>
dsl_pm_gtp_3_0_case_2_skip:
	142: MovReg dst: r3 src: r3
	143: Ja off: -1 <dsl_pm_gtp_3_0_parse_ext>
dsl_pm_gtp_3_0_parse_ext:
	144: MovReg dst: r3 src: r3
	145: MovReg dst: r3 src: r0
	146: AddReg dst: r3 src: r4
	147: AddImm dst: r3 imm: 4
	148: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	149: AddImm dst: r4 imm: 4
	150: JLTImm dst: r4 off: -1 imm: 1 <dsl_reject>
	151: MovReg dst: r5 src: r4
	152: SubImm dst: r5 imm: 1
	153: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	154: MovReg dst: r3 src: r0
	155: AddReg dst: r3 src: r5
	156: AddImm dst: r3 imm: 1
	157: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	158: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	159: StXMemDW dst: rfp src: r3 off: -56 imm: 0
	160: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	161: MovReg dst: r3 src: r4
	162: SubImm dst: r3 imm: 4
	163: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	164: MovReg dst: r5 src: r0
	165: AddReg dst: r5 src: r3
	166: AddImm dst: r5 imm: 1
	167: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	168: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	169: AndImm dst: r5 imm: 255
	170: LShImm dst: r5 imm: 2
	171: JLTImm dst: r5 off: -1 imm: 4 <dsl_reject>
	172: SubImm dst: r5 imm: 4
	173: AddReg dst: r4 src: r5
	174: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	175: MovReg dst: r3 src: r0
	176: AddReg dst: r3 src: r4
	177: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	178: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	179: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_gtp_3_0_vcase_4_skip>
	180: Ja off: -1 <dsl_pm_gtp_3_0_done>
dsl_pm_gtp_3_0_vcase_4_skip:
	181: MovReg dst: r3 src: r3
	182: Ja off: -1 <dsl_pm_gtp_3_0_parse_ext_loop>
dsl_pm_gtp_3_0_parse_ext_loop:
	183: MovReg dst: r3 src: r3
	184: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	185: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	186: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	187: MovImm dst: r1 imm: 8
	188: LdImmDW dst: r2 imm: -1 <dsl_pm_gtp_3_0_parse_ext_cb>
	190: MovReg dst: r3 src: rfp
	191: AddImm dst: r3 imm: -208
	192: MovImm dst: r4 imm: 0
	193: Call FnLoop
	194: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	195: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	196: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	197: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	198: Ja off: -1 <dsl_pm_gtp_3_0_done>
dsl_pm_gtp_3_0_done:
	199: MovReg dst: r0 src: r0
	200: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	201: StXMemDW dst: rfp src: r4 off: -232 imm: 0
	202: MovImm dst: r3 imm: 0
	203: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	204: MovReg dst: r3 src: r0
	205: AddReg dst: r3 src: r4
	206: AddImm dst: r3 imm: 20
	207: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	208: AddImm dst: r4 imm: 20
	209: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	210: MovReg dst: r3 src: r4
	211: SubImm dst: r3 imm: 20
	212: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	213: MovReg dst: r5 src: r0
	214: AddReg dst: r5 src: r3
	215: AddImm dst: r5 imm: 1
	216: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	217: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	218: AndImm dst: r5 imm: 15
	219: LShImm dst: r5 imm: 2
	220: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	221: SubImm dst: r5 imm: 20
	222: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	223: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	224: MovReg dst: r5 src: r4
	225: SubImm dst: r5 imm: 20
	226: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	227: MovReg dst: r3 src: r0
	228: AddReg dst: r3 src: r5
	229: AddImm dst: r3 imm: 1
	230: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	231: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	232: RShImm dst: r3 imm: 4
	233: AndImm dst: r3 imm: 15
	234: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_4_1_case_1_skip>
	235: Ja off: -1 <dsl_pm_ipv4_4_1_walk>
dsl_pm_ipv4_4_1_case_1_skip:
	236: MovReg dst: r3 src: r3
	237: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_4_1_walk:
	238: MovReg dst: r3 src: r3
	239: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	240: MovReg dst: r3 src: r4
	241: SubImm dst: r3 imm: 20
	242: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	243: MovReg dst: r5 src: r0
	244: AddReg dst: r5 src: r3
	245: AddImm dst: r5 imm: 1
	246: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	247: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	248: AndImm dst: r5 imm: 15
	249: LShImm dst: r5 imm: 2
	250: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	251: SubImm dst: r5 imm: 20
	252: AddReg dst: r4 src: r5
	253: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	254: MovReg dst: r3 src: r0
	255: AddReg dst: r3 src: r4
	256: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	257: Ja off: -1 <dsl_pm_ipv4_4_1_done>
dsl_pm_ipv4_4_1_done:
	258: MovReg dst: r0 src: r0
	259: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	260: MovReg dst: r5 src: r3
	261: AddImm dst: r5 imm: 9
	262: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	263: MovReg dst: r3 src: r0
	264: AddReg dst: r3 src: r5
	265: AddImm dst: r3 imm: 1
	266: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	267: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	268: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	269: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	270: MovImm dst: r3 imm: 0
	271: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	272: MovReg dst: r3 src: r0
	273: AddReg dst: r3 src: r4
	274: AddImm dst: r3 imm: 20
	275: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	276: AddImm dst: r4 imm: 20
	277: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	278: MovReg dst: r3 src: r4
	279: SubImm dst: r3 imm: 8
	280: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	281: MovReg dst: r5 src: r0
	282: AddReg dst: r5 src: r3
	283: AddImm dst: r5 imm: 1
	284: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	285: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	286: AndImm dst: r5 imm: 240
	287: RShImm dst: r5 imm: 4
	288: LShImm dst: r5 imm: 2
	289: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	290: SubImm dst: r5 imm: 20
	291: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	292: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	293: MovReg dst: r5 src: r4
	294: SubImm dst: r5 imm: 8
	295: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	296: MovReg dst: r3 src: r0
	297: AddReg dst: r3 src: r5
	298: AddImm dst: r3 imm: 1
	299: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	300: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	301: RShImm dst: r3 imm: 4
	302: AndImm dst: r3 imm: 15
	303: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_5_0_case_1_skip>
	304: Ja off: -1 <dsl_pm_tcp_5_0_done>
dsl_pm_tcp_5_0_case_1_skip:
	305: MovReg dst: r3 src: r3
	306: Ja off: -1 <dsl_pm_tcp_5_0_parse_options>
dsl_pm_tcp_5_0_parse_options:
	307: MovReg dst: r3 src: r3
	308: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	309: MovReg dst: r3 src: r4
	310: SubImm dst: r3 imm: 8
	311: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	312: MovReg dst: r5 src: r0
	313: AddReg dst: r5 src: r3
	314: AddImm dst: r5 imm: 1
	315: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	316: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	317: AndImm dst: r5 imm: 240
	318: RShImm dst: r5 imm: 4
	319: LShImm dst: r5 imm: 2
	320: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	321: SubImm dst: r5 imm: 20
	322: AddReg dst: r4 src: r5
	323: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	324: MovReg dst: r3 src: r0
	325: AddReg dst: r3 src: r4
	326: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	327: Ja off: -1 <dsl_pm_tcp_5_0_done>
dsl_pm_tcp_5_0_done:
	328: MovReg dst: r0 src: r0
	329: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	330: AddImm dst: r3 imm: 16
	331: JGTImm dst: r3 off: -1 imm: 508 <dsl_reject>
	332: AddReg dst: r3 src: r0
	333: AddImm dst: r3 imm: 4
	334: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	335: LdXMemW dst: r3 src: r3 off: -4 imm: 0
	336: LdImmDW dst: r5 imm: 16777226
	338: JNEReg dst: r3 off: -1 src: r5 <dsl_reject>
	339: MovImm dst: r2 imm: 1
	340: Ja off: -1 <filter_result>
dsl_reject:
	341: MovImm dst: r2 imm: 0
== Callbacks
dsl_pm_gtp_3_0_parse_ext_cb:
	  0: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	  1: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	  2: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	  3: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	  4: MovReg dst: r0 src: r4
	  5: AddReg dst: r0 src: r3
	  6: AddImm dst: r0 imm: 4
	  7: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	  8: AddImm dst: r3 imm: 4
	  9: MovReg dst: r0 src: r3
	 10: AndImm dst: r0 imm: 1023
	 11: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 12: JLTImm dst: r3 off: -1 imm: 1 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 13: MovReg dst: r1 src: r3
	 14: SubImm dst: r1 imm: 1
	 15: JGTImm dst: r1 off: -1 imm: 511 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 16: MovReg dst: r0 src: r4
	 17: AddReg dst: r0 src: r1
	 18: AddImm dst: r0 imm: 1
	 19: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 20: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	 21: StXMemDW dst: rfp src: r0 off: -56 imm: 0
	 22: JLTImm dst: r3 off: -1 imm: 4 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 23: MovReg dst: r0 src: r3
	 24: SubImm dst: r0 imm: 4
	 25: JGTImm dst: r0 off: -1 imm: 511 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 26: MovReg dst: r1 src: r4
	 27: AddReg dst: r1 src: r0
	 28: AddImm dst: r1 imm: 1
	 29: JGTReg dst: r1 off: -1 src: r5 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 30: LdXMemB dst: r1 src: r1 off: -1 imm: 0
	 31: AndImm dst: r1 imm: 255
	 32: LShImm dst: r1 imm: 2
	 33: JLTImm dst: r1 off: -1 imm: 4 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 34: SubImm dst: r1 imm: 4
	 35: AddReg dst: r3 src: r1
	 36: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 37: MovReg dst: r0 src: r4
	 38: AddReg dst: r0 src: r3
	 39: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_gtp_3_0_parse_ext_cb_reject>
	 40: MovReg dst: r0 src: r3
	 41: AndImm dst: r0 imm: 1023
	 42: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 43: LdXMemDW dst: r0 src: rfp off: -56 imm: 0
	 44: JNEImm dst: r0 off: -1 imm: 0 <dsl_pm_gtp_3_0_vcb_case_6_skip>
	 45: Ja off: -1 <dsl_pm_gtp_3_0_parse_ext_cb_break>
dsl_pm_gtp_3_0_vcb_case_6_skip:
	 46: MovReg dst: r3 src: r3
	 47: Ja off: -1 <dsl_pm_gtp_3_0_parse_ext_cb_continue>
dsl_pm_gtp_3_0_parse_ext_cb_continue:
	 48: MovImm dst: r0 imm: 0
	 49: Exit
dsl_pm_gtp_3_0_parse_ext_cb_reject:
	 50: MovImm dst: r0 imm: -1
	 51: StXMemDW dst: r2 src: r0 off: 0 imm: 0
dsl_pm_gtp_3_0_parse_ext_cb_break:
	 52: MovImm dst: r0 imm: 1
	 53: Exit
== Funcs
340: dsl_pm_gtp_3_0_parse_ext_cb
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
