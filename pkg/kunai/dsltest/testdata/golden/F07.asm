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
	187: LdXMemDW dst: r1 src: rfp off: -200 imm: 0
	188: LdXMemDW dst: r3 src: rfp off: -192 imm: 0
	189: MovReg dst: r2 src: r1
	190: AddImm dst: r2 imm: 8
	191: JGTReg dst: r2 off: -1 src: r3 <dsl_pm_gtp_3_0_parse_ext_cb_hide_short>
	192: LdXMemDW dst: r1 src: r1 off: 0 imm: 0
	193: Ja off: -1 <dsl_pm_gtp_3_0_parse_ext_cb_hide>
dsl_pm_gtp_3_0_parse_ext_cb_hide_short:
	194: MovImm dst: r3 imm: 0
	195: StXAtomicAddDW dst: rfp src: r3 off: -208
	196: LdXMemDW dst: r1 src: rfp off: -208 imm: 0
dsl_pm_gtp_3_0_parse_ext_cb_hide:
	197: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	198: XorReg dst: r3 src: r1
	199: XorReg dst: r3 src: r1
	200: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	201: MovImm dst: r1 imm: 8
	202: LdImmDW dst: r2 imm: -1 <dsl_pm_gtp_3_0_parse_ext_cb>
	204: MovReg dst: r3 src: rfp
	205: AddImm dst: r3 imm: -208
	206: MovImm dst: r4 imm: 0
	207: Call FnLoop
	208: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	209: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	210: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	211: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	212: Ja off: -1 <dsl_pm_gtp_3_0_done>
dsl_pm_gtp_3_0_done:
	213: MovReg dst: r0 src: r0
	214: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	215: StXMemDW dst: rfp src: r4 off: -232 imm: 0
	216: MovImm dst: r3 imm: 0
	217: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	218: MovReg dst: r3 src: r0
	219: AddReg dst: r3 src: r4
	220: AddImm dst: r3 imm: 20
	221: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	222: AddImm dst: r4 imm: 20
	223: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	224: MovReg dst: r3 src: r4
	225: SubImm dst: r3 imm: 20
	226: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	227: MovReg dst: r5 src: r0
	228: AddReg dst: r5 src: r3
	229: AddImm dst: r5 imm: 1
	230: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	231: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	232: AndImm dst: r5 imm: 15
	233: LShImm dst: r5 imm: 2
	234: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	235: SubImm dst: r5 imm: 20
	236: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	237: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	238: MovReg dst: r5 src: r4
	239: SubImm dst: r5 imm: 20
	240: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	241: MovReg dst: r3 src: r0
	242: AddReg dst: r3 src: r5
	243: AddImm dst: r3 imm: 1
	244: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	245: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	246: RShImm dst: r3 imm: 4
	247: AndImm dst: r3 imm: 15
	248: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_4_1_case_1_skip>
	249: Ja off: -1 <dsl_pm_ipv4_4_1_walk>
dsl_pm_ipv4_4_1_case_1_skip:
	250: MovReg dst: r3 src: r3
	251: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_4_1_walk:
	252: MovReg dst: r3 src: r3
	253: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	254: MovReg dst: r3 src: r4
	255: SubImm dst: r3 imm: 20
	256: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	257: MovReg dst: r5 src: r0
	258: AddReg dst: r5 src: r3
	259: AddImm dst: r5 imm: 1
	260: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	261: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	262: AndImm dst: r5 imm: 15
	263: LShImm dst: r5 imm: 2
	264: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	265: SubImm dst: r5 imm: 20
	266: AddReg dst: r4 src: r5
	267: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	268: MovReg dst: r3 src: r0
	269: AddReg dst: r3 src: r4
	270: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	271: Ja off: -1 <dsl_pm_ipv4_4_1_done>
dsl_pm_ipv4_4_1_done:
	272: MovReg dst: r0 src: r0
	273: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	274: MovReg dst: r5 src: r3
	275: AddImm dst: r5 imm: 9
	276: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	277: MovReg dst: r3 src: r0
	278: AddReg dst: r3 src: r5
	279: AddImm dst: r3 imm: 1
	280: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	281: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	282: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	283: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	284: MovImm dst: r3 imm: 0
	285: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	286: MovReg dst: r3 src: r0
	287: AddReg dst: r3 src: r4
	288: AddImm dst: r3 imm: 20
	289: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	290: AddImm dst: r4 imm: 20
	291: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	292: MovReg dst: r3 src: r4
	293: SubImm dst: r3 imm: 8
	294: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	295: MovReg dst: r5 src: r0
	296: AddReg dst: r5 src: r3
	297: AddImm dst: r5 imm: 1
	298: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	299: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	300: AndImm dst: r5 imm: 240
	301: RShImm dst: r5 imm: 4
	302: LShImm dst: r5 imm: 2
	303: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	304: SubImm dst: r5 imm: 20
	305: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	306: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	307: MovReg dst: r5 src: r4
	308: SubImm dst: r5 imm: 8
	309: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	310: MovReg dst: r3 src: r0
	311: AddReg dst: r3 src: r5
	312: AddImm dst: r3 imm: 1
	313: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	314: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	315: RShImm dst: r3 imm: 4
	316: AndImm dst: r3 imm: 15
	317: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_5_0_case_1_skip>
	318: Ja off: -1 <dsl_pm_tcp_5_0_done>
dsl_pm_tcp_5_0_case_1_skip:
	319: MovReg dst: r3 src: r3
	320: Ja off: -1 <dsl_pm_tcp_5_0_parse_options>
dsl_pm_tcp_5_0_parse_options:
	321: MovReg dst: r3 src: r3
	322: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	323: MovReg dst: r3 src: r4
	324: SubImm dst: r3 imm: 8
	325: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	326: MovReg dst: r5 src: r0
	327: AddReg dst: r5 src: r3
	328: AddImm dst: r5 imm: 1
	329: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	330: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	331: AndImm dst: r5 imm: 240
	332: RShImm dst: r5 imm: 4
	333: LShImm dst: r5 imm: 2
	334: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	335: SubImm dst: r5 imm: 20
	336: AddReg dst: r4 src: r5
	337: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	338: MovReg dst: r3 src: r0
	339: AddReg dst: r3 src: r4
	340: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	341: Ja off: -1 <dsl_pm_tcp_5_0_done>
dsl_pm_tcp_5_0_done:
	342: MovReg dst: r0 src: r0
	343: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	344: AddImm dst: r3 imm: 16
	345: JGTImm dst: r3 off: -1 imm: 508 <dsl_reject>
	346: AddReg dst: r3 src: r0
	347: AddImm dst: r3 imm: 4
	348: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	349: LdXMemW dst: r3 src: r3 off: -4 imm: 0
	350: LdImmDW dst: r5 imm: 16777226
	352: JNEReg dst: r3 off: -1 src: r5 <dsl_reject>
	353: MovImm dst: r2 imm: 1
	354: Ja off: -1 <filter_result>
dsl_reject:
	355: MovImm dst: r2 imm: 0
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
354: dsl_pm_gtp_3_0_parse_ext_cb
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
