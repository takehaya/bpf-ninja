# host: tc_entry
# expr: eth/ipv6/srv6/tcp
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
	  9: JNEImm dst: r3 off: -1 imm: 56710 <dsl_reject>
	 10: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 11: MovReg dst: r3 src: r4
	 12: AddImm dst: r3 imm: 6
	 13: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 14: AddReg dst: r3 src: r0
	 15: AddImm dst: r3 imm: 1
	 16: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 17: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 18: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 19: MovReg dst: r3 src: r0
	 20: AddReg dst: r3 src: r4
	 21: AddImm dst: r3 imm: 40
	 22: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 23: AddImm dst: r4 imm: 40
	 24: MovReg dst: r3 src: r0
	 25: AddReg dst: r3 src: r4
	 26: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 27: RShImm dst: r3 imm: 4
	 28: AndImm dst: r3 imm: 15
	 29: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_1_skip>
	 30: MovReg dst: r3 src: r0
	 31: AddReg dst: r3 src: r4
	 32: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	 33: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_ipv6_1_0_case_1_skip>
	 34: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_1_skip:
	 35: MovReg dst: r3 src: r3
	 36: MovReg dst: r3 src: r0
	 37: AddReg dst: r3 src: r4
	 38: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 39: RShImm dst: r3 imm: 4
	 40: AndImm dst: r3 imm: 15
	 41: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_2_skip>
	 42: MovReg dst: r3 src: r0
	 43: AddReg dst: r3 src: r4
	 44: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	 45: JNEImm dst: r3 off: -1 imm: 44 <dsl_pm_ipv6_1_0_case_2_skip>
	 46: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_2_skip:
	 47: MovReg dst: r3 src: r3
	 48: MovReg dst: r3 src: r0
	 49: AddReg dst: r3 src: r4
	 50: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 51: RShImm dst: r3 imm: 4
	 52: AndImm dst: r3 imm: 15
	 53: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_3_skip>
	 54: MovReg dst: r3 src: r0
	 55: AddReg dst: r3 src: r4
	 56: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	 57: JNEImm dst: r3 off: -1 imm: 60 <dsl_pm_ipv6_1_0_case_3_skip>
	 58: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_3_skip:
	 59: MovReg dst: r3 src: r3
	 60: MovReg dst: r3 src: r0
	 61: AddReg dst: r3 src: r4
	 62: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 63: RShImm dst: r3 imm: 4
	 64: AndImm dst: r3 imm: 15
	 65: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_4_skip>
	 66: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_case_4_skip:
	 67: MovReg dst: r3 src: r3
	 68: Ja off: -1 <dsl_reject>
dsl_pm_ipv6_1_0_parse_ext:
	 69: MovReg dst: r3 src: r3
	 70: MovReg dst: r3 src: r0
	 71: AddReg dst: r3 src: r4
	 72: AddImm dst: r3 imm: 8
	 73: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 74: AddImm dst: r4 imm: 8
	 75: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	 76: MovReg dst: r5 src: r4
	 77: SubImm dst: r5 imm: 8
	 78: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 79: MovReg dst: r3 src: r0
	 80: AddReg dst: r3 src: r5
	 81: AddImm dst: r3 imm: 1
	 82: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 83: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 84: StXMemDW dst: rfp src: r3 off: -56 imm: 0
	 85: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	 86: MovReg dst: r5 src: r4
	 87: SubImm dst: r5 imm: 8
	 88: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 89: MovReg dst: r3 src: r0
	 90: AddReg dst: r3 src: r5
	 91: AddImm dst: r3 imm: 1
	 92: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 93: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 94: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 95: JLTImm dst: r4 off: -1 imm: 7 <dsl_reject>
	 96: MovReg dst: r3 src: r4
	 97: SubImm dst: r3 imm: 7
	 98: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 99: MovReg dst: r5 src: r0
	100: AddReg dst: r5 src: r3
	101: AddImm dst: r5 imm: 1
	102: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	103: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	104: AndImm dst: r5 imm: 255
	105: LShImm dst: r5 imm: 3
	106: AddReg dst: r4 src: r5
	107: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	108: MovReg dst: r3 src: r0
	109: AddReg dst: r3 src: r4
	110: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	111: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	112: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_ipv6_1_0_vcase_5_skip>
	113: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_5_skip:
	114: MovReg dst: r3 src: r3
	115: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	116: JNEImm dst: r3 off: -1 imm: 44 <dsl_pm_ipv6_1_0_vcase_6_skip>
	117: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_6_skip:
	118: MovReg dst: r3 src: r3
	119: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	120: JNEImm dst: r3 off: -1 imm: 60 <dsl_pm_ipv6_1_0_vcase_7_skip>
	121: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_7_skip:
	122: MovReg dst: r3 src: r3
	123: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_parse_ext_loop:
	124: MovReg dst: r3 src: r3
	125: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	126: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	127: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	128: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	129: NegImm dst: r3 imm: 0
	130: NegImm dst: r3 imm: 0
	131: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	132: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	133: NegImm dst: r3 imm: 0
	134: NegImm dst: r3 imm: 0
	135: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	136: MovImm dst: r1 imm: 4
	137: LdImmDW dst: r2 imm: -1 <dsl_pm_ipv6_1_0_parse_ext_cb>
	139: MovReg dst: r3 src: rfp
	140: AddImm dst: r3 imm: -208
	141: MovImm dst: r4 imm: 0
	142: Call FnLoop
	143: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	144: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	145: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	146: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	147: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_done:
	148: MovReg dst: r0 src: r0
	149: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	150: JNEImm dst: r3 off: -1 imm: 43 <dsl_reject>
	151: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	152: MovImm dst: r3 imm: 0
	153: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	154: MovReg dst: r3 src: r0
	155: AddReg dst: r3 src: r4
	156: AddImm dst: r3 imm: 8
	157: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	158: AddImm dst: r4 imm: 8
	159: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	160: MovReg dst: r3 src: r4
	161: SubImm dst: r3 imm: 4
	162: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	163: MovReg dst: r5 src: r0
	164: AddReg dst: r5 src: r3
	165: AddImm dst: r5 imm: 1
	166: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	167: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	168: AndImm dst: r5 imm: 255
	169: AddImm dst: r5 imm: 1
	170: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	171: JLTImm dst: r4 off: -1 imm: 6 <dsl_reject>
	172: MovReg dst: r5 src: r4
	173: SubImm dst: r5 imm: 6
	174: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	175: MovReg dst: r3 src: r0
	176: AddReg dst: r3 src: r5
	177: AddImm dst: r3 imm: 1
	178: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	179: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	180: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_srv6_2_0_case_1_skip>
	181: Ja off: -1 <dsl_pm_srv6_2_0_walk>
dsl_pm_srv6_2_0_case_1_skip:
	182: MovReg dst: r3 src: r3
	183: Ja off: -1 <dsl_reject>
dsl_pm_srv6_2_0_walk:
	184: MovReg dst: r3 src: r3
	185: Ja off: -1 <dsl_pm_srv6_2_0_done>
dsl_pm_srv6_2_0_done:
	186: MovReg dst: r0 src: r0
	187: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	188: MovReg dst: r5 src: r3
	189: AddImm dst: r5 imm: 4
	190: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	191: MovReg dst: r2 src: r0
	192: AddReg dst: r2 src: r5
	193: AddImm dst: r2 imm: 1
	194: JGTReg dst: r2 off: -1 src: r1 <dsl_reject>
	195: LdXMemB dst: r2 src: r2 off: -1 imm: 0
	196: LShImm dst: r2 imm: 4
	197: AddImm dst: r2 imm: 16
	198: MovReg dst: r4 src: r3
	199: AddImm dst: r4 imm: 8
	200: AddReg dst: r4 src: r2
	201: MovReg dst: r5 src: r0
	202: AddReg dst: r5 src: r4
	203: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	204: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	205: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	206: MovReg dst: r5 src: r3
	207: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	208: MovReg dst: r3 src: r0
	209: AddReg dst: r3 src: r5
	210: AddImm dst: r3 imm: 1
	211: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	212: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	213: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	214: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	215: MovImm dst: r3 imm: 0
	216: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	217: MovReg dst: r3 src: r0
	218: AddReg dst: r3 src: r4
	219: AddImm dst: r3 imm: 20
	220: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	221: AddImm dst: r4 imm: 20
	222: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	223: MovReg dst: r3 src: r4
	224: SubImm dst: r3 imm: 8
	225: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	226: MovReg dst: r5 src: r0
	227: AddReg dst: r5 src: r3
	228: AddImm dst: r5 imm: 1
	229: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	230: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	231: AndImm dst: r5 imm: 240
	232: RShImm dst: r5 imm: 4
	233: LShImm dst: r5 imm: 2
	234: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	235: SubImm dst: r5 imm: 20
	236: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	237: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	238: MovReg dst: r5 src: r4
	239: SubImm dst: r5 imm: 8
	240: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	241: MovReg dst: r3 src: r0
	242: AddReg dst: r3 src: r5
	243: AddImm dst: r3 imm: 1
	244: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	245: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	246: RShImm dst: r3 imm: 4
	247: AndImm dst: r3 imm: 15
	248: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_3_0_case_1_skip>
	249: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_case_1_skip:
	250: MovReg dst: r3 src: r3
	251: Ja off: -1 <dsl_pm_tcp_3_0_parse_options>
dsl_pm_tcp_3_0_parse_options:
	252: MovReg dst: r3 src: r3
	253: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	254: MovReg dst: r3 src: r4
	255: SubImm dst: r3 imm: 8
	256: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	257: MovReg dst: r5 src: r0
	258: AddReg dst: r5 src: r3
	259: AddImm dst: r5 imm: 1
	260: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	261: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	262: AndImm dst: r5 imm: 240
	263: RShImm dst: r5 imm: 4
	264: LShImm dst: r5 imm: 2
	265: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	266: SubImm dst: r5 imm: 20
	267: AddReg dst: r4 src: r5
	268: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	269: MovReg dst: r3 src: r0
	270: AddReg dst: r3 src: r4
	271: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	272: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_done:
	273: MovReg dst: r0 src: r0
	274: MovImm dst: r2 imm: 1
	275: Ja off: -1 <filter_result>
dsl_reject:
	276: MovImm dst: r2 imm: 0
== Callbacks
dsl_pm_ipv6_1_0_parse_ext_cb:
	  0: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	  1: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	  2: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	  3: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	  4: MovReg dst: r0 src: r4
	  5: AddReg dst: r0 src: r3
	  6: AddImm dst: r0 imm: 8
	  7: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	  8: AddImm dst: r3 imm: 8
	  9: MovReg dst: r0 src: r3
	 10: AndImm dst: r0 imm: 1023
	 11: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 12: JLTImm dst: r3 off: -1 imm: 8 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 13: MovReg dst: r1 src: r3
	 14: SubImm dst: r1 imm: 8
	 15: JGTImm dst: r1 off: -1 imm: 511 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 16: MovReg dst: r0 src: r4
	 17: AddReg dst: r0 src: r1
	 18: AddImm dst: r0 imm: 1
	 19: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 20: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	 21: StXMemDW dst: rfp src: r0 off: -56 imm: 0
	 22: JLTImm dst: r3 off: -1 imm: 8 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 23: MovReg dst: r1 src: r3
	 24: SubImm dst: r1 imm: 8
	 25: JGTImm dst: r1 off: -1 imm: 511 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 26: MovReg dst: r0 src: r4
	 27: AddReg dst: r0 src: r1
	 28: AddImm dst: r0 imm: 1
	 29: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 30: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	 31: StXMemDW dst: r2 src: r0 off: -24 imm: 0
	 32: JLTImm dst: r3 off: -1 imm: 7 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 33: MovReg dst: r0 src: r3
	 34: SubImm dst: r0 imm: 7
	 35: JGTImm dst: r0 off: -1 imm: 511 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 36: MovReg dst: r1 src: r4
	 37: AddReg dst: r1 src: r0
	 38: AddImm dst: r1 imm: 1
	 39: JGTReg dst: r1 off: -1 src: r5 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 40: LdXMemB dst: r1 src: r1 off: -1 imm: 0
	 41: AndImm dst: r1 imm: 255
	 42: LShImm dst: r1 imm: 3
	 43: AddReg dst: r3 src: r1
	 44: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 45: MovReg dst: r0 src: r4
	 46: AddReg dst: r0 src: r3
	 47: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv6_1_0_parse_ext_cb_reject>
	 48: MovReg dst: r0 src: r3
	 49: AndImm dst: r0 imm: 1023
	 50: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 51: LdXMemDW dst: r0 src: rfp off: -56 imm: 0
	 52: JNEImm dst: r0 off: -1 imm: 0 <dsl_pm_ipv6_1_0_vcb_case_8_skip>
	 53: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_cb_continue>
dsl_pm_ipv6_1_0_vcb_case_8_skip:
	 54: MovReg dst: r3 src: r3
	 55: LdXMemDW dst: r0 src: rfp off: -56 imm: 0
	 56: JNEImm dst: r0 off: -1 imm: 44 <dsl_pm_ipv6_1_0_vcb_case_9_skip>
	 57: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_cb_continue>
dsl_pm_ipv6_1_0_vcb_case_9_skip:
	 58: MovReg dst: r3 src: r3
	 59: LdXMemDW dst: r0 src: rfp off: -56 imm: 0
	 60: JNEImm dst: r0 off: -1 imm: 60 <dsl_pm_ipv6_1_0_vcb_case_10_skip>
	 61: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_cb_continue>
dsl_pm_ipv6_1_0_vcb_case_10_skip:
	 62: MovReg dst: r3 src: r3
	 63: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_cb_break>
dsl_pm_ipv6_1_0_parse_ext_cb_continue:
	 64: MovImm dst: r0 imm: 0
	 65: Exit
dsl_pm_ipv6_1_0_parse_ext_cb_reject:
	 66: MovImm dst: r0 imm: -1
	 67: StXMemDW dst: r2 src: r0 off: 0 imm: 0
dsl_pm_ipv6_1_0_parse_ext_cb_break:
	 68: MovImm dst: r0 imm: 1
	 69: Exit
== Funcs
276: dsl_pm_ipv6_1_0_parse_ext_cb
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame false
== Extractions
== Warnings
