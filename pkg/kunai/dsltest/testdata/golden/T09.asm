# host: tc_entry
# expr: eth/(ipv4|ipv6)/tcp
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
	  9: JNEImm dst: r3 off: -1 imm: 8 <dsl_alt_1_1>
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
	 62: MovImm dst: r3 imm: 0
	 63: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 64: Ja off: -1 <dsl_alt_end_1>
dsl_alt_1_1:
	 65: MovReg dst: r3 src: r0
	 66: AddReg dst: r3 src: r4
	 67: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	 68: JNEImm dst: r3 off: -1 imm: 56710 <dsl_reject>
	 69: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 70: MovReg dst: r3 src: r4
	 71: AddImm dst: r3 imm: 6
	 72: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 73: AddReg dst: r3 src: r0
	 74: AddImm dst: r3 imm: 1
	 75: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 76: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 77: StXMemDW dst: rfp src: r3 off: -240 imm: 0
	 78: MovReg dst: r3 src: r0
	 79: AddReg dst: r3 src: r4
	 80: AddImm dst: r3 imm: 40
	 81: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 82: AddImm dst: r4 imm: 40
	 83: MovReg dst: r3 src: r0
	 84: AddReg dst: r3 src: r4
	 85: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 86: RShImm dst: r3 imm: 4
	 87: AndImm dst: r3 imm: 15
	 88: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_1_skip>
	 89: MovReg dst: r3 src: r0
	 90: AddReg dst: r3 src: r4
	 91: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	 92: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_ipv6_1_0_case_1_skip>
	 93: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_1_skip:
	 94: MovReg dst: r3 src: r3
	 95: MovReg dst: r3 src: r0
	 96: AddReg dst: r3 src: r4
	 97: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	 98: RShImm dst: r3 imm: 4
	 99: AndImm dst: r3 imm: 15
	100: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_2_skip>
	101: MovReg dst: r3 src: r0
	102: AddReg dst: r3 src: r4
	103: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	104: JNEImm dst: r3 off: -1 imm: 44 <dsl_pm_ipv6_1_0_case_2_skip>
	105: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_2_skip:
	106: MovReg dst: r3 src: r3
	107: MovReg dst: r3 src: r0
	108: AddReg dst: r3 src: r4
	109: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	110: RShImm dst: r3 imm: 4
	111: AndImm dst: r3 imm: 15
	112: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_3_skip>
	113: MovReg dst: r3 src: r0
	114: AddReg dst: r3 src: r4
	115: LdXMemB dst: r3 src: r3 off: -34 imm: 0
	116: JNEImm dst: r3 off: -1 imm: 60 <dsl_pm_ipv6_1_0_case_3_skip>
	117: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext>
dsl_pm_ipv6_1_0_case_3_skip:
	118: MovReg dst: r3 src: r3
	119: MovReg dst: r3 src: r0
	120: AddReg dst: r3 src: r4
	121: LdXMemB dst: r3 src: r3 off: -40 imm: 0
	122: RShImm dst: r3 imm: 4
	123: AndImm dst: r3 imm: 15
	124: JNEImm dst: r3 off: -1 imm: 6 <dsl_pm_ipv6_1_0_case_4_skip>
	125: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_case_4_skip:
	126: MovReg dst: r3 src: r3
	127: Ja off: -1 <dsl_reject>
dsl_pm_ipv6_1_0_parse_ext:
	128: MovReg dst: r3 src: r3
	129: MovReg dst: r3 src: r0
	130: AddReg dst: r3 src: r4
	131: AddImm dst: r3 imm: 8
	132: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	133: AddImm dst: r4 imm: 8
	134: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	135: MovReg dst: r5 src: r4
	136: SubImm dst: r5 imm: 8
	137: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	138: MovReg dst: r3 src: r0
	139: AddReg dst: r3 src: r5
	140: AddImm dst: r3 imm: 1
	141: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	142: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	143: StXMemDW dst: rfp src: r3 off: -56 imm: 0
	144: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	145: MovReg dst: r5 src: r4
	146: SubImm dst: r5 imm: 8
	147: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	148: MovReg dst: r3 src: r0
	149: AddReg dst: r3 src: r5
	150: AddImm dst: r3 imm: 1
	151: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	152: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	153: StXMemDW dst: rfp src: r3 off: -240 imm: 0
	154: JLTImm dst: r4 off: -1 imm: 7 <dsl_reject>
	155: MovReg dst: r3 src: r4
	156: SubImm dst: r3 imm: 7
	157: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	158: MovReg dst: r5 src: r0
	159: AddReg dst: r5 src: r3
	160: AddImm dst: r5 imm: 1
	161: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	162: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	163: AndImm dst: r5 imm: 255
	164: LShImm dst: r5 imm: 3
	165: AddReg dst: r4 src: r5
	166: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	167: MovReg dst: r3 src: r0
	168: AddReg dst: r3 src: r4
	169: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	170: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	171: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_ipv6_1_0_vcase_5_skip>
	172: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_5_skip:
	173: MovReg dst: r3 src: r3
	174: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	175: JNEImm dst: r3 off: -1 imm: 44 <dsl_pm_ipv6_1_0_vcase_6_skip>
	176: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_6_skip:
	177: MovReg dst: r3 src: r3
	178: LdXMemDW dst: r3 src: rfp off: -56 imm: 0
	179: JNEImm dst: r3 off: -1 imm: 60 <dsl_pm_ipv6_1_0_vcase_7_skip>
	180: Ja off: -1 <dsl_pm_ipv6_1_0_parse_ext_loop>
dsl_pm_ipv6_1_0_vcase_7_skip:
	181: MovReg dst: r3 src: r3
	182: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_parse_ext_loop:
	183: MovReg dst: r3 src: r3
	184: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	185: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	186: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	187: MovImm dst: r1 imm: 4
	188: LdImmDW dst: r2 imm: -1 <dsl_pm_ipv6_1_0_parse_ext_cb>
	190: MovReg dst: r3 src: rfp
	191: AddImm dst: r3 imm: -208
	192: MovImm dst: r4 imm: 0
	193: Call FnLoop
	194: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	195: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	196: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	197: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	198: Ja off: -1 <dsl_pm_ipv6_1_0_done>
dsl_pm_ipv6_1_0_done:
	199: MovReg dst: r0 src: r0
	200: MovImm dst: r3 imm: 1
	201: StXMemDW dst: rfp src: r3 off: -232 imm: 0
dsl_alt_end_1:
	202: MovReg dst: r0 src: r0
	203: LdXMemDW dst: r5 src: rfp off: -232 imm: 0
	204: JNEImm dst: r5 off: -1 imm: 0 <dsl_altdisp_skip_1>
	205: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	206: AddReg dst: r3 src: r0
	207: LdXMemB dst: r3 src: r3 off: 9 imm: 0
	208: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	209: Ja off: -1 <dsl_altdisp_done_1>
dsl_altdisp_skip_1:
	210: MovReg dst: r0 src: r0
	211: LdXMemDW dst: r3 src: rfp off: -240 imm: 0
	212: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
dsl_altdisp_done_1:
	213: MovReg dst: r0 src: r0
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
	248: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_2_0_case_1_skip>
	249: Ja off: -1 <dsl_pm_tcp_2_0_done>
dsl_pm_tcp_2_0_case_1_skip:
	250: MovReg dst: r3 src: r3
	251: Ja off: -1 <dsl_pm_tcp_2_0_parse_options>
dsl_pm_tcp_2_0_parse_options:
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
	272: Ja off: -1 <dsl_pm_tcp_2_0_done>
dsl_pm_tcp_2_0_done:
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
	 31: StXMemDW dst: r2 src: r0 off: -32 imm: 0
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
