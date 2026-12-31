# host: xdp_entry
# expr: eth/ipv4/icmp where icmp.type == 8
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
	 62: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	 63: AddReg dst: r3 src: r0
	 64: LdXMemB dst: r3 src: r3 off: 9 imm: 0
	 65: JNEImm dst: r3 off: -1 imm: 1 <dsl_reject>
	 66: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 67: StXMemDW dst: rfp src: r4 off: -232 imm: 0
	 68: MovReg dst: r3 src: r0
	 69: AddReg dst: r3 src: r4
	 70: AddImm dst: r3 imm: 4
	 71: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 72: AddImm dst: r4 imm: 4
	 73: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	 74: MovReg dst: r5 src: r4
	 75: SubImm dst: r5 imm: 4
	 76: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 77: MovReg dst: r3 src: r0
	 78: AddReg dst: r3 src: r5
	 79: AddImm dst: r3 imm: 1
	 80: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 81: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 82: JNEImm dst: r3 off: -1 imm: 8 <dsl_pm_icmp_2_0_case_1_skip>
	 83: Ja off: -1 <dsl_pm_icmp_2_0_parse_echo_req>
dsl_pm_icmp_2_0_case_1_skip:
	 84: MovReg dst: r3 src: r3
	 85: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	 86: MovReg dst: r5 src: r4
	 87: SubImm dst: r5 imm: 4
	 88: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 89: MovReg dst: r3 src: r0
	 90: AddReg dst: r3 src: r5
	 91: AddImm dst: r3 imm: 1
	 92: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 93: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 94: JNEImm dst: r3 off: -1 imm: 0 <dsl_pm_icmp_2_0_case_2_skip>
	 95: Ja off: -1 <dsl_pm_icmp_2_0_parse_echo_rep>
dsl_pm_icmp_2_0_case_2_skip:
	 96: MovReg dst: r3 src: r3
	 97: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	 98: MovReg dst: r5 src: r4
	 99: SubImm dst: r5 imm: 4
	100: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	101: MovReg dst: r3 src: r0
	102: AddReg dst: r3 src: r5
	103: AddImm dst: r3 imm: 1
	104: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	105: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	106: JNEImm dst: r3 off: -1 imm: 3 <dsl_pm_icmp_2_0_case_3_skip>
	107: Ja off: -1 <dsl_pm_icmp_2_0_parse_unreach>
dsl_pm_icmp_2_0_case_3_skip:
	108: MovReg dst: r3 src: r3
	109: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	110: MovReg dst: r5 src: r4
	111: SubImm dst: r5 imm: 4
	112: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	113: MovReg dst: r3 src: r0
	114: AddReg dst: r3 src: r5
	115: AddImm dst: r3 imm: 1
	116: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	117: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	118: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_icmp_2_0_case_4_skip>
	119: Ja off: -1 <dsl_pm_icmp_2_0_parse_redirect>
dsl_pm_icmp_2_0_case_4_skip:
	120: MovReg dst: r3 src: r3
	121: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	122: MovReg dst: r5 src: r4
	123: SubImm dst: r5 imm: 4
	124: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	125: MovReg dst: r3 src: r0
	126: AddReg dst: r3 src: r5
	127: AddImm dst: r3 imm: 1
	128: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	129: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	130: JNEImm dst: r3 off: -1 imm: 11 <dsl_pm_icmp_2_0_case_5_skip>
	131: Ja off: -1 <dsl_pm_icmp_2_0_skip_unused>
dsl_pm_icmp_2_0_case_5_skip:
	132: MovReg dst: r3 src: r3
	133: JLTImm dst: r4 off: -1 imm: 4 <dsl_reject>
	134: MovReg dst: r5 src: r4
	135: SubImm dst: r5 imm: 4
	136: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	137: MovReg dst: r3 src: r0
	138: AddReg dst: r3 src: r5
	139: AddImm dst: r3 imm: 1
	140: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	141: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	142: JNEImm dst: r3 off: -1 imm: 12 <dsl_pm_icmp_2_0_case_6_skip>
	143: Ja off: -1 <dsl_pm_icmp_2_0_parse_param>
dsl_pm_icmp_2_0_case_6_skip:
	144: MovReg dst: r3 src: r3
	145: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_echo_req:
	146: MovReg dst: r3 src: r3
	147: MovReg dst: r3 src: r0
	148: AddReg dst: r3 src: r4
	149: AddImm dst: r3 imm: 4
	150: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	151: AddImm dst: r4 imm: 4
	152: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_echo_rep:
	153: MovReg dst: r3 src: r3
	154: MovReg dst: r3 src: r0
	155: AddReg dst: r3 src: r4
	156: AddImm dst: r3 imm: 4
	157: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	158: AddImm dst: r4 imm: 4
	159: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_unreach:
	160: MovReg dst: r3 src: r3
	161: MovReg dst: r3 src: r0
	162: AddReg dst: r3 src: r4
	163: AddImm dst: r3 imm: 4
	164: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	165: AddImm dst: r4 imm: 4
	166: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_redirect:
	167: MovReg dst: r3 src: r3
	168: MovReg dst: r3 src: r0
	169: AddReg dst: r3 src: r4
	170: AddImm dst: r3 imm: 4
	171: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	172: AddImm dst: r4 imm: 4
	173: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_skip_unused:
	174: MovReg dst: r3 src: r3
	175: MovReg dst: r3 src: r0
	176: AddReg dst: r3 src: r4
	177: AddImm dst: r3 imm: 4
	178: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	179: AddImm dst: r4 imm: 4
	180: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_param:
	181: MovReg dst: r3 src: r3
	182: MovReg dst: r3 src: r0
	183: AddReg dst: r3 src: r4
	184: AddImm dst: r3 imm: 4
	185: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	186: AddImm dst: r4 imm: 4
	187: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_done:
	188: MovReg dst: r0 src: r0
	189: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	190: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	191: AddReg dst: r3 src: r0
	192: AddImm dst: r3 imm: 1
	193: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	194: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	195: StXMemDW dst: rfp src: r3 off: -56 imm: 0
	196: MovImm dst: r3 imm: 8
	197: LdXMemDW dst: r5 src: rfp off: -56 imm: 0
	198: JNEReg dst: r5 off: -1 src: r3 <dsl_reject>
	199: MovImm dst: r2 imm: 1
	200: Ja off: -1 <filter_result>
dsl_reject:
	201: MovImm dst: r2 imm: 0
== Callbacks
== Funcs
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
