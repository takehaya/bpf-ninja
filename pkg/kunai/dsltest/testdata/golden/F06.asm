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
	121: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_echo_req:
	122: MovReg dst: r3 src: r3
	123: MovReg dst: r3 src: r0
	124: AddReg dst: r3 src: r4
	125: AddImm dst: r3 imm: 4
	126: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	127: AddImm dst: r4 imm: 4
	128: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_echo_rep:
	129: MovReg dst: r3 src: r3
	130: MovReg dst: r3 src: r0
	131: AddReg dst: r3 src: r4
	132: AddImm dst: r3 imm: 4
	133: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	134: AddImm dst: r4 imm: 4
	135: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_unreach:
	136: MovReg dst: r3 src: r3
	137: MovReg dst: r3 src: r0
	138: AddReg dst: r3 src: r4
	139: AddImm dst: r3 imm: 4
	140: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	141: AddImm dst: r4 imm: 4
	142: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_parse_redirect:
	143: MovReg dst: r3 src: r3
	144: MovReg dst: r3 src: r0
	145: AddReg dst: r3 src: r4
	146: AddImm dst: r3 imm: 4
	147: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	148: AddImm dst: r4 imm: 4
	149: Ja off: -1 <dsl_pm_icmp_2_0_done>
dsl_pm_icmp_2_0_done:
	150: MovReg dst: r0 src: r0
	151: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	152: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	153: AddReg dst: r3 src: r0
	154: AddImm dst: r3 imm: 1
	155: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	156: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	157: StXMemDW dst: rfp src: r3 off: -56 imm: 0
	158: MovImm dst: r3 imm: 8
	159: LdXMemDW dst: r5 src: rfp off: -56 imm: 0
	160: JNEReg dst: r5 off: -1 src: r3 <dsl_reject>
	161: MovImm dst: r2 imm: 1
	162: Ja off: -1 <filter_result>
dsl_reject:
	163: MovImm dst: r2 imm: 0
== Callbacks
== Funcs
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
