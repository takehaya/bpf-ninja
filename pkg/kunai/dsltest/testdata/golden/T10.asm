# host: tc_entry
# expr: eth/mpls+/ipv4/tcp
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
	  8: AddImm dst: r3 imm: 4
	  9: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 10: MovReg dst: r3 src: r0
	 11: AddReg dst: r3 src: r4
	 12: LdXMemH dst: r3 src: r3 off: -2 imm: 0
	 13: JNEImm dst: r3 off: -1 imm: 18312 <dsl_reject>
	 14: AddImm dst: r4 imm: 4
	 15: JLTImm dst: r4 off: -1 imm: 2 <dsl_chain_done_1>
	 16: MovReg dst: r3 src: r4
	 17: SubImm dst: r3 imm: 2
	 18: JGTImm dst: r3 off: -1 imm: 511 <dsl_chain_done_1>
	 19: MovReg dst: r5 src: r0
	 20: AddReg dst: r5 src: r3
	 21: AddImm dst: r5 imm: 1
	 22: JGTReg dst: r5 off: -1 src: r1 <dsl_chain_done_1>
	 23: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 24: AndImm dst: r5 imm: 1
	 25: JEqImm dst: r5 off: -1 imm: 1 <dsl_chain_done_1>
	 26: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	 27: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 28: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	 29: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	 30: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	 31: NegImm dst: r3 imm: 0
	 32: NegImm dst: r3 imm: 0
	 33: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	 34: MovImm dst: r1 imm: 7
	 35: LdImmDW dst: r2 imm: -1 <dsl_chain_cb_1>
	 37: MovReg dst: r3 src: rfp
	 38: AddImm dst: r3 imm: -208
	 39: MovImm dst: r4 imm: 0
	 40: Call FnLoop
	 41: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	 42: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	 43: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	 44: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 45: JLTImm dst: r4 off: -1 imm: 2 <dsl_reject>
	 46: MovReg dst: r3 src: r4
	 47: SubImm dst: r3 imm: 2
	 48: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 49: MovReg dst: r5 src: r0
	 50: AddReg dst: r5 src: r3
	 51: AddImm dst: r5 imm: 1
	 52: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 53: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 54: AndImm dst: r5 imm: 1
	 55: JNEImm dst: r5 off: -1 imm: 1 <dsl_reject>
dsl_chain_done_1:
	 56: MovReg dst: r0 src: r0
	 57: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 58: MovImm dst: r3 imm: 0
	 59: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 60: MovReg dst: r3 src: r0
	 61: AddReg dst: r3 src: r4
	 62: AddImm dst: r3 imm: 20
	 63: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 64: AddImm dst: r4 imm: 20
	 65: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 66: MovReg dst: r3 src: r4
	 67: SubImm dst: r3 imm: 20
	 68: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 69: MovReg dst: r5 src: r0
	 70: AddReg dst: r5 src: r3
	 71: AddImm dst: r5 imm: 1
	 72: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 73: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 74: AndImm dst: r5 imm: 15
	 75: LShImm dst: r5 imm: 2
	 76: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 77: SubImm dst: r5 imm: 20
	 78: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	 79: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 80: MovReg dst: r5 src: r4
	 81: SubImm dst: r5 imm: 20
	 82: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 83: MovReg dst: r3 src: r0
	 84: AddReg dst: r3 src: r5
	 85: AddImm dst: r3 imm: 1
	 86: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 87: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 88: RShImm dst: r3 imm: 4
	 89: AndImm dst: r3 imm: 15
	 90: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_2_0_case_1_skip>
	 91: Ja off: -1 <dsl_pm_ipv4_2_0_walk>
dsl_pm_ipv4_2_0_case_1_skip:
	 92: MovReg dst: r3 src: r3
	 93: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_2_0_walk:
	 94: MovReg dst: r3 src: r3
	 95: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 96: MovReg dst: r3 src: r4
	 97: SubImm dst: r3 imm: 20
	 98: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 99: MovReg dst: r5 src: r0
	100: AddReg dst: r5 src: r3
	101: AddImm dst: r5 imm: 1
	102: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	103: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	104: AndImm dst: r5 imm: 15
	105: LShImm dst: r5 imm: 2
	106: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	107: SubImm dst: r5 imm: 20
	108: AddReg dst: r4 src: r5
	109: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	110: MovReg dst: r3 src: r0
	111: AddReg dst: r3 src: r4
	112: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	113: Ja off: -1 <dsl_pm_ipv4_2_0_done>
dsl_pm_ipv4_2_0_done:
	114: MovReg dst: r0 src: r0
	115: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	116: MovReg dst: r5 src: r3
	117: AddImm dst: r5 imm: 9
	118: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	119: MovReg dst: r3 src: r0
	120: AddReg dst: r3 src: r5
	121: AddImm dst: r3 imm: 1
	122: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	123: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	124: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	125: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	126: MovImm dst: r3 imm: 0
	127: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	128: MovReg dst: r3 src: r0
	129: AddReg dst: r3 src: r4
	130: AddImm dst: r3 imm: 20
	131: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	132: AddImm dst: r4 imm: 20
	133: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	134: MovReg dst: r3 src: r4
	135: SubImm dst: r3 imm: 8
	136: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	137: MovReg dst: r5 src: r0
	138: AddReg dst: r5 src: r3
	139: AddImm dst: r5 imm: 1
	140: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	141: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	142: AndImm dst: r5 imm: 240
	143: RShImm dst: r5 imm: 4
	144: LShImm dst: r5 imm: 2
	145: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	146: SubImm dst: r5 imm: 20
	147: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	148: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	149: MovReg dst: r5 src: r4
	150: SubImm dst: r5 imm: 8
	151: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	152: MovReg dst: r3 src: r0
	153: AddReg dst: r3 src: r5
	154: AddImm dst: r3 imm: 1
	155: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	156: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	157: RShImm dst: r3 imm: 4
	158: AndImm dst: r3 imm: 15
	159: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_3_0_case_1_skip>
	160: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_case_1_skip:
	161: MovReg dst: r3 src: r3
	162: Ja off: -1 <dsl_pm_tcp_3_0_parse_options>
dsl_pm_tcp_3_0_parse_options:
	163: MovReg dst: r3 src: r3
	164: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	165: MovReg dst: r3 src: r4
	166: SubImm dst: r3 imm: 8
	167: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	168: MovReg dst: r5 src: r0
	169: AddReg dst: r5 src: r3
	170: AddImm dst: r5 imm: 1
	171: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	172: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	173: AndImm dst: r5 imm: 240
	174: RShImm dst: r5 imm: 4
	175: LShImm dst: r5 imm: 2
	176: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	177: SubImm dst: r5 imm: 20
	178: AddReg dst: r4 src: r5
	179: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	180: MovReg dst: r3 src: r0
	181: AddReg dst: r3 src: r4
	182: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	183: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_done:
	184: MovReg dst: r0 src: r0
	185: MovImm dst: r2 imm: 1
	186: Ja off: -1 <filter_result>
dsl_reject:
	187: MovImm dst: r2 imm: 0
== Callbacks
dsl_chain_cb_1:
	 0: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	 1: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	 2: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	 3: JGTImm dst: r3 off: -1 imm: 512 <dsl_chain_cb_1_reject>
	 4: MovReg dst: r0 src: r4
	 5: AddReg dst: r0 src: r3
	 6: AddImm dst: r0 imm: 4
	 7: JGTReg dst: r0 off: -1 src: r5 <dsl_chain_cb_1_reject>
	 8: AddImm dst: r3 imm: 4
	 9: MovReg dst: r0 src: r3
	10: AndImm dst: r0 imm: 1023
	11: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	12: JLTImm dst: r3 off: -1 imm: 2 <dsl_chain_cb_1_break>
	13: MovReg dst: r1 src: r3
	14: SubImm dst: r1 imm: 2
	15: JGTImm dst: r1 off: -1 imm: 511 <dsl_chain_cb_1_break>
	16: MovReg dst: r0 src: r4
	17: AddReg dst: r0 src: r1
	18: AddImm dst: r0 imm: 1
	19: JGTReg dst: r0 off: -1 src: r5 <dsl_chain_cb_1_break>
	20: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	21: AndImm dst: r0 imm: 1
	22: JEqImm dst: r0 off: -1 imm: 1 <dsl_chain_cb_1_break>
	23: MovImm dst: r0 imm: 0
	24: Exit
dsl_chain_cb_1_reject:
	25: MovImm dst: r0 imm: -1
	26: StXMemDW dst: r2 src: r0 off: 0 imm: 0
dsl_chain_cb_1_break:
	27: MovImm dst: r0 imm: 1
	28: Exit
== Funcs
187: dsl_chain_cb_1
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame false
== Extractions
== Warnings
