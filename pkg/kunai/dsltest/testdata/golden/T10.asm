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
	 30: LdXMemDW dst: r1 src: rfp off: -200 imm: 0
	 31: LdXMemDW dst: r3 src: rfp off: -192 imm: 0
	 32: MovReg dst: r2 src: r1
	 33: AddImm dst: r2 imm: 8
	 34: JGTReg dst: r2 off: -1 src: r3 <dsl_chain_cb_1_hide_short>
	 35: LdXMemDW dst: r1 src: r1 off: 0 imm: 0
	 36: Ja off: -1 <dsl_chain_cb_1_hide>
dsl_chain_cb_1_hide_short:
	 37: MovImm dst: r3 imm: 0
	 38: StXAtomicAddDW dst: rfp src: r3 off: -208
	 39: LdXMemDW dst: r1 src: rfp off: -208 imm: 0
dsl_chain_cb_1_hide:
	 40: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	 41: XorReg dst: r3 src: r1
	 42: XorReg dst: r3 src: r1
	 43: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	 44: MovImm dst: r1 imm: 7
	 45: LdImmDW dst: r2 imm: -1 <dsl_chain_cb_1>
	 47: MovReg dst: r3 src: rfp
	 48: AddImm dst: r3 imm: -208
	 49: MovImm dst: r4 imm: 0
	 50: Call FnLoop
	 51: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	 52: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	 53: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	 54: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 55: JLTImm dst: r4 off: -1 imm: 2 <dsl_reject>
	 56: MovReg dst: r3 src: r4
	 57: SubImm dst: r3 imm: 2
	 58: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 59: MovReg dst: r5 src: r0
	 60: AddReg dst: r5 src: r3
	 61: AddImm dst: r5 imm: 1
	 62: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 63: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 64: AndImm dst: r5 imm: 1
	 65: JNEImm dst: r5 off: -1 imm: 1 <dsl_reject>
dsl_chain_done_1:
	 66: MovReg dst: r0 src: r0
	 67: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 68: MovImm dst: r3 imm: 0
	 69: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 70: MovReg dst: r3 src: r0
	 71: AddReg dst: r3 src: r4
	 72: AddImm dst: r3 imm: 20
	 73: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 74: AddImm dst: r4 imm: 20
	 75: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 76: MovReg dst: r3 src: r4
	 77: SubImm dst: r3 imm: 20
	 78: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 79: MovReg dst: r5 src: r0
	 80: AddReg dst: r5 src: r3
	 81: AddImm dst: r5 imm: 1
	 82: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 83: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 84: AndImm dst: r5 imm: 15
	 85: LShImm dst: r5 imm: 2
	 86: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 87: SubImm dst: r5 imm: 20
	 88: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	 89: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 90: MovReg dst: r5 src: r4
	 91: SubImm dst: r5 imm: 20
	 92: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	 93: MovReg dst: r3 src: r0
	 94: AddReg dst: r3 src: r5
	 95: AddImm dst: r3 imm: 1
	 96: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 97: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	 98: RShImm dst: r3 imm: 4
	 99: AndImm dst: r3 imm: 15
	100: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_2_0_case_1_skip>
	101: Ja off: -1 <dsl_pm_ipv4_2_0_walk>
dsl_pm_ipv4_2_0_case_1_skip:
	102: MovReg dst: r3 src: r3
	103: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_2_0_walk:
	104: MovReg dst: r3 src: r3
	105: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	106: MovReg dst: r3 src: r4
	107: SubImm dst: r3 imm: 20
	108: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	109: MovReg dst: r5 src: r0
	110: AddReg dst: r5 src: r3
	111: AddImm dst: r5 imm: 1
	112: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	113: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	114: AndImm dst: r5 imm: 15
	115: LShImm dst: r5 imm: 2
	116: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	117: SubImm dst: r5 imm: 20
	118: AddReg dst: r4 src: r5
	119: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	120: MovReg dst: r3 src: r0
	121: AddReg dst: r3 src: r4
	122: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	123: Ja off: -1 <dsl_pm_ipv4_2_0_done>
dsl_pm_ipv4_2_0_done:
	124: MovReg dst: r0 src: r0
	125: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	126: MovReg dst: r5 src: r3
	127: AddImm dst: r5 imm: 9
	128: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	129: MovReg dst: r3 src: r0
	130: AddReg dst: r3 src: r5
	131: AddImm dst: r3 imm: 1
	132: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	133: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	134: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	135: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	136: MovImm dst: r3 imm: 0
	137: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	138: MovReg dst: r3 src: r0
	139: AddReg dst: r3 src: r4
	140: AddImm dst: r3 imm: 20
	141: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	142: AddImm dst: r4 imm: 20
	143: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	144: MovReg dst: r3 src: r4
	145: SubImm dst: r3 imm: 8
	146: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	147: MovReg dst: r5 src: r0
	148: AddReg dst: r5 src: r3
	149: AddImm dst: r5 imm: 1
	150: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	151: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	152: AndImm dst: r5 imm: 240
	153: RShImm dst: r5 imm: 4
	154: LShImm dst: r5 imm: 2
	155: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	156: SubImm dst: r5 imm: 20
	157: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	158: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	159: MovReg dst: r5 src: r4
	160: SubImm dst: r5 imm: 8
	161: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	162: MovReg dst: r3 src: r0
	163: AddReg dst: r3 src: r5
	164: AddImm dst: r3 imm: 1
	165: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	166: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	167: RShImm dst: r3 imm: 4
	168: AndImm dst: r3 imm: 15
	169: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_3_0_case_1_skip>
	170: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_case_1_skip:
	171: MovReg dst: r3 src: r3
	172: Ja off: -1 <dsl_pm_tcp_3_0_parse_options>
dsl_pm_tcp_3_0_parse_options:
	173: MovReg dst: r3 src: r3
	174: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	175: MovReg dst: r3 src: r4
	176: SubImm dst: r3 imm: 8
	177: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	178: MovReg dst: r5 src: r0
	179: AddReg dst: r5 src: r3
	180: AddImm dst: r5 imm: 1
	181: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	182: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	183: AndImm dst: r5 imm: 240
	184: RShImm dst: r5 imm: 4
	185: LShImm dst: r5 imm: 2
	186: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	187: SubImm dst: r5 imm: 20
	188: AddReg dst: r4 src: r5
	189: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	190: MovReg dst: r3 src: r0
	191: AddReg dst: r3 src: r4
	192: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	193: Ja off: -1 <dsl_pm_tcp_3_0_done>
dsl_pm_tcp_3_0_done:
	194: MovReg dst: r0 src: r0
	195: MovImm dst: r2 imm: 1
	196: Ja off: -1 <filter_result>
dsl_reject:
	197: MovImm dst: r2 imm: 0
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
197: dsl_chain_cb_1
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame false
== Extractions
== Warnings
