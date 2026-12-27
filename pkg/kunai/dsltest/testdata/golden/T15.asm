# host: tc_entry
# expr: eth/ipv4/tcp where any(ipv4.options.RR.addrs.addr == 192.168.0.0/16)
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
	 11: MovImm dst: r3 imm: -1
	 12: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 13: MovImm dst: r3 imm: 0
	 14: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 15: MovReg dst: r3 src: r0
	 16: AddReg dst: r3 src: r4
	 17: AddImm dst: r3 imm: 20
	 18: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 19: AddImm dst: r4 imm: 20
	 20: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 21: MovReg dst: r3 src: r4
	 22: SubImm dst: r3 imm: 20
	 23: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 24: MovReg dst: r5 src: r0
	 25: AddReg dst: r5 src: r3
	 26: AddImm dst: r5 imm: 1
	 27: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 28: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 29: AndImm dst: r5 imm: 15
	 30: LShImm dst: r5 imm: 2
	 31: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 32: SubImm dst: r5 imm: 20
	 33: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	 34: MovReg dst: r3 src: r0
	 35: AddReg dst: r3 src: r4
	 36: LdXMemB dst: r3 src: r3 off: -20 imm: 0
	 37: RShImm dst: r3 imm: 4
	 38: AndImm dst: r3 imm: 15
	 39: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_1_0_case_1_skip>
	 40: Ja off: -1 <dsl_pm_ipv4_1_0_walk>
dsl_pm_ipv4_1_0_case_1_skip:
	 41: MovReg dst: r3 src: r3
	 42: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_1_0_walk:
	 43: MovReg dst: r3 src: r3
	 44: LdXMemDW dst: r3 src: rfp off: -216 imm: 0
	 45: JGTImm dst: r3 off: -1 imm: 512 <dsl_reject>
	 46: AddReg dst: r3 src: r4
	 47: JGTImm dst: r3 off: -1 imm: 512 <dsl_reject>
	 48: MovReg dst: r5 src: r0
	 49: AddReg dst: r5 src: r3
	 50: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 51: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 52: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	 53: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	 54: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	 55: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	 56: NegImm dst: r3 imm: 0
	 57: NegImm dst: r3 imm: 0
	 58: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 59: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	 60: NegImm dst: r3 imm: 0
	 61: NegImm dst: r3 imm: 0
	 62: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	 63: MovImm dst: r1 imm: 9
	 64: LdImmDW dst: r2 imm: -1 <dsl_pm_ipv4_1_0_walk_cb>
	 66: MovReg dst: r3 src: rfp
	 67: AddImm dst: r3 imm: -208
	 68: MovImm dst: r4 imm: 0
	 69: Call FnLoop
	 70: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	 71: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	 72: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	 73: JGTImm dst: r4 off: -1 imm: 512 <dsl_pm_ipv4_1_0_malformed_1>
	 74: LdXMemDW dst: r4 src: rfp off: -216 imm: 0
	 75: Ja off: -1 <dsl_pm_ipv4_1_0_done>
dsl_pm_ipv4_1_0_malformed_1:
	 76: LdXMemDW dst: r4 src: rfp off: -184 imm: 0
	 77: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 78: AddImm dst: r4 imm: 20
	 79: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 80: MovImm dst: r3 imm: -1
	 81: StXMemDW dst: rfp src: r3 off: -232 imm: 0
	 82: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 83: MovReg dst: r3 src: r4
	 84: SubImm dst: r3 imm: 20
	 85: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 86: MovReg dst: r5 src: r0
	 87: AddReg dst: r5 src: r3
	 88: AddImm dst: r5 imm: 1
	 89: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 90: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 91: AndImm dst: r5 imm: 15
	 92: LShImm dst: r5 imm: 2
	 93: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	 94: SubImm dst: r5 imm: 20
	 95: AddReg dst: r4 src: r5
	 96: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 97: MovReg dst: r3 src: r0
	 98: AddReg dst: r3 src: r4
	 99: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	100: Ja off: -1 <dsl_pm_ipv4_1_0_done>
dsl_pm_ipv4_1_0_done:
	101: MovReg dst: r0 src: r0
	102: LdXMemDW dst: r3 src: rfp off: -184 imm: 0
	103: AddReg dst: r3 src: r0
	104: LdXMemB dst: r3 src: r3 off: 9 imm: 0
	105: JNEImm dst: r3 off: -1 imm: 6 <dsl_reject>
	106: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	107: MovImm dst: r3 imm: 0
	108: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	109: MovReg dst: r3 src: r0
	110: AddReg dst: r3 src: r4
	111: AddImm dst: r3 imm: 20
	112: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	113: AddImm dst: r4 imm: 20
	114: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	115: MovReg dst: r3 src: r4
	116: SubImm dst: r3 imm: 8
	117: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	118: MovReg dst: r5 src: r0
	119: AddReg dst: r5 src: r3
	120: AddImm dst: r5 imm: 1
	121: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	122: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	123: AndImm dst: r5 imm: 240
	124: RShImm dst: r5 imm: 4
	125: LShImm dst: r5 imm: 2
	126: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	127: SubImm dst: r5 imm: 20
	128: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	129: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	130: MovReg dst: r5 src: r4
	131: SubImm dst: r5 imm: 8
	132: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	133: MovReg dst: r3 src: r0
	134: AddReg dst: r3 src: r5
	135: AddImm dst: r3 imm: 1
	136: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	137: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	138: RShImm dst: r3 imm: 4
	139: AndImm dst: r3 imm: 15
	140: JNEImm dst: r3 off: -1 imm: 5 <dsl_pm_tcp_2_0_case_1_skip>
	141: Ja off: -1 <dsl_pm_tcp_2_0_done>
dsl_pm_tcp_2_0_case_1_skip:
	142: MovReg dst: r3 src: r3
	143: Ja off: -1 <dsl_pm_tcp_2_0_parse_options>
dsl_pm_tcp_2_0_parse_options:
	144: MovReg dst: r3 src: r3
	145: JLTImm dst: r4 off: -1 imm: 8 <dsl_reject>
	146: MovReg dst: r3 src: r4
	147: SubImm dst: r3 imm: 8
	148: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	149: MovReg dst: r5 src: r0
	150: AddReg dst: r5 src: r3
	151: AddImm dst: r5 imm: 1
	152: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	153: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	154: AndImm dst: r5 imm: 240
	155: RShImm dst: r5 imm: 4
	156: LShImm dst: r5 imm: 2
	157: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	158: SubImm dst: r5 imm: 20
	159: AddReg dst: r4 src: r5
	160: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	161: MovReg dst: r3 src: r0
	162: AddReg dst: r3 src: r4
	163: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	164: Ja off: -1 <dsl_pm_tcp_2_0_done>
dsl_pm_tcp_2_0_done:
	165: MovReg dst: r0 src: r0
	166: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	167: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	168: MovImm dst: r3 imm: 0
	169: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	170: LdXMemDW dst: r3 src: rfp off: -232 imm: 0
	171: JEqImm dst: r3 off: -1 imm: -1 <dsl_auxwalk_skip_2>
	172: StXMemDW dst: rfp src: r3 off: -184 imm: 0
	173: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	174: NegImm dst: r3 imm: 0
	175: NegImm dst: r3 imm: 0
	176: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	177: MovImm dst: r1 imm: 9
	178: LdImmDW dst: r2 imm: -1 <dsl_auxwalk_cb_1>
	180: MovReg dst: r3 src: rfp
	181: AddImm dst: r3 imm: -208
	182: MovImm dst: r4 imm: 0
	183: Call FnLoop
dsl_auxwalk_skip_2:
	184: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	185: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	186: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	187: JEqImm dst: r3 off: -1 imm: 2 <dsl_reject>
	188: JEqImm dst: r3 off: -1 imm: 0 <dsl_reject>
	189: MovImm dst: r2 imm: 1
	190: Ja off: -1 <filter_result>
dsl_reject:
	191: MovImm dst: r2 imm: 0
== Callbacks
dsl_pm_ipv4_1_0_walk_cb:
	  0: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	  1: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	  2: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	  3: MovReg dst: r6 src: r5
	  4: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_ipv4_1_0_walk_cb_reject>
	  5: LdXMemDW dst: r1 src: r2 off: -8 imm: 0
	  6: JGTImm dst: r1 off: -1 imm: 512 <dsl_pm_ipv4_1_0_walk_cb_reject>
	  7: JGTReg dst: r3 off: -1 src: r1 <dsl_pm_ipv4_1_0_walk_cb_reject>
	  8: JEqReg dst: r3 off: -1 src: r1 <dsl_pm_ipv4_1_0_walk_cb_break>
	  9: AddReg dst: r1 src: r4
	 10: MovReg dst: r5 src: r1
	 11: MovReg dst: r0 src: r4
	 12: AddImm dst: r0 imm: 1
	 13: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 14: JGTReg dst: r0 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 15: LdXMemB dst: r0 src: r4 off: 0 imm: 0
	 16: XorReg dst: r3 src: r0
	 17: XorReg dst: r3 src: r0
	 18: JGTImm dst: r3 off: -1 imm: 511 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 19: JGTImm dst: r3 off: -1 imm: 511 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 20: MovReg dst: r1 src: r4
	 21: AddReg dst: r1 src: r3
	 22: AddImm dst: r1 imm: 1
	 23: JGTReg dst: r1 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 24: JGTReg dst: r1 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 25: LdXMemB dst: r1 src: r1 off: -1 imm: 0
	 26: JNEImm dst: r1 off: -1 imm: 7 <dsl_pm_ipv4_1_0_pre_skip_2>
	 27: StXMemDW dst: r2 src: r3 off: -24 imm: 0
dsl_pm_ipv4_1_0_pre_skip_2:
	 28: MovReg dst: r3 src: r3
	 29: JGTImm dst: r3 off: -1 imm: 511 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 30: MovReg dst: r0 src: r4
	 31: AddReg dst: r0 src: r3
	 32: AddImm dst: r0 imm: 1
	 33: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 34: JGTReg dst: r0 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 35: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	 36: StXMemDW dst: rfp src: r0 off: -64 imm: 0
	 37: LdXMemDW dst: r0 src: rfp off: -64 imm: 0
	 38: JNEImm dst: r0 off: -1 imm: 0 <dsl_pm_ipv4_1_0_tlvcb_5_skip>
	 39: Ja off: -1 <dsl_pm_ipv4_1_0_walk_cb_break>
dsl_pm_ipv4_1_0_tlvcb_5_skip:
	 40: MovReg dst: r3 src: r3
	 41: LdXMemDW dst: r0 src: rfp off: -64 imm: 0
	 42: JNEImm dst: r0 off: -1 imm: 1 <dsl_pm_ipv4_1_0_tlvcb_6_skip>
	 43: MovReg dst: r0 src: r4
	 44: AddReg dst: r0 src: r3
	 45: AddImm dst: r0 imm: 1
	 46: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 47: JGTReg dst: r0 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 48: AddImm dst: r3 imm: 1
	 49: MovReg dst: r0 src: r3
	 50: AndImm dst: r0 imm: 1023
	 51: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 52: Ja off: -1 <dsl_pm_ipv4_1_0_walk_cb_continue>
dsl_pm_ipv4_1_0_tlvcb_6_skip:
	 53: MovReg dst: r3 src: r3
	 54: LdXMemDW dst: r0 src: rfp off: -64 imm: 0
	 55: JNEImm dst: r0 off: -1 imm: 7 <dsl_pm_ipv4_1_0_tlvcb_7_skip>
	 56: MovReg dst: r0 src: r3
	 57: AddImm dst: r0 imm: 1
	 58: JGTImm dst: r0 off: -1 imm: 511 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 59: MovReg dst: r1 src: r4
	 60: AddReg dst: r1 src: r0
	 61: AddImm dst: r1 imm: 1
	 62: JGTReg dst: r1 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 63: JGTReg dst: r1 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 64: LdXMemB dst: r1 src: r1 off: -1 imm: 0
	 65: JLTImm dst: r1 off: -1 imm: 2 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 66: MovReg dst: r0 src: r3
	 67: AddImm dst: r0 imm: 1
	 68: JGTImm dst: r0 off: -1 imm: 511 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 69: MovReg dst: r1 src: r4
	 70: AddReg dst: r1 src: r0
	 71: AddImm dst: r1 imm: 1
	 72: JGTReg dst: r1 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 73: JGTReg dst: r1 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 74: LdXMemB dst: r1 src: r1 off: -1 imm: 0
	 75: AndImm dst: r1 imm: 255
	 76: AddReg dst: r3 src: r1
	 77: JGTImm dst: r3 off: -1 imm: 512 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 78: MovReg dst: r0 src: r4
	 79: AddReg dst: r0 src: r3
	 80: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 81: JGTReg dst: r0 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 82: MovReg dst: r0 src: r3
	 83: AndImm dst: r0 imm: 1023
	 84: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 85: Ja off: -1 <dsl_pm_ipv4_1_0_walk_cb_continue>
dsl_pm_ipv4_1_0_tlvcb_7_skip:
	 86: MovReg dst: r3 src: r3
	 87: LdXMemDW dst: r0 src: rfp off: -64 imm: 0
	 88: JNEImm dst: r0 off: -1 imm: 148 <dsl_pm_ipv4_1_0_tlvcb_8_skip>
	 89: MovReg dst: r0 src: r4
	 90: AddReg dst: r0 src: r3
	 91: AddImm dst: r0 imm: 4
	 92: JGTReg dst: r0 off: -1 src: r5 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 93: JGTReg dst: r0 off: -1 src: r6 <dsl_pm_ipv4_1_0_walk_cb_reject>
	 94: AddImm dst: r3 imm: 4
	 95: MovReg dst: r0 src: r3
	 96: AndImm dst: r0 imm: 1023
	 97: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 98: Ja off: -1 <dsl_pm_ipv4_1_0_walk_cb_continue>
dsl_pm_ipv4_1_0_tlvcb_8_skip:
	 99: MovReg dst: r3 src: r3
dsl_pm_ipv4_1_0_default_4:
	100: MovReg dst: r3 src: r3
	101: Ja off: -1 <dsl_pm_ipv4_1_0_walk_cb_reject>
dsl_pm_ipv4_1_0_walk_cb_continue:
	102: MovImm dst: r0 imm: 0
	103: Exit
dsl_pm_ipv4_1_0_walk_cb_reject:
	104: MovImm dst: r0 imm: -1
	105: StXMemDW dst: r2 src: r0 off: 0 imm: 0
dsl_pm_ipv4_1_0_walk_cb_break:
	106: MovImm dst: r0 imm: 1
	107: Exit
dsl_auxwalk_cb_1:
	108: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	109: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	110: LdXMemDW dst: r0 src: r2 off: 24 imm: 0
	111: AddImm dst: r0 imm: 1
	112: MovReg dst: r3 src: r0
	113: JGTImm dst: r3 off: -1 imm: 511 <dsl_auxwalk_cb_1_break>
	114: MovReg dst: r0 src: r4
	115: AddReg dst: r0 src: r3
	116: AddImm dst: r0 imm: 1
	117: JGTReg dst: r0 off: -1 src: r5 <dsl_auxwalk_cb_1_break>
	118: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	119: JLTImm dst: r0 off: -1 imm: 3 <dsl_auxwalk_cb_1_break>
	120: SubImm dst: r0 imm: 3
	121: RShImm dst: r0 imm: 2
	122: JGEReg dst: r1 off: -1 src: r0 <dsl_auxwalk_cb_1_break>
	123: LdXMemDW dst: r0 src: r2 off: 24 imm: 0
	124: AddImm dst: r0 imm: 3
	125: MovReg dst: r3 src: r1
	126: JGEImm dst: r3 off: -1 imm: 9 <dsl_auxwalk_cb_1_reject>
	127: MulImm dst: r3 imm: 4
	128: AddReg dst: r3 src: r0
	129: JGTImm dst: r3 off: -1 imm: 508 <dsl_auxwalk_cb_1_reject>
	130: MovReg dst: r0 src: r4
	131: AddReg dst: r0 src: r3
	132: AddImm dst: r0 imm: 4
	133: JGTReg dst: r0 off: -1 src: r5 <dsl_auxwalk_cb_1_reject>
	134: LdXMemW dst: r0 src: r0 off: -4 imm: 0
	135: AndImm dst: r0 imm: 65535
	136: LdImmDW dst: r3 imm: 43200
	138: JNEReg dst: r0 off: -1 src: r3 <dsl_auxwalk_cb_1_mismatch>
	139: MovImm dst: r0 imm: 1
	140: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	141: MovImm dst: r0 imm: 1
	142: Exit
dsl_auxwalk_cb_1_mismatch:
	143: MovImm dst: r0 imm: 0
	144: Exit
dsl_auxwalk_cb_1_break:
	145: MovImm dst: r0 imm: 1
	146: Exit
dsl_auxwalk_cb_1_reject:
	147: MovImm dst: r0 imm: 2
	148: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	149: MovImm dst: r0 imm: 1
	150: Exit
== Funcs
190: dsl_pm_ipv4_1_0_walk_cb
298: dsl_auxwalk_cb_1
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame false
== Extractions
== Warnings
