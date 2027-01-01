# host: xdp_entry
# expr: eth/mpls[label in [1..5, 100]]+/ipv4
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
	 14: MovReg dst: r3 src: r4
	 15: JGTImm dst: r3 off: -1 imm: 508 <dsl_reject>
	 16: AddReg dst: r3 src: r0
	 17: AddImm dst: r3 imm: 4
	 18: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 19: LdXMemW dst: r3 src: r3 off: -4 imm: 0
	 20: SwapBE dst: r3
	 21: RShImm dst: r3 imm: 12
	 22: AndImm dst: r3 imm: 1048575
	 23: JLTImm dst: r3 off: -1 imm: 1 <dsl_pred_in_next_2>
	 24: JLEImm dst: r3 off: -1 imm: 5 <dsl_pred_match_2>
dsl_pred_in_next_2:
	 25: JEqImm dst: r3 off: -1 imm: 100 <dsl_pred_match_2>
	 26: Ja off: -1 <dsl_reject>
dsl_pred_match_2:
	 27: MovReg dst: r3 src: r3
	 28: AddImm dst: r4 imm: 4
	 29: JLTImm dst: r4 off: -1 imm: 2 <dsl_chain_done_1>
	 30: MovReg dst: r3 src: r4
	 31: SubImm dst: r3 imm: 2
	 32: JGTImm dst: r3 off: -1 imm: 511 <dsl_chain_done_1>
	 33: MovReg dst: r5 src: r0
	 34: AddReg dst: r5 src: r3
	 35: AddImm dst: r5 imm: 1
	 36: JGTReg dst: r5 off: -1 src: r1 <dsl_chain_done_1>
	 37: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 38: AndImm dst: r5 imm: 1
	 39: JEqImm dst: r5 off: -1 imm: 1 <dsl_chain_done_1>
	 40: StXMemDW dst: rfp src: r4 off: -208 imm: 0
	 41: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 42: StXMemDW dst: rfp src: r0 off: -200 imm: 0
	 43: StXMemDW dst: rfp src: r1 off: -192 imm: 0
	 44: LdXMemDW dst: r1 src: rfp off: -200 imm: 0
	 45: LdXMemDW dst: r3 src: rfp off: -192 imm: 0
	 46: MovReg dst: r2 src: r1
	 47: AddImm dst: r2 imm: 8
	 48: JGTReg dst: r2 off: -1 src: r3 <dsl_chain_cb_1_hide_short>
	 49: LdXMemDW dst: r1 src: r1 off: 0 imm: 0
	 50: Ja off: -1 <dsl_chain_cb_1_hide>
dsl_chain_cb_1_hide_short:
	 51: MovImm dst: r3 imm: 0
	 52: StXAtomicAddDW dst: rfp src: r3 off: -208
	 53: LdXMemDW dst: r1 src: rfp off: -208 imm: 0
dsl_chain_cb_1_hide:
	 54: LdXMemDW dst: r3 src: rfp off: -208 imm: 0
	 55: XorReg dst: r3 src: r1
	 56: XorReg dst: r3 src: r1
	 57: StXMemDW dst: rfp src: r3 off: -208 imm: 0
	 58: MovImm dst: r1 imm: 7
	 59: LdImmDW dst: r2 imm: -1 <dsl_chain_cb_1>
	 61: MovReg dst: r3 src: rfp
	 62: AddImm dst: r3 imm: -208
	 63: MovImm dst: r4 imm: 0
	 64: Call FnLoop
	 65: LdXMemDW dst: r4 src: rfp off: -208 imm: 0
	 66: LdXMemDW dst: r0 src: rfp off: -200 imm: 0
	 67: LdXMemDW dst: r1 src: rfp off: -192 imm: 0
	 68: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	 69: JLTImm dst: r4 off: -1 imm: 2 <dsl_reject>
	 70: MovReg dst: r3 src: r4
	 71: SubImm dst: r3 imm: 2
	 72: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 73: MovReg dst: r5 src: r0
	 74: AddReg dst: r5 src: r3
	 75: AddImm dst: r5 imm: 1
	 76: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 77: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 78: AndImm dst: r5 imm: 1
	 79: JNEImm dst: r5 off: -1 imm: 1 <dsl_reject>
dsl_chain_done_1:
	 80: MovReg dst: r0 src: r0
	 81: StXMemDW dst: rfp src: r4 off: -184 imm: 0
	 82: MovImm dst: r3 imm: 0
	 83: StXMemDW dst: rfp src: r3 off: -216 imm: 0
	 84: MovReg dst: r3 src: r0
	 85: AddReg dst: r3 src: r4
	 86: AddImm dst: r3 imm: 20
	 87: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	 88: AddImm dst: r4 imm: 20
	 89: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	 90: MovReg dst: r3 src: r4
	 91: SubImm dst: r3 imm: 20
	 92: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	 93: MovReg dst: r5 src: r0
	 94: AddReg dst: r5 src: r3
	 95: AddImm dst: r5 imm: 1
	 96: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	 97: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	 98: AndImm dst: r5 imm: 15
	 99: LShImm dst: r5 imm: 2
	100: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	101: SubImm dst: r5 imm: 20
	102: StXMemDW dst: rfp src: r5 off: -216 imm: 0
	103: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	104: MovReg dst: r5 src: r4
	105: SubImm dst: r5 imm: 20
	106: JGTImm dst: r5 off: -1 imm: 511 <dsl_reject>
	107: MovReg dst: r3 src: r0
	108: AddReg dst: r3 src: r5
	109: AddImm dst: r3 imm: 1
	110: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	111: LdXMemB dst: r3 src: r3 off: -1 imm: 0
	112: RShImm dst: r3 imm: 4
	113: AndImm dst: r3 imm: 15
	114: JNEImm dst: r3 off: -1 imm: 4 <dsl_pm_ipv4_2_0_case_1_skip>
	115: Ja off: -1 <dsl_pm_ipv4_2_0_walk>
dsl_pm_ipv4_2_0_case_1_skip:
	116: MovReg dst: r3 src: r3
	117: Ja off: -1 <dsl_reject>
dsl_pm_ipv4_2_0_walk:
	118: MovReg dst: r3 src: r3
	119: JLTImm dst: r4 off: -1 imm: 20 <dsl_reject>
	120: MovReg dst: r3 src: r4
	121: SubImm dst: r3 imm: 20
	122: JGTImm dst: r3 off: -1 imm: 511 <dsl_reject>
	123: MovReg dst: r5 src: r0
	124: AddReg dst: r5 src: r3
	125: AddImm dst: r5 imm: 1
	126: JGTReg dst: r5 off: -1 src: r1 <dsl_reject>
	127: LdXMemB dst: r5 src: r5 off: -1 imm: 0
	128: AndImm dst: r5 imm: 15
	129: LShImm dst: r5 imm: 2
	130: JLTImm dst: r5 off: -1 imm: 20 <dsl_reject>
	131: SubImm dst: r5 imm: 20
	132: AddReg dst: r4 src: r5
	133: JGTImm dst: r4 off: -1 imm: 512 <dsl_reject>
	134: MovReg dst: r3 src: r0
	135: AddReg dst: r3 src: r4
	136: JGTReg dst: r3 off: -1 src: r1 <dsl_reject>
	137: Ja off: -1 <dsl_pm_ipv4_2_0_done>
dsl_pm_ipv4_2_0_done:
	138: MovReg dst: r0 src: r0
	139: MovImm dst: r2 imm: 1
	140: Ja off: -1 <filter_result>
dsl_reject:
	141: MovImm dst: r2 imm: 0
== Callbacks
dsl_chain_cb_1:
	  0: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	  1: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	  2: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	  3: MovReg dst: r6 src: r2
	  4: JGTImm dst: r3 off: -1 imm: 512 <dsl_chain_cb_1_reject>
	  5: MovReg dst: r0 src: r4
	  6: AddReg dst: r0 src: r3
	  7: AddImm dst: r0 imm: 4
	  8: JGTReg dst: r0 off: -1 src: r5 <dsl_chain_cb_1_reject>
	  9: MovReg dst: r0 src: r4
	 10: MovReg dst: r1 src: r5
	 11: MovReg dst: r4 src: r3
	 12: MovReg dst: r3 src: r4
	 13: JGTImm dst: r3 off: -1 imm: 508 <dsl_chain_cb_1_reject>
	 14: AddReg dst: r3 src: r0
	 15: AddImm dst: r3 imm: 4
	 16: JGTReg dst: r3 off: -1 src: r1 <dsl_chain_cb_1_reject>
	 17: LdXMemW dst: r3 src: r3 off: -4 imm: 0
	 18: SwapBE dst: r3
	 19: RShImm dst: r3 imm: 12
	 20: AndImm dst: r3 imm: 1048575
	 21: JLTImm dst: r3 off: -1 imm: 1 <dsl_pred_in_next_1>
	 22: JLEImm dst: r3 off: -1 imm: 5 <dsl_pred_match_1>
dsl_pred_in_next_1:
	 23: JEqImm dst: r3 off: -1 imm: 100 <dsl_pred_match_1>
	 24: Ja off: -1 <dsl_chain_cb_1_reject>
dsl_pred_match_1:
	 25: MovReg dst: r3 src: r3
	 26: MovReg dst: r2 src: r6
	 27: LdXMemDW dst: r3 src: r2 off: 0 imm: 0
	 28: LdXMemDW dst: r4 src: r2 off: 8 imm: 0
	 29: LdXMemDW dst: r5 src: r2 off: 16 imm: 0
	 30: AddImm dst: r3 imm: 4
	 31: MovReg dst: r0 src: r3
	 32: AndImm dst: r0 imm: 1023
	 33: StXMemDW dst: r2 src: r0 off: 0 imm: 0
	 34: JLTImm dst: r3 off: -1 imm: 2 <dsl_chain_cb_1_break>
	 35: MovReg dst: r1 src: r3
	 36: SubImm dst: r1 imm: 2
	 37: JGTImm dst: r1 off: -1 imm: 511 <dsl_chain_cb_1_break>
	 38: MovReg dst: r0 src: r4
	 39: AddReg dst: r0 src: r1
	 40: AddImm dst: r0 imm: 1
	 41: JGTReg dst: r0 off: -1 src: r5 <dsl_chain_cb_1_break>
	 42: LdXMemB dst: r0 src: r0 off: -1 imm: 0
	 43: AndImm dst: r0 imm: 1
	 44: JEqImm dst: r0 off: -1 imm: 1 <dsl_chain_cb_1_break>
	 45: MovImm dst: r0 imm: 0
	 46: Exit
dsl_chain_cb_1_reject:
	 47: MovImm dst: r0 imm: -1
	 48: MovReg dst: r2 src: r6
	 49: StXMemDW dst: r2 src: r0 off: 0 imm: 0
dsl_chain_cb_1_break:
	 50: MovImm dst: r0 imm: 1
	 51: Exit
== Funcs
141: dsl_chain_cb_1
== Capture MaxCapLen=0 FilterMinPrefix=0
== WireFrame true
== Extractions
== Warnings
