/* radare - LGPL - Copyright 2015-2023 - condret */

#include <r_arch.h>
#include <r_lib.h>
#include "hexagon.h"
#include "hexagon_insn.h"
#include "hexagon_anal.h"

static int hex_info(RArchSession *s, ut32 query) {
	switch (query) {
	case R_ARCH_INFO_MAXOP_SIZE:
		return 16;
	case R_ARCH_INFO_MINOP_SIZE:
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_CODE_ALIGN:
		return 4;
	}
	return 0;
}

static void hex_slot(PJ *pj, HexInsn *hi, RAnalOp *slot, int index, int producers[4]) {
	bool predicated = hi->predicate != HEX_NOPRED && hi->ops[0].type == HEX_OP_TYPE_PREDICATE;
	bool forwarded = hi->predicate == HEX_PRED_TRUE_NEW || hi->predicate == HEX_PRED_FALSE_NEW;
	char *second = hi->duplex? strstr (hi->mnem, " ; "): NULL;
	int halves = hi->duplex? 2: 1;
	int half;
	for (half = 0; half < halves; half++) {
		pj_o (pj);
		pj_ka (pj, "bits");
		pj_a (pj);
		pj_i (pj, index * 32 + (hi->duplex && !half? 16: 0));
		pj_i (pj, hi->duplex? 13: 32);
		pj_end (pj);
		pj_end (pj);
		if (hi->duplex) {
			pj_kb (pj, "duplex", true);
			if (second && !half) {
				*second = 0;
				pj_ks (pj, "mnemonic", hi->mnem);
				*second = ' ';
			} else {
				pj_ks (pj, "mnemonic", second? second + 3: "invalid");
			}
			pj_ks (pj, "type", "unk");
			pj_end (pj);
			continue;
		}
		pj_ks (pj, "mnemonic", *hi->mnem? hi->mnem: "invalid");
		pj_ks (pj, "type", r_arch_optype_tostring (slot->type));
		if (slot->jump != UT64_MAX) {
			pj_kn (pj, "jump", slot->jump);
		}
		if (slot->fail != UT64_MAX) {
			pj_kn (pj, "fail", slot->fail);
		}
		if (predicated) {
			r_strf_buffer (12);
			pj_ko (pj, "predicate");
			pj_ks (pj, "reg", r_strf ("p%u", hi->ops[0].op.pred));
			pj_kb (pj, "negated", hi->predicate == HEX_PRED_FALSE || hi->predicate == HEX_PRED_FALSE_NEW);
			pj_kb (pj, "new", forwarded);
			pj_end (pj);
		}
		pj_ka (pj, "operands");
		int i;
		for (i = 0; i < hi->op_count; i++) {
			HexOp *arg = hi->ops + i;
			pj_o (pj);
			if (arg->type == HEX_OP_TYPE_IMM) {
				pj_ks (pj, "type", "imm");
				pj_kn (pj, "value", arg->op.imm);
			} else if (arg->type >= HEX_OP_TYPE_REG && arg->type <= HEX_OP_TYPE_SYSTEM) {
				r_strf_buffer (12);
				pj_ks (pj, "type", "reg");
				pj_ks (pj, "value", r_strf ("%c%u", " rpcs"[arg->type], arg->op.reg));
				if (arg->attr & HEX_OP_REG_PAIR) {
					pj_ki (pj, "count", 2);
				}
				if (predicated && !i) {
					pj_ki (pj, "rw", 1);
					if (forwarded && arg->op.pred < 4 && producers[arg->op.pred] >= 0) {
						pj_ko (pj, "forwarded");
						pj_ki (pj, "slot", producers[arg->op.pred]);
						pj_ki (pj, "result", 0);
						pj_end (pj);
					}
				} else if (slot->type == R_ANAL_OP_TYPE_MOV || slot->type == R_ANAL_OP_TYPE_ADD || slot->type == R_ANAL_OP_TYPE_CMP) {
					pj_ki (pj, "rw", i? 1: 2);
				}
			} else {
				pj_ks (pj, "type", "unknown");
			}
			pj_end (pj);
		}
		pj_end (pj);
		pj_end (pj);
	}
}

static bool hex_lift(RAnalOp *op, const HexInsn *words, int n, int producers[4], bool emit) {
	RStrBuf inputs = {0};
	int dst[4];
	int writes = 0;
	int i;
	bool modeled = true;
	// A new-value branch can consume the predicate produced in the same packet.
	if (n == 2 && words[0].instruction == HEX_INS_PD___CMP_EQ__RS___S10_
			&& (words[1].instruction == HEX_INS_IF__PU_NEW__JUMP_NT__R15_2
				|| words[1].instruction == HEX_INS_IF__PU_NEW__JUMP_T__R15_2
				|| words[1].instruction == HEX_INS_IF__NOT_PU_NEW_JUMP_NT__R15_2
				|| words[1].instruction == HEX_INS_IF__NOT_PU_NEW_JUMP_T__R15_2)) {
		ut8 pred = words[1].ops[0].op.pred;
		if (pred >= 4 || producers[pred] != 0 || op->jump == UT64_MAX) {
			return false;
		}
		if (emit) {
			r_strbuf_setf (&op->esil, "0x%x,r%u,^,!,255,*,p%u,=,p%u,%s?{,0x%" PFMT64x ",pc,=,}",
				words[0].ops[2].op.imm, words[0].ops[1].op.reg, pred, pred,
				words[1].predicate == HEX_PRED_FALSE_NEW? "!,": "", op->jump);
		}
		return true;
	}
	for (i = 0; i < n; i++) {
		const HexInsn *hi = &words[i];
		const HexOp *args = hi->ops;
		switch (hi->instruction) {
		case HEX_INS_NOP:
			continue;
		case HEX_INS_JUMPR_RS:
			if (n == 1) {
				if (emit) {
					r_strbuf_setf (&op->esil, "r%u,pc,=", args[0].op.reg);
				}
				return true;
			}
			modeled = false;
			break;
		case HEX_INS_RD___RS:
		case HEX_INS_RD___ADD__RS__RT_: {
			int j;
			for (j = 0; j < writes; j++) {
				if (dst[j] == args[0].op.reg) {
					modeled = false;
				}
			}
			dst[writes++] = args[0].op.reg;
			if (emit) {
				if (hi->instruction == HEX_INS_RD___RS) {
					r_strbuf_appendf (&inputs, "r%u,NUM,", args[1].op.reg);
				} else {
					r_strbuf_appendf (&inputs, "r%u,r%u,+,", args[2].op.reg, args[1].op.reg);
				}
			}
			break;
		}
		default:
			modeled = false;
			break;
		}
		if (!modeled) {
			break;
		}
	}
	if (modeled && emit) {
		if (!writes) {
			r_strbuf_set (&inputs, ",");
		}
		while (writes > 0) {
			writes--;
			r_strbuf_appendf (&inputs, "r%d,=%s", dst[writes], writes? ",": "");
		}
		r_strbuf_copy (&op->esil, &inputs);
	}
	r_strbuf_fini (&inputs);
	return modeled;
}

static bool hex_decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	if (op->addr % 4 || !op->bytes) {
		return false;
	}
	HexInsn words[4] = {0};
	int producers[4] = {-1, -1, -1, -1};
	int n = 0;
	int count = 0;
	bool last;
	constant_extender = 1;
	do {
		if (n >= 4 || op->size < (n + 1) * 4) {
			return false;
		}
		ut32 word = r_read_le32 (op->bytes + n * 4);
		ut32 parse = (word >> 14) & 3;
		last = !parse || parse == 3;
		HexInsn *hi = &words[n];
		if (hexagon_disasm_instruction (word, hi, (ut32)op->addr) != 4) {
			return false;
		}
		if (hi->instruction != HEX_INS_IMMEXT) {
			constant_extender = 1;
		}
		hi->duplex = !parse;
		if (hi->instruction == HEX_INS_PD___CMP_EQ__RS___S10_ || hi->instruction == HEX_INS_PD___CMP_EQ__RS__RT_) {
			int *producer = &producers[hi->ops[0].op.pred & 3];
			*producer = *producer == -1? n: -2;
		}
		count += hi->duplex? 2: 1;
		n++;
	} while (!last);
	op->size = n * 4;
	op->vliw = -count;
	op->type = R_ANAL_OP_TYPE_UNK;
	PJ *pj = mask & (R_ARCH_OP_MASK_OPEX | R_ARCH_OP_MASK_PACKET)? pj_new (): NULL;
	if (pj) {
		pj_o (pj);
		pj_ko (pj, "packet");
		pj_ki (pj, "version", 1);
		pj_ka (pj, "slots");
	}
	RStrBuf text = {0};
	int transfers = 0;
	int i;
	for (i = 0; i < n; i++) {
		HexInsn *hi = &words[i];
		RAnalOp slot = { .addr = op->addr, .size = op->size, .type = R_ANAL_OP_TYPE_UNK, .jump = UT64_MAX, .fail = UT64_MAX };
		hexagon_anal_instruction (hi, &slot);
		switch (hi->instruction) {
		case HEX_INS_NOP:
			slot.type = R_ANAL_OP_TYPE_NOP;
			break;
		case HEX_INS_RD___RS:
			slot.type = R_ANAL_OP_TYPE_MOV;
			break;
		case HEX_INS_RD___ADD__RS__RT_:
			slot.type = R_ANAL_OP_TYPE_ADD;
			break;
		case HEX_INS_PD___CMP_EQ__RS___S10_:
		case HEX_INS_PD___CMP_EQ__RS__RT_:
			slot.type = R_ANAL_OP_TYPE_CMP;
			break;
		case HEX_INS_JUMPR_RS:
			slot.type = hi->ops[0].op.reg == 31? R_ANAL_OP_TYPE_RET: R_ANAL_OP_TYPE_RJMP;
			break;
		}
		if (slot.type == R_ANAL_OP_TYPE_JMP) {
			slot.fail = UT64_MAX;
		}
		if (slot.type == R_ANAL_OP_TYPE_CALL) {
			slot.fail = op->addr + op->size;
		}
		if (slot.jump != UT64_MAX || slot.type == R_ANAL_OP_TYPE_RET || slot.type == R_ANAL_OP_TYPE_RJMP) {
			transfers++;
			op->type = transfers == 1? slot.type: R_ANAL_OP_TYPE_UNK;
			op->jump = transfers == 1? slot.jump: UT64_MAX;
			op->fail = transfers == 1? slot.fail: UT64_MAX;
			op->eob = transfers == 1 && slot.type != R_ANAL_OP_TYPE_CALL;
		} else if (count == 1) {
			op->type = slot.type;
		}
		if (pj) {
			hex_slot (pj, hi, &slot, i, producers);
		}
		if (mask & R_ARCH_OP_MASK_DISASM) {
			if (i) {
				r_strbuf_append (&text, " || ");
			}
			r_strbuf_append (&text, *hi->mnem? hi->mnem: "invalid");
		}
	}
	bool modeled = (pj || (mask & R_ARCH_OP_MASK_ESIL)) && hex_lift (op, words, n, producers, mask & R_ARCH_OP_MASK_ESIL);
	if (pj) {
		pj_end (pj);
		pj_kb (pj, "modeled", modeled);
		pj_end (pj);
		pj_end (pj);
		r_strbuf_set (&op->opex, pj_string (pj));
		pj_free (pj);
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = r_strbuf_drain_nofree (&text);
	}
	return true;
}

static char* regs(RArchSession *as) {
	return strdup (
		"=PC	pc\n"
		"=SP	r29\n"
		"=A0	r0\n"
		"=A1	r1\n"
		"=A2	r2\n"
		"=A3	r3\n"
		"=A4	r4\n"
		"=A5	r5\n"
		"=BP	r30\n"
		"=LR	r31\n"
		"=SN	r6\n"
		"=ZF	z\n"
		"=SF	s\n"
		"=OF	ov\n"
		"=CF	cy\n"

		"gpr	r0	.32	0   0\n"
		"gpr	r1	.32	4   0\n"
		"gpr	r2	.32	8   0\n"
		"gpr	r3	.32	12  0\n"
		"gpr	r4	.32	16  0\n"
		"gpr	r5	.32	20  0\n"
		"gpr	r6	.32	24  0\n"
		"gpr	r7	.32	28  0\n"
		"gpr	r8	.32	32  0\n"
		"gpr	r9	.32	36  0\n"
		"gpr	r10	.32	40  0\n"
		"gpr	r11	.32	44  0\n"
		"gpr	r12	.32	48  0\n"
		"gpr	r13	.32	52  0\n"
		"gpr	r14	.32	56  0\n"
		"gpr	r15	.32	60  0\n"
		"gpr	r16	.32	64  0\n"
		"gpr	r17	.32	68  0\n"
		"gpr	r18	.32	72  0\n"
		"gpr	r19	.32	76  0\n"
		"gpr	r20	.32	80  0\n"
		"gpr	r21	.32	84  0\n"
		"gpr	r22	.32	88  0\n"
		"gpr	r23	.32	92  0\n"
		"gpr	r24	.32	96  0\n"
		"gpr	r25	.32	100 0\n"
		"gpr	r26	.32	104 0\n"
		"gpr	r27	.32	108 0\n"
		"gpr	r28	.32	112 0\n"
		"gpr	r29	.32	116 0\n"
		"gpr	r30	.32	120 0\n"
		"gpr	r31	.32	124 0\n"
		"gpr	pc	.32	128 0\n"
		"gpr\tp0\t.8\t136 0\n"
		"gpr\tp1\t.8\t137 0\n"
		"gpr\tp2\t.8\t138 0\n"
		"gpr\tp3\t.8\t139 0\n"

		"gpr	psw .32 132 0\n"
		"gpr	np  .1 132.16 0\n"
		"gpr	ep  .1 132.17 0\n"
		"gpr	ae  .1 132.18 0\n"
		"gpr	id  .1 132.19 0\n"
		"flg	cy  .1 132.28 0\n"
		"flg	ov  .1 132.29 0\n"
		"flg	s   .1 132.30 0\n"
		"flg	z   .1 132.31 0\n");
}
RArchPlugin r_arch_plugin_hexagon = {
	.meta = {
		.name = "hexagon",
		.desc = "Qualcomm Hexagon (QDSP6) V6",
		.author = "pancake,condret,xvilka",
		.license = "LGPL3",
	},
	.regs = regs,
	.arch = "hexagon",
	.bits = 32,
	.info = hex_info,
	.decode = hex_decode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_hexagon,
	.version = R2_VERSION
};
#endif
