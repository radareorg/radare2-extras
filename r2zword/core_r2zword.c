/* radare - LGPL - Copyright 2026 - poliva */

#include <r_core.h>
#include <r_codemeta.h>
#if R2__UNIX__
#include <sys/stat.h>
#endif

#define ZWORD_MAX_PAGES 256
#define ZWORD_MAX_PREPARE 30

// token kinds and entity kinds as numbered by zword (src/decompile/tokens.rs)
enum {
	ZW_KEYWORD,
	ZW_LOCAL,
	ZW_PARAM,
	ZW_GLOBAL,
	ZW_FUNCTION,
	ZW_IMPORT,
	ZW_LITERAL,
	ZW_STRING,
	ZW_OPERATOR,
	ZW_TYPE,
	ZW_FIELD,
	ZW_LABEL,
	ZW_INTRINSIC,
	ZW_UNKNOWN,
	ZW_PUNCT,
};

#define ZW_FLAG_ENTITY 2
#define ZW_ENTITY_ADDRESS 2

typedef enum {
	MODE_DEFAULT,
	MODE_OFFSET,
	MODE_DISASM,
	MODE_JSON,
	MODE_COMMENTS,
} DecompileMode;

typedef struct {
	char *file;
	char *store;
	ut64 addr;
	st64 shift;
	bool assume_entry;
} ZwordTarget;

typedef struct {
	RCodeMeta *code;
	RStrBuf *text;
	st64 shift;
	size_t hl_end;
} ZwordResult;

static RCoreHelpMessage help_msg_pdw = {
	"Usage: pdw", "[*adjo]", "# zword decompiler plugin (alias: pd:w)",
	"pd:w", "", "# Decompile the function at the current offset with zword",
	"pd:w*", "", "# Decompiled code is returned to r2 as comments",
	"pd:wa", "", "# Side by side two column disasm and decompilation",
	"pd:wd", "", "# Dump the raw JSON reply of a single zword call",
	"pd:wj", "", "# Dump the decompiled function as JSON annotated code",
	"pd:wo", "", "# Decompile the current function side by side with offsets",
	NULL
};

static ut64 json_addr(const RJson *j) {
	if (!j) {
		return UT64_MAX;
	}
	switch (j->type) {
	case R_JSON_INTEGER:
		return j->num.u_value;
	case R_JSON_STRING:
		return r_num_get (NULL, j->str_value);
	default:
		return UT64_MAX;
	}
}

static ut64 json_int(const RJson *j) {
	return (j && j->type == R_JSON_INTEGER)? j->num.u_value: 0;
}

static void add_highlight(ZwordResult *res, size_t start, size_t end, RSyntaxHighlightType type) {
	// codemeta prints highlights in insertion order and needs them sorted and disjoint
	if (start < res->hl_end) {
		return;
	}
	RCodeMetaItem mi = {
		.start = start,
		.end = end,
		.type = R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT,
		.syntax_highlight.type = type,
	};
	r_codemeta_add_item (res->code, &mi);
	res->hl_end = end;
}

static void add_reference(ZwordResult *res, RCodeMetaItemType type, size_t start, size_t end, const char *name, ut64 addr) {
	RCodeMetaItem mi = {
		.start = start,
		.end = end,
		.type = type,
	};
	if (type == R_CODEMETA_TYPE_LOCAL_VARIABLE || type == R_CODEMETA_TYPE_FUNCTION_PARAMETER) {
		mi.variable.name = (char *)name;
	} else {
		mi.reference.name = (char *)name;
		mi.reference.offset = addr;
	}
	r_codemeta_add_item (res->code, &mi);
}

static void add_token(ZwordResult *res, const char *text, size_t textlen, size_t base, const RJson *token) {
	ut64 start = json_int (r_json_item (token, 0));
	ut64 len = json_int (r_json_item (token, 1));
	if (!len || start >= textlen || len > textlen - start) {
		return;
	}
	ut64 kind = json_int (r_json_item (token, 2));
	ut64 flags = json_int (r_json_item (token, 5));
	ut64 addr = UT64_MAX;
	if ((flags & ZW_FLAG_ENTITY) && json_int (r_json_item (token, 6)) == ZW_ENTITY_ADDRESS) {
		addr = json_addr (r_json_item (token, 7));
		if (addr != UT64_MAX) {
			addr += res->shift;
		}
	}
	const size_t s = base + start;
	const size_t e = s + len;
	char *name = r_str_ndup (text + start, len);
	switch (kind) {
	case ZW_KEYWORD:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD);
		break;
	case ZW_LOCAL:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE);
		add_reference (res, R_CODEMETA_TYPE_LOCAL_VARIABLE, s, e, name, 0);
		break;
	case ZW_PARAM:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER);
		add_reference (res, R_CODEMETA_TYPE_FUNCTION_PARAMETER, s, e, name, 0);
		break;
	case ZW_GLOBAL:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE);
		if (addr != UT64_MAX) {
			add_reference (res, R_CODEMETA_TYPE_GLOBAL_VARIABLE, s, e, NULL, addr);
		}
		break;
	case ZW_FUNCTION:
	case ZW_IMPORT:
	case ZW_INTRINSIC:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME);
		if (addr != UT64_MAX) {
			add_reference (res, R_CODEMETA_TYPE_FUNCTION_NAME, s, e, name, addr);
		}
		break;
	case ZW_LITERAL:
	case ZW_STRING:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE);
		if (addr != UT64_MAX) {
			add_reference (res, R_CODEMETA_TYPE_CONSTANT_VARIABLE, s, e, NULL, addr);
		}
		break;
	case ZW_TYPE:
		add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE);
		break;
	case ZW_PUNCT:
		if (r_str_startswith (name, "//") || r_str_startswith (name, "/*")) {
			add_highlight (res, s, e, R_SYNTAX_HIGHLIGHT_TYPE_COMMENT);
		}
		break;
	default:
		break;
	}
	free (name);
}

static void add_line(ZwordResult *res, const RJson *line) {
	const char *text = r_json_get_str (line, "text");
	if (!text) {
		return;
	}
	const size_t base = r_strbuf_length (res->text);
	const size_t textlen = strlen (text);
	r_strbuf_append (res->text, text);
	r_strbuf_append (res->text, "\n");
	const RJson *source = r_json_get (line, "source");
	ut64 addr = source? json_addr (r_json_get (source, "address")): UT64_MAX;
	if (addr != UT64_MAX && textlen > 0) {
		RCodeMetaItem mi = {
			.start = base,
			.end = base + textlen,
			.type = R_CODEMETA_TYPE_OFFSET,
			.offset.offset = addr + res->shift,
		};
		r_codemeta_add_item (res->code, &mi);
	}
	const RJson *tokens = r_json_get (line, "tokens");
	if (tokens && tokens->type == R_JSON_ARRAY) {
		const RJson *token;
		for (token = tokens->children.first; token; token = token->next) {
			add_token (res, text, textlen, base, token);
		}
	}
}

static char *zword_store(RCore *core) {
	const char *store = r_config_get (core->config, "zword.store");
	if (R_STR_ISEMPTY (store)) {
		R_LOG_ERROR ("zword.store is not set");
		return NULL;
	}
	char *path = r_file_abspath (store);
	if (!r_file_is_directory (path)) {
		if (!r_sys_mkdirp (path)) {
			R_LOG_ERROR ("Cannot create the zword store at %s", path);
			free (path);
			return NULL;
		}
#if R2__UNIX__
		// zword refuses stores that other users can read
		chmod (path, 0700);
#endif
	}
	return path;
}

static bool zword_target(RCore *core, ZwordTarget *t) {
	RBinFile *bf = r_bin_cur (core->bin);
	if (!bf || R_STR_ISEMPTY (bf->file) || !r_file_exists (bf->file)) {
		R_LOG_ERROR ("zword needs the binary to be loaded from a file on disk");
		return false;
	}
	t->store = zword_store (core);
	if (!t->store) {
		return false;
	}
	t->file = r_file_abspath (bf->file);
	RBinObject *bo = r_bin_cur_object (core->bin);
	t->shift = bo? bo->baddr_shift: 0;
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_NULL);
	// trust the r2 function start, otherwise let zword find the containing function
	t->assume_entry = fcn != NULL;
	t->addr = (fcn? fcn->addr: core->addr) - t->shift;
	return true;
}

static void zword_target_fini(ZwordTarget *t) {
	free (t->file);
	free (t->store);
}

static char *zword_run(RCore *core, const ZwordTarget *t, ut64 offset) {
	char *bin = r_str_escape_sh (r_config_get (core->config, "zword.bin"));
	char *efile = r_str_escape_sh (t->file);
	char *estore = r_str_escape_sh (t->store);
	char *cmd = r_str_newf ("\"%s\" decompile \"%s\" 0x%" PFMT64x " --evidence --offset %" PFMT64u " --store \"%s\"%s",
		bin, efile, t->addr, offset, estore, t->assume_entry? " --assume-entry": "");
	free (bin);
	free (efile);
	free (estore);
	char *out = NULL;
	char *err = NULL;
	r_sys_cmd_str_full (cmd, NULL, 0, &out, NULL, &err);
	if (R_STR_ISEMPTY (out)) {
		R_FREE (out);
		r_str_trim (err);
		R_LOG_ERROR ("Cannot run zword (%s). Install it with 'r2pm -ci zword' or set zword.bin", R_STR_ISNOTEMPTY (err)? err: cmd);
	}
	free (err);
	free (cmd);
	return out;
}

static double json_progress(const RJson *json) {
	const RJson *progress = r_json_get (r_json_get (json, "preparing"), "progress");
	if (!progress) {
		return 0;
	}
	return (progress->type == R_JSON_DOUBLE)? progress->num.dbl_value: (double)json_int (progress);
}

static bool zword_decompile(RCore *core, const ZwordTarget *t, ZwordResult *res) {
	bool ok = false;
	int preparing = 0;
	int pages = 0;
	ut64 offset = 0;
	r_cons_break_push (core->cons, NULL, NULL);
	for (;;) {
		if (r_cons_is_breaked (core->cons)) {
			R_LOG_WARN ("Interrupted, run pdw again to resume");
			break;
		}
		if (pages >= ZWORD_MAX_PAGES) {
			R_LOG_ERROR ("zword returned more than %d pages", ZWORD_MAX_PAGES);
			break;
		}
		char *out = zword_run (core, t, offset);
		if (!out) {
			break;
		}
		RJson *json = r_json_parsedup (out);
		free (out);
		if (!json) {
			R_LOG_ERROR ("Cannot parse the zword output");
			break;
		}
		const char *status = r_json_get_str (json, "status");
		if (status && !strcmp (status, "preparing")) {
			const double progress = json_progress (json);
			r_json_free (json);
			if (++preparing > ZWORD_MAX_PREPARE) {
				R_LOG_ERROR ("zword is still preparing the function index (%d%%), run pdw again to resume", (int)(progress * 100));
				break;
			}
			R_LOG_INFO ("zword is preparing the function index (%d%%), press ^C to stop", (int)(progress * 100));
			continue;
		}
		if (!status || (strcmp (status, "complete") && strcmp (status, "partial"))) {
			const char *msg = r_json_get_str (json, "message");
			R_LOG_ERROR ("zword: %s", msg? msg: (status? status: "unknown error"));
			r_json_free (json);
			break;
		}
		const RJson *lines = r_json_get (json, "lines");
		if (lines && lines->type == R_JSON_ARRAY) {
			const RJson *line;
			for (line = lines->children.first; line; line = line->next) {
				add_line (res, line);
			}
		}
		pages++;
		const RJson *next = r_json_get (json, "next_offset");
		const bool last = !next || next->type == R_JSON_NULL;
		const ut64 next_offset = (next && next->type == R_JSON_INTEGER)? next->num.u_value: 0;
		r_json_free (json);
		if (last) {
			ok = true;
			break;
		}
		if (next_offset <= offset) {
			R_LOG_ERROR ("zword returned an invalid next page offset");
			break;
		}
		offset = next_offset;
	}
	r_cons_break_pop (core->cons);
	return ok;
}

static void zword_raw(RCore *core) {
	ZwordTarget t = { 0 };
	char *out = zword_target (core, &t)? zword_run (core, &t, 0): NULL;
	const bool ok = out != NULL;
	if (ok) {
		r_cons_print (core->cons, out);
		if (!r_str_endswith (out, "\n")) {
			r_cons_newline (core->cons);
		}
		free (out);
	}
	zword_target_fini (&t);
	r_core_return_code (core, ok? 0: 1);
}

static void zword_cmd(RCore *core, DecompileMode mode) {
	ZwordTarget t = { 0 };
	if (!zword_target (core, &t)) {
		r_core_return_code (core, 1);
		return;
	}
	ZwordResult res = {
		.code = r_codemeta_new (""),
		.text = r_strbuf_new (""),
		.shift = t.shift,
	};
	const bool ok = zword_decompile (core, &t, &res);
	zword_target_fini (&t);
	free (res.code->code);
	res.code->code = r_strbuf_drain (res.text);
	if (ok) {
		RVecCodeMetaOffset *offsets = NULL;
		char *s = NULL;
		switch (mode) {
		case MODE_JSON:
			s = r_codemeta_print_json (res.code);
			break;
		case MODE_COMMENTS:
			s = r_codemeta_print_comment_cmds (res.code);
			break;
		case MODE_OFFSET:
			offsets = r_codemeta_line_offsets (res.code);
			s = r_codemeta_print2 (res.code, offsets, core->anal);
			break;
		case MODE_DISASM:
			offsets = r_codemeta_line_offsets (res.code);
			s = r_codemeta_print_disasm (res.code, offsets, core->anal);
			break;
		default:
			s = r_codemeta_print2 (res.code, NULL, core->anal);
			break;
		}
		RVecCodeMetaOffset_free (offsets);
		if (s) {
			r_cons_print (core->cons, s);
			if (mode == MODE_JSON) {
				r_cons_newline (core->cons);
			}
			free (s);
		}
	}
	r_codemeta_free (res.code);
	r_core_return_code (core, ok? 0: 1);
}

static void zword_subcmd(RCore *core, const char *input) {
	switch (*input) {
	case '\0':
		zword_cmd (core, MODE_DEFAULT);
		break;
	case '*':
		zword_cmd (core, MODE_COMMENTS);
		break;
	case 'a':
		zword_cmd (core, MODE_DISASM);
		break;
	case 'd':
		zword_raw (core);
		break;
	case 'j':
		zword_cmd (core, MODE_JSON);
		break;
	case 'o':
		zword_cmd (core, MODE_OFFSET);
		break;
	default:
		r_cons_cmd_help (core->cons, help_msg_pdw);
		break;
	}
}

static bool r2zword_call(RCorePluginSession *cps, const char *input) {
	RCore *core = cps->core;
	if (!strcmp (input, "pd:?")) {
		r_cons_cmd_help_match (core->cons, help_msg_pdw, "pd:w", 0, false);
		// let the other decompiler plugins list their commands too
		return false;
	}
	if (r_str_startswith (input, "pd:w")) {
		zword_subcmd (core, input + strlen ("pd:w"));
		return true;
	}
	if (r_str_startswith (input, "pdw")) {
		zword_subcmd (core, input + strlen ("pdw"));
		return true;
	}
	return false;
}

static bool r2zword_init(RCorePluginSession *cps) {
	RConfig *cfg = cps->core->config;
	r_config_lock (cfg, false);
	RConfigNode *node = r_config_set (cfg, "zword.bin", "zword");
	r_config_node_desc (node, "path to the zword executable");
	char *store = r_xdg_cachedir ("zword");
	node = r_config_set (cfg, "zword.store", r_str_get (store));
	r_config_node_desc (node, "directory where zword keeps its analysis store");
	free (store);
	r_config_lock (cfg, true);
	return true;
}

static bool r2zword_fini(RCorePluginSession *cps) {
	RCore *core = cps->core;
	// r_core_fini frees the config before it unloads the core plugins
	if (core->config) {
		r_config_rm (core->config, "zword.bin");
		r_config_rm (core->config, "zword.store");
	}
	return true;
}

RCorePlugin r_core_plugin_r2zword = {
	.meta = {
		.name = "r2zword",
		.desc = "zword decompiler integration (pdw)",
		.license = "LGPL-3.0-only",
		.author = "poliva",
	},
	.init = r2zword_init,
	.fini = r2zword_fini,
	.call = r2zword_call,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_r2zword,
	.version = R2_VERSION,
	.abiversion = R2_ABIVERSION
};
#endif
