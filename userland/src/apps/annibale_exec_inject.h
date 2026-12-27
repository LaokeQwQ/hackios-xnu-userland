/*
 * annibale_exec_inject.h - Dynamic kern.exec_inject target management for
 * rootless tweaks in annibale-settingsd.
 *
 * Scans enabled tweak Filter plists (Executables + Bundles resolved against
 * installed app Info.plist files), enforces the critical process denylist,
 * deduplicates and sorts target executable names, and maintains a single
 * "; /annibale/lib/libannibale-tweaks.dylib <targets>" clause in
 * kern.exec_inject strictly within the 4094-byte kernel buffer budget.
 */
#ifndef ANNIBALE_EXEC_INJECT_H
#define ANNIBALE_EXEC_INJECT_H

#include "annibale_safemode.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(ANN_EXEC_INJECT_USE_CF) || !defined(ANN_SETTINGSD_NO_DARWIN_IO)
#define ANN_EXEC_INJECT_HAS_CF 1
#include <CoreFoundation/CoreFoundation.h>
#include "../inject/annibale_tweak_filter.h"
#else
#include "../inject/annibale_tweak_filter.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ANN_EXEC_INJECT_SYSCTL      "kern.exec_inject"
#define ANN_TWEAKS_DYLIB_PATH       "/annibale/lib/libannibale-tweaks.dylib"
#define ANN_EXEC_INJECT_MAX_LEN     4094u
#define ANN_EXEC_INJECT_MAX_TARGETS 128u
#define ANN_EXEC_INJECT_MAX_BUNDLES 128u
#define ANN_EXEC_INJECT_TOKEN_MAX   128u
#define ANN_EXEC_INJECT_PLIST_CAP   (256u * 1024u)

struct ann_exec_inject_scan_opts {
	char app_dir_0[256];      /* e.g. /Applications */
	char app_dir_1[256];      /* e.g. /System/Applications */
	char container_root[256]; /* e.g. /private/var/containers/Bundle/Application */
	double cf_version;        /* 0 => use kCFCoreFoundationVersionNumber or skip */
};

static inline void
ann_exec_inject_opts_init_default(struct ann_exec_inject_scan_opts *opts)
{
	if (opts == NULL) {
		return;
	}
	memset(opts, 0, sizeof(*opts));
	snprintf(opts->app_dir_0, sizeof(opts->app_dir_0), "%s", "/Applications");
	snprintf(opts->app_dir_1, sizeof(opts->app_dir_1), "%s", "/System/Applications");
	snprintf(opts->container_root, sizeof(opts->container_root), "%s",
	    "/private/var/containers/Bundle/Application");
#ifdef ANN_EXEC_INJECT_HAS_CF
	opts->cf_version = kCFCoreFoundationVersionNumber;
#else
	opts->cf_version = 0.0;
#endif
}

static inline bool
ann_exec_inject_token_valid(const char *tok)
{
	if (tok == NULL || tok[0] == '\0') {
		return false;
	}
	size_t len = strlen(tok);
	if (len >= ANN_EXEC_INJECT_TOKEN_MAX) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)tok[i];
		if (c < 0x21 || c > 0x7e || c == ';' || c == ':' || c == '/') {
			return false;
		}
	}
	return true;
}

static inline bool
ann_exec_inject_str_list_add(char list[][ANN_EXEC_INJECT_TOKEN_MAX],
    size_t max_items, size_t *count, const char *val)
{
	if (val == NULL || val[0] == '\0' || *count >= max_items) {
		return false;
	}
	size_t len = strlen(val);
	if (len >= ANN_EXEC_INJECT_TOKEN_MAX) {
		return false;
	}
	for (size_t i = 0; i < *count; i++) {
		if (strcmp(list[i], val) == 0) {
			return false;
		}
	}
	memcpy(list[*count], val, len + 1);
	(*count)++;
	return true;
}

static inline int
ann_exec_inject_cmp_tok(const void *a, const void *b)
{
	return strcmp((const char *)a, (const char *)b);
}

/*
 * Strip every ";"-separated clause whose first token equals lib_path,
 * preserving all other clauses verbatim.
 */
static inline int
ann_exec_inject_strip_clause(const char *cur, const char *lib_path,
    char *out, size_t cap)
{
	if (out == NULL || cap == 0 || lib_path == NULL || lib_path[0] == '\0') {
		return EINVAL;
	}
	out[0] = '\0';
	if (cur == NULL || cur[0] == '\0') {
		return 0;
	}
	size_t lib_len = strlen(lib_path);
	size_t pos = 0;
	const char *p = cur;

	while (*p != '\0') {
		while (*p == ' ' || *p == '\t' || *p == ';') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		const char *clause_start = p;
		while (*p != '\0' && *p != ';') {
			p++;
		}
		const char *clause_end = p;
		while (clause_end > clause_start &&
		    (clause_end[-1] == ' ' || clause_end[-1] == '\t')) {
			clause_end--;
		}
		if (clause_end == clause_start) {
			continue;
		}
		const char *tok_end = clause_start;
		while (tok_end < clause_end && *tok_end != ' ' && *tok_end != '\t') {
			tok_end++;
		}
		size_t tok_len = (size_t)(tok_end - clause_start);
		if (tok_len == lib_len && memcmp(clause_start, lib_path, lib_len) == 0) {
			continue; /* strip managed clause */
		}
		size_t clen = (size_t)(clause_end - clause_start);
		size_t sep = (pos > 0) ? 2u : 0u;
		if (pos + sep + clen >= cap) {
			return EOVERFLOW;
		}
		if (sep == 2u) {
			out[pos++] = ';';
			out[pos++] = ' ';
		}
		memcpy(out + pos, clause_start, clen);
		pos += clen;
		out[pos] = '\0';
	}
	return 0;
}

/*
 * Rebuild kern.exec_inject by stripping any previous lib_path clause and
 * appending a single "; <lib_path> <t0> <t1> ..." clause for all valid,
 * non-denylisted targets that fit strictly within ANN_EXEC_INJECT_MAX_LEN.
 */
static inline int
ann_exec_inject_build(const char *cur, const char *lib_path,
    const char *const *targets, size_t ntargets,
    char *out, size_t cap, size_t *out_emitted)
{
	if (out_emitted != NULL) {
		*out_emitted = 0;
	}
	if (out == NULL || cap < 2 || lib_path == NULL || lib_path[0] == '\0') {
		return EINVAL;
	}
	size_t max_len = (cap - 1u < ANN_EXEC_INJECT_MAX_LEN) ? (cap - 1u) : ANN_EXEC_INJECT_MAX_LEN;
	int rc = ann_exec_inject_strip_clause(cur, lib_path, out, max_len + 1u);
	if (rc != 0) {
		return rc;
	}
	if (targets == NULL || ntargets == 0) {
		return 0;
	}

	char dedup[ANN_EXEC_INJECT_MAX_TARGETS][ANN_EXEC_INJECT_TOKEN_MAX];
	size_t ndedup = 0;
	for (size_t i = 0; i < ntargets && ndedup < ANN_EXEC_INJECT_MAX_TARGETS; i++) {
		const char *t = targets[i];
		if (!ann_exec_inject_token_valid(t) || ann_sm_is_process_denylisted(t)) {
			continue;
		}
		(void)ann_exec_inject_str_list_add(dedup, ANN_EXEC_INJECT_MAX_TARGETS, &ndedup, t);
	}
	if (ndedup == 0) {
		return 0;
	}
	if (ndedup > 1) {
		qsort(dedup, ndedup, sizeof(dedup[0]), ann_exec_inject_cmp_tok);
	}

	size_t base_len = strlen(out);
	size_t lib_len = strlen(lib_path);
	size_t prefix_len = (base_len > 0 ? 2u : 0u) + lib_len;
	size_t first_len = strlen(dedup[0]);
	if (base_len + prefix_len + 1u + first_len > max_len) {
		return 0; /* no room for even one complete target; preserve base_conf intact */
	}

	size_t pos = base_len;
	if (base_len > 0) {
		out[pos++] = ';';
		out[pos++] = ' ';
	}
	memcpy(out + pos, lib_path, lib_len);
	pos += lib_len;

	size_t emitted = 0;
	for (size_t i = 0; i < ndedup; i++) {
		size_t tlen = strlen(dedup[i]);
		if (pos + 1u + tlen > max_len) {
			break; /* stop cleanly before exceeding budget */
		}
		out[pos++] = ' ';
		memcpy(out + pos, dedup[i], tlen);
		pos += tlen;
		emitted++;
	}
	out[pos] = '\0';
	if (out_emitted != NULL) {
		*out_emitted = emitted;
	}
	return 0;
}

static inline uint8_t *
ann_exec_inject_read_file_nofollow(const char *path, size_t max_bytes, size_t *out_len)
{
	if (out_len != NULL) {
		*out_len = 0;
	}
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return NULL;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (size_t)st.st_size > max_bytes) {
		close(fd);
		return NULL;
	}
	size_t sz = (size_t)st.st_size;
	uint8_t *buf = (uint8_t *)malloc(sz + 1u);
	if (buf == NULL) {
		close(fd);
		return NULL;
	}
	size_t got = 0;
	while (got < sz) {
		ssize_t n = read(fd, buf + got, sz - got);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			free(buf);
			close(fd);
			return NULL;
		}
		if (n == 0) {
			break;
		}
		got += (size_t)n;
	}
	close(fd);
	if (got == 0) {
		free(buf);
		return NULL;
	}
	buf[got] = '\0';
	if (out_len != NULL) {
		*out_len = got;
	}
	return buf;
}

#ifdef ANN_EXEC_INJECT_HAS_CF

static inline void
ann_exec_inject_parse_tweak_plist(const char *path, double cf_ver,
    char execs[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_execs, size_t *nexecs,
    char bundles[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_bundles, size_t *nbundles)
{
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, 65536u, &len);
	if (buf == NULL) {
		return;
	}
	CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, buf, (CFIndex)len,
	    kCFAllocatorNull);
	if (data == NULL) {
		free(buf);
		return;
	}
	CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
	    kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	free(buf);
	if (plist == NULL) {
		return;
	}
	if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		CFRelease(plist);
		return;
	}
	CFTypeRef fraw = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Filter"));
	if (fraw == NULL || CFGetTypeID(fraw) != CFDictionaryGetTypeID()) {
		CFRelease(plist);
		return;
	}
	CFDictionaryRef filter = (CFDictionaryRef)fraw;
	if (cf_ver > 0.0 && !ann_tweak_cf_check_version(filter, cf_ver)) {
		CFRelease(plist);
		return;
	}
	CFArrayRef ex_arr = ann_tweak_cf_filter_array(filter, CFSTR("Executables"));
	if (ex_arr != NULL) {
		CFIndex n = CFArrayGetCount(ex_arr);
		for (CFIndex i = 0; i < n; i++) {
			CFTypeRef item = CFArrayGetValueAtIndex(ex_arr, i);
			char tok[ANN_EXEC_INJECT_TOKEN_MAX];
			if (item != NULL && CFGetTypeID(item) == CFStringGetTypeID() &&
			    CFStringGetCString((CFStringRef)item, tok, sizeof(tok), kCFStringEncodingUTF8) &&
			    ann_exec_inject_token_valid(tok) && !ann_sm_is_process_denylisted(tok)) {
				(void)ann_exec_inject_str_list_add(execs, max_execs, nexecs, tok);
			}
		}
	}
	CFArrayRef bn_arr = ann_tweak_cf_filter_array(filter, CFSTR("Bundles"));
	if (bn_arr != NULL) {
		CFIndex n = CFArrayGetCount(bn_arr);
		for (CFIndex i = 0; i < n; i++) {
			CFTypeRef item = CFArrayGetValueAtIndex(bn_arr, i);
			char bid[ANN_EXEC_INJECT_TOKEN_MAX];
			if (item != NULL && CFGetTypeID(item) == CFStringGetTypeID() &&
			    CFStringGetCString((CFStringRef)item, bid, sizeof(bid), kCFStringEncodingUTF8) &&
			    bid[0] != '\0') {
				(void)ann_exec_inject_str_list_add(bundles, max_bundles, nbundles, bid);
			}
		}
	}
	CFRelease(plist);
}

static inline bool
ann_exec_inject_read_info_plist(const char *path,
    char *out_bid, size_t bid_cap, char *out_exec, size_t exec_cap)
{
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, ANN_EXEC_INJECT_PLIST_CAP, &len);
	if (buf == NULL) {
		return false;
	}
	CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, buf, (CFIndex)len,
	    kCFAllocatorNull);
	if (data == NULL) {
		free(buf);
		return false;
	}
	CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
	    kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	free(buf);
	if (plist == NULL) {
		return false;
	}
	bool ok = false;
	if (CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
		CFDictionaryRef d = (CFDictionaryRef)plist;
		CFTypeRef id_ref = CFDictionaryGetValue(d, CFSTR("CFBundleIdentifier"));
		CFTypeRef ex_ref = CFDictionaryGetValue(d, CFSTR("CFBundleExecutable"));
		if (id_ref != NULL && CFGetTypeID(id_ref) == CFStringGetTypeID() &&
		    ex_ref != NULL && CFGetTypeID(ex_ref) == CFStringGetTypeID() &&
		    CFStringGetCString((CFStringRef)id_ref, out_bid, (CFIndex)bid_cap, kCFStringEncodingUTF8) &&
		    CFStringGetCString((CFStringRef)ex_ref, out_exec, (CFIndex)exec_cap, kCFStringEncodingUTF8)) {
			ok = (out_bid[0] != '\0' && out_exec[0] != '\0');
		}
	}
	CFRelease(plist);
	return ok;
}

#else /* Pure-C minimal XML plist fallback for non-CF host harnesses */

static inline const char *
ann_xml_find_key_value(const char *xml, const char *key)
{
	char pat[160];
	int n = snprintf(pat, sizeof(pat), "<key>%s</key>", key);
	if (n <= 0 || (size_t)n >= sizeof(pat)) {
		return NULL;
	}
	const char *p = strstr(xml, pat);
	if (p == NULL) {
		return NULL;
	}
	p += (size_t)n;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
		p++;
	}
	return p;
}

static inline bool
ann_xml_read_string_after(const char *p, char *out, size_t cap)
{
	if (p == NULL || strncmp(p, "<string>", 8) != 0) {
		return false;
	}
	p += 8;
	const char *end = strstr(p, "</string>");
	if (end == NULL || end <= p || (size_t)(end - p) >= cap) {
		return false;
	}
	memcpy(out, p, (size_t)(end - p));
	out[end - p] = '\0';
	return true;
}

static inline void
ann_xml_collect_array_strings(const char *p,
    char list[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_items, size_t *count,
    bool check_exec)
{
	if (p == NULL || strncmp(p, "<array>", 7) != 0) {
		return;
	}
	const char *arr_end = strstr(p, "</array>");
	if (arr_end == NULL) {
		return;
	}
	const char *cur = p + 7;
	while (cur < arr_end) {
		const char *s = strstr(cur, "<string>");
		if (s == NULL || s >= arr_end) {
			break;
		}
		s += 8;
		const char *e = strstr(s, "</string>");
		if (e == NULL || e > arr_end) {
			break;
		}
		size_t slen = (size_t)(e - s);
		if (slen > 0 && slen < ANN_EXEC_INJECT_TOKEN_MAX) {
			char tok[ANN_EXEC_INJECT_TOKEN_MAX];
			memcpy(tok, s, slen);
			tok[slen] = '\0';
			if (!check_exec ||
			    (ann_exec_inject_token_valid(tok) && !ann_sm_is_process_denylisted(tok))) {
				(void)ann_exec_inject_str_list_add(list, max_items, count, tok);
			}
		}
		cur = e + 9;
	}
}

static inline bool
ann_xml_check_cfver(const char *xml, double cf_ver)
{
	const char *p = ann_xml_find_key_value(xml, "CoreFoundationVersion");
	if (p == NULL) {
		return true;
	}
	if (strncmp(p, "<array>", 7) != 0) {
		return false;
	}
	const char *arr_end = strstr(p, "</array>");
	if (arr_end == NULL) {
		return false;
	}
	double vals[2] = { 0.0, 0.0 };
	int n = 0;
	const char *cur = p + 7;
	while (cur < arr_end) {
		while (cur < arr_end && *cur != '<') {
			cur++;
		}
		if (cur >= arr_end) {
			break;
		}
		const char *val_start = NULL;
		const char *close_tag = NULL;
		if (strncmp(cur, "<real>", 6) == 0) {
			val_start = cur + 6;
			close_tag = "</real>";
		} else if (strncmp(cur, "<integer>", 9) == 0) {
			val_start = cur + 9;
			close_tag = "</integer>";
		} else {
			return false;
		}
		const char *e = strstr(val_start, close_tag);
		if (e == NULL || e > arr_end || n >= 2) {
			return false;
		}
		char num[64];
		size_t nlen = (size_t)(e - val_start);
		if (nlen == 0 || nlen >= sizeof(num)) {
			return false;
		}
		memcpy(num, val_start, nlen);
		num[nlen] = '\0';
		char *endp = NULL;
		vals[n] = strtod(num, &endp);
		if (endp == num || *endp != '\0') {
			return false;
		}
		n++;
		cur = e + strlen(close_tag);
	}
	if (n < 1 || (n == 2 && vals[1] <= vals[0])) {
		return false;
	}
	return ann_tweak_cfver_matches(cf_ver, true, vals[0], n == 2, vals[1]);
}

static inline void
ann_exec_inject_parse_tweak_plist(const char *path, double cf_ver,
    char execs[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_execs, size_t *nexecs,
    char bundles[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_bundles, size_t *nbundles)
{
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, 65536u, &len);
	if (buf == NULL) {
		return;
	}
	const char *xml = (const char *)buf;
	const char *f = ann_xml_find_key_value(xml, "Filter");
	if (f == NULL || strncmp(f, "<dict>", 6) != 0) {
		free(buf);
		return;
	}
	if (cf_ver > 0.0 && !ann_xml_check_cfver(f, cf_ver)) {
		free(buf);
		return;
	}
	ann_xml_collect_array_strings(ann_xml_find_key_value(f, "Executables"),
	    execs, max_execs, nexecs, true);
	ann_xml_collect_array_strings(ann_xml_find_key_value(f, "Bundles"),
	    bundles, max_bundles, nbundles, false);
	free(buf);
}

static inline bool
ann_exec_inject_read_info_plist(const char *path,
    char *out_bid, size_t bid_cap, char *out_exec, size_t exec_cap)
{
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, ANN_EXEC_INJECT_PLIST_CAP, &len);
	if (buf == NULL) {
		return false;
	}
	const char *xml = (const char *)buf;
	bool ok = ann_xml_read_string_after(ann_xml_find_key_value(xml, "CFBundleIdentifier"),
	    out_bid, bid_cap) &&
	    ann_xml_read_string_after(ann_xml_find_key_value(xml, "CFBundleExecutable"),
	        out_exec, exec_cap);
	free(buf);
	return ok;
}

#endif /* ANN_EXEC_INJECT_HAS_CF */

static inline void
ann_exec_inject_resolve_bundles_in_dir(const char *dir_path,
    char bundles[][ANN_EXEC_INJECT_TOKEN_MAX], size_t nbundles,
    char execs[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_execs, size_t *nexecs)
{
	if (dir_path == NULL || dir_path[0] == '\0' || nbundles == 0) {
		return;
	}
	DIR *dir = opendir(dir_path);
	if (dir == NULL) {
		return;
	}
	struct dirent *de;
	while ((de = readdir(dir)) != NULL && *nexecs < max_execs) {
		size_t nlen = strlen(de->d_name);
		if (nlen <= 4 || strcmp(de->d_name + nlen - 4, ".app") != 0) {
			continue;
		}
		char info_path[768];
		int n = snprintf(info_path, sizeof(info_path), "%s/%s/Info.plist", dir_path, de->d_name);
		if (n < 0 || (size_t)n >= sizeof(info_path)) {
			continue;
		}
		char bid[ANN_EXEC_INJECT_TOKEN_MAX];
		char exe[ANN_EXEC_INJECT_TOKEN_MAX];
		if (!ann_exec_inject_read_info_plist(info_path, bid, sizeof(bid), exe, sizeof(exe))) {
			continue;
		}
		for (size_t i = 0; i < nbundles; i++) {
			if (strcmp(bundles[i], bid) == 0) {
				if (ann_exec_inject_token_valid(exe) && !ann_sm_is_process_denylisted(exe)) {
					(void)ann_exec_inject_str_list_add(execs, max_execs, nexecs, exe);
				}
				break;
			}
		}
	}
	closedir(dir);
}

static inline void
ann_exec_inject_resolve_bundles_in_containers(const char *container_root,
    char bundles[][ANN_EXEC_INJECT_TOKEN_MAX], size_t nbundles,
    char execs[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_execs, size_t *nexecs)
{
	if (container_root == NULL || container_root[0] == '\0' || nbundles == 0) {
		return;
	}
	DIR *root = opendir(container_root);
	if (root == NULL) {
		return;
	}
	struct dirent *de;
	while ((de = readdir(root)) != NULL && *nexecs < max_execs) {
		if (de->d_name[0] == '.') {
			continue;
		}
		char sub[640];
		int n = snprintf(sub, sizeof(sub), "%s/%s", container_root, de->d_name);
		if (n < 0 || (size_t)n >= sizeof(sub)) {
			continue;
		}
		struct stat st;
		if (lstat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) {
			continue;
		}
		ann_exec_inject_resolve_bundles_in_dir(sub, bundles, nbundles, execs, max_execs, nexecs);
	}
	closedir(root);
}

/*
 * Scan enabled tweak directories under jb_paths->store_dir for .plist files
 * paired with regular .dylib files and collect non-denylisted target executables.
 */
static inline void
ann_exec_inject_collect_targets(const struct ann_jb_paths *jb_paths,
    const struct ann_exec_inject_scan_opts *opts,
    char out_targets[][ANN_EXEC_INJECT_TOKEN_MAX], size_t max_targets, size_t *out_count)
{
	if (out_count != NULL) {
		*out_count = 0;
	}
	if (jb_paths == NULL || out_targets == NULL || max_targets == 0 || out_count == NULL) {
		return;
	}
	struct ann_exec_inject_scan_opts def_opts;
	if (opts == NULL) {
		ann_exec_inject_opts_init_default(&def_opts);
		opts = &def_opts;
	}

	const char *rels[2] = { ANN_JB_TWEAKS_DIR_REL, ANN_JB_SUBSTRATE_DIR_REL };
	char bundles[ANN_EXEC_INJECT_MAX_BUNDLES][ANN_EXEC_INJECT_TOKEN_MAX];
	size_t nbundles = 0;

	for (size_t d = 0; d < 2; d++) {
		char dir_path[640];
		int n = snprintf(dir_path, sizeof(dir_path), "%s/%s", jb_paths->store_dir, rels[d]);
		if (n < 0 || (size_t)n >= sizeof(dir_path)) {
			continue;
		}
		struct stat dst;
		if (d > 0 && lstat(dir_path, &dst) == 0 && S_ISLNK(dst.st_mode)) {
			continue; /* symlink to TweakInject: already scanned */
		}
		DIR *dir = opendir(dir_path);
		if (dir == NULL) {
			continue;
		}
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			size_t len = strlen(de->d_name);
			if (len < 7 || strcmp(de->d_name + len - 6, ".plist") != 0) {
				continue;
			}
			char plist_path[768], dylib_path[768];
			int pn = snprintf(plist_path, sizeof(plist_path), "%s/%s", dir_path, de->d_name);
			int dn = snprintf(dylib_path, sizeof(dylib_path), "%s/%.*s.dylib",
			    dir_path, (int)(len - 6), de->d_name);
			if (pn < 0 || (size_t)pn >= sizeof(plist_path) ||
			    dn < 0 || (size_t)dn >= sizeof(dylib_path)) {
				continue;
			}
			struct stat st;
			if (stat(dylib_path, &st) != 0 || !S_ISREG(st.st_mode)) {
				continue;
			}
			ann_exec_inject_parse_tweak_plist(plist_path, opts->cf_version,
			    out_targets, max_targets, out_count,
			    bundles, ANN_EXEC_INJECT_MAX_BUNDLES, &nbundles);
		}
		closedir(dir);
	}

	if (nbundles > 0 && *out_count < max_targets) {
		ann_exec_inject_resolve_bundles_in_dir(opts->app_dir_0,
		    bundles, nbundles, out_targets, max_targets, out_count);
		ann_exec_inject_resolve_bundles_in_dir(opts->app_dir_1,
		    bundles, nbundles, out_targets, max_targets, out_count);
		char jb_apps[640];
		int n = snprintf(jb_apps, sizeof(jb_apps), "%s/Applications", jb_paths->store_dir);
		if (n > 0 && (size_t)n < sizeof(jb_apps)) {
			ann_exec_inject_resolve_bundles_in_dir(jb_apps,
			    bundles, nbundles, out_targets, max_targets, out_count);
		}
		ann_exec_inject_resolve_bundles_in_containers(opts->container_root,
		    bundles, nbundles, out_targets, max_targets, out_count);
	}

	if (*out_count > 1) {
		qsort(out_targets, *out_count, sizeof(out_targets[0]), ann_exec_inject_cmp_tok);
	}
}

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_EXEC_INJECT_H */
