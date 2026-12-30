/*
 * roothide_shim.c - Minimal RootHide libroothide.dylib compatibility shim.
 *
 * Exports jbroot(const char *path) so RootHide-packaged apps such as Irisin
 * (PackagedArchitecture / JailbreakRoot.swift) can resolve the active
 * .jbroot-<16HEX> directory even before OwnGoal installs the full libroothide.
 * Installed to <jbroot>/usr/lib/libroothide.dylib only when absent, and never
 * overwrites an existing package-provided libroothide.dylib.
 */
#include <dirent.h>
#include <dlfcn.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROOTHIDE_PARENT "/private/var/containers/Bundle/Application"

static bool
roothide_name_valid(const char *name)
{
	if (name == NULL || strncmp(name, ".jbroot-", 8) != 0) {
		return false;
	}
	uint64_t val = 0;
	for (size_t i = 0; i < 16; i++) {
		unsigned char c = (unsigned char)name[8 + i];
		unsigned int nib;
		if (c >= '0' && c <= '9') {
			nib = (unsigned int)(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			nib = (unsigned int)(c - 'a' + 10);
		} else if (c >= 'A' && c <= 'F') {
			nib = (unsigned int)(c - 'A' + 10);
		} else {
			return false;
		}
		val = (val << 4) | nib;
	}
	if (name[24] != '\0' || val == 0) {
		return false;
	}
	uint8_t check = 0;
	for (int shift = 8; shift < 64; shift += 8) {
		check ^= (uint8_t)(val >> shift);
	}
	return check == (uint8_t)val;
}

static bool
extract_jbroot_from_path(const char *p, char *out, size_t cap)
{
	if (p == NULL || out == NULL || cap < 32) {
		return false;
	}
	const char *hit = strstr(p, "/.jbroot-");
	if (hit == NULL) {
		return false;
	}
	const char *name = hit + 1;
	if (strlen(name) < 24) {
		return false;
	}
	char cand[25];
	memcpy(cand, name, 24);
	cand[24] = '\0';
	if (name[24] != '\0' && name[24] != '/') {
		return false;
	}
	if (!roothide_name_valid(cand)) {
		return false;
	}
	size_t root_len = (size_t)(name - p) + 24;
	if (root_len >= cap) {
		return false;
	}
	memcpy(out, p, root_len);
	out[root_len] = '\0';
	return true;
}

static bool
find_jbroot_dir(const char *parent_path, char *out, size_t cap)
{
	DIR *dir = opendir(parent_path);
	if (dir == NULL) {
		return false;
	}
	char found[25] = "";
	int count = 0;
	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (roothide_name_valid(de->d_name)) {
			count++;
			if (count == 1) {
				memcpy(found, de->d_name, 25);
			} else {
				break;
			}
		}
	}
	closedir(dir);
	if (count != 1) {
		return false;
	}
	int n = snprintf(out, cap, "%s/%s", parent_path, found);
	return n > 0 && (size_t)n < cap;
}

static bool
resolve_jbroot_prefix(const char *self_path, const char *parent_path, char *out, size_t cap)
{
	if (self_path != NULL) {
		char real_buf[PATH_MAX];
		const char *cand = realpath(self_path, real_buf) != NULL ? real_buf : self_path;
		if (extract_jbroot_from_path(cand, out, cap)) {
			return true;
		}
	}
	return find_jbroot_dir(parent_path != NULL ? parent_path : ROOTHIDE_PARENT, out, cap);
}

static _Thread_local char g_jbroot_ring[4][PATH_MAX];
static _Thread_local unsigned g_jbroot_slot;

static const char *
format_jbroot_result(const char *prefix, const char *path)
{
	char *dst = g_jbroot_ring[g_jbroot_slot++ & 3u];
	if (path == NULL || path[0] == '\0' || (path[0] == '/' && path[1] == '\0')) {
		snprintf(dst, PATH_MAX, "%s", prefix);
	} else if (path[0] == '/') {
		snprintf(dst, PATH_MAX, "%s%s", prefix, path);
	} else {
		snprintf(dst, PATH_MAX, "%s/%s", prefix, path);
	}
	return dst;
}

__attribute__((visibility("default")))
const char *
jbroot(const char *path)
{
	char prefix[PATH_MAX];
	Dl_info info;
	const char *self_path = (dladdr((const void *)&jbroot, &info) != 0) ? info.dli_fname : NULL;
	if (!resolve_jbroot_prefix(self_path, ROOTHIDE_PARENT, prefix, sizeof(prefix))) {
		return path != NULL ? path : "";
	}
	return format_jbroot_result(prefix, path);
}
