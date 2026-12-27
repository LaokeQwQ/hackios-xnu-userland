/*
 * annibale_tweak_filter.h - Cydia Substrate / ElleKit Filter plist evaluator.
 *
 * Semantics (matching Substrate / ElleKit):
 *   - Missing Filter key: universal tweak (matches any non-denylisted process).
 *   - Non-dictionary Filter key: fails closed (false).
 *   - Optional CoreFoundationVersion array ([min] or [min, max)): mandatory
 *     gate checked regardless of Mode. Malformed arrays fail closed.
 *   - Target categories: Bundles, Executables, Classes.
 *     If none of the three is present (used == 0), fails closed (false).
 *   - Mode == "Any": OR across present target categories.
 *   - Default (omitted, "All", or other): AND across all present target categories.
 */
#ifndef ANNIBALE_TWEAK_FILTER_H
#define ANNIBALE_TWEAK_FILTER_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

static inline bool
ann_tweak_cfver_matches(double cf_ver, bool has_min, double min_ver,
    bool has_max, double max_ver)
{
	if (!has_min) {
		return false;
	}
	if (cf_ver < min_ver) {
		return false;
	}
	if (has_max && !(cf_ver < max_ver)) {
		return false;
	}
	return true;
}

static inline bool
ann_tweak_filter_eval_flags(bool has_bundles, bool hit_bundle,
    bool has_execs, bool hit_exec,
    bool has_classes, bool hit_class,
    bool mode_any, bool cfver_ok)
{
	if (!cfver_ok) {
		return false;
	}
	int used = (has_bundles ? 1 : 0) + (has_execs ? 1 : 0) + (has_classes ? 1 : 0);
	if (used == 0) {
		return false; /* fail closed when Filter specifies no target category */
	}
	if (mode_any) {
		return (has_bundles && hit_bundle) ||
		    (has_execs && hit_exec) ||
		    (has_classes && hit_class);
	}
	return (!has_bundles || hit_bundle) &&
	    (!has_execs || hit_exec) &&
	    (!has_classes || hit_class);
}

#if defined(__COREFOUNDATION__) || defined(__COREFOUNDATION_COREFOUNDATION__)

typedef bool (*ann_tweak_has_class_fn)(const char *cls_name, void *ctx);

static inline bool
ann_tweak_cf_array_has_str(CFArrayRef array, const char *want)
{
	if (array == NULL || want == NULL) {
		return false;
	}
	CFIndex count = CFArrayGetCount(array);
	for (CFIndex i = 0; i < count; i++) {
		CFTypeRef item = CFArrayGetValueAtIndex(array, i);
		char text[256];
		if (item != NULL && CFGetTypeID(item) == CFStringGetTypeID() &&
		    CFStringGetCString((CFStringRef)item, text, sizeof(text), kCFStringEncodingUTF8) &&
		    strcmp(text, want) == 0) {
			return true;
		}
	}
	return false;
}

static inline bool
ann_tweak_cf_array_has_class(CFArrayRef array, ann_tweak_has_class_fn has_class_fn, void *ctx)
{
	if (array == NULL || has_class_fn == NULL) {
		return false;
	}
	CFIndex count = CFArrayGetCount(array);
	for (CFIndex i = 0; i < count; i++) {
		CFTypeRef item = CFArrayGetValueAtIndex(array, i);
		char text[256];
		if (item != NULL && CFGetTypeID(item) == CFStringGetTypeID() &&
		    CFStringGetCString((CFStringRef)item, text, sizeof(text), kCFStringEncodingUTF8) &&
		    has_class_fn(text, ctx)) {
			return true;
		}
	}
	return false;
}

static inline CFArrayRef
ann_tweak_cf_filter_array(CFDictionaryRef filter, CFStringRef key)
{
	CFTypeRef value = CFDictionaryGetValue(filter, key);
	if (value != NULL && CFGetTypeID(value) == CFArrayGetTypeID()) {
		return (CFArrayRef)value;
	}
	return NULL;
}

static inline bool
ann_tweak_cf_check_version(CFDictionaryRef filter, double cf_ver)
{
	CFTypeRef raw = CFDictionaryGetValue(filter, CFSTR("CoreFoundationVersion"));
	if (raw == NULL) {
		return true;
	}
	if (CFGetTypeID(raw) != CFArrayGetTypeID()) {
		return false;
	}
	CFArrayRef arr = (CFArrayRef)raw;
	CFIndex n = CFArrayGetCount(arr);
	if (n < 1 || n > 2) {
		return false;
	}
	double vals[2] = { 0.0, 0.0 };
	for (CFIndex i = 0; i < n; i++) {
		CFTypeRef item = CFArrayGetValueAtIndex(arr, i);
		if (item == NULL || CFGetTypeID(item) != CFNumberGetTypeID() ||
		    !CFNumberGetValue((CFNumberRef)item, kCFNumberDoubleType, &vals[i])) {
			return false;
		}
	}
	if (n == 2 && vals[1] <= vals[0]) {
		return false;
	}
	return ann_tweak_cfver_matches(cf_ver, true, vals[0], n == 2, vals[1]);
}

static inline bool
ann_tweak_filter_match_plist(CFDictionaryRef plist, const char *exec_name,
    const char *bundle_id, double cf_ver,
    ann_tweak_has_class_fn has_class_fn, void *ctx)
{
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef filter_raw = CFDictionaryGetValue(plist, CFSTR("Filter"));
	if (filter_raw == NULL) {
		return true; /* no Filter key: universal tweak (denylist already enforced) */
	}
	if (CFGetTypeID(filter_raw) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef filter = (CFDictionaryRef)filter_raw;
	bool cfver_ok = ann_tweak_cf_check_version(filter, cf_ver);
	if (!cfver_ok) {
		return false;
	}

	CFArrayRef bundles = ann_tweak_cf_filter_array(filter, CFSTR("Bundles"));
	CFArrayRef executables = ann_tweak_cf_filter_array(filter, CFSTR("Executables"));
	CFArrayRef classes = ann_tweak_cf_filter_array(filter, CFSTR("Classes"));

	bool hit_bundle = bundles != NULL && ann_tweak_cf_array_has_str(bundles, bundle_id);
	bool hit_exec = executables != NULL && ann_tweak_cf_array_has_str(executables, exec_name);
	bool hit_class = classes != NULL && ann_tweak_cf_array_has_class(classes, has_class_fn, ctx);

	CFTypeRef mode = CFDictionaryGetValue(filter, CFSTR("Mode"));
	bool mode_any = mode != NULL && CFGetTypeID(mode) == CFStringGetTypeID() &&
	    CFStringCompare((CFStringRef)mode, CFSTR("Any"), 0) == kCFCompareEqualTo;

	return ann_tweak_filter_eval_flags(bundles != NULL, hit_bundle,
	    executables != NULL, hit_exec,
	    classes != NULL, hit_class,
	    mode_any, cfver_ok);
}

#endif /* __COREFOUNDATION__ */

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_TWEAK_FILTER_H */
