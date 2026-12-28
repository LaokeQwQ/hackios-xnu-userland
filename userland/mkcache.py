#!/usr/bin/env python3
"""The launchd cache for iOS 26: mkcache.py APPLE_CACHE JOBS_DIR OUT

Outside the restore environment iOS 26's launchd takes its jobs from /System/Library/xpc/launchd.plist,
which the boot task launchd_cache_loader hands to it, and reads no LaunchDaemons directory. The cache
is a dictionary: "LaunchDaemons" maps each job plist's path to its contents; the other keys
(AppExtensions, Symlinks, SystemLibraryTreeState ...) are taken over from Apple's cache unchanged.
Its LaunchDaemons are replaced here by the jobs of JOBS_DIR (mkjobs.py's output), preserving the native
LaunchAngels cache keys even when all plists share one staging directory. The cache is unsigned;
launchd_cache_loader passes it on without checking only with the boot-arg launchd_unsecure_cache.
"""
import os, plistlib, sys

apple, jobs, out = sys.argv[1:]
with open(apple, 'rb') as f:
    cache = plistlib.load(f)
stock = cache.get('LaunchDaemons', {})
JETSAM_PROPERTIES_PREFIX = 'com.apple.jetsamproperties.'

cache['LaunchDaemons'] = {}
for name in sorted(os.listdir(jobs)):
    if name.endswith('.plist') and not name.startswith(JETSAM_PROPERTIES_PREFIX):
        with open(os.path.join(jobs, name), 'rb') as f:
            job = plistlib.load(f)
        # RunningBoard uses the cache path to decide whether a service can
        # present an angel scene. A custom job must not inherit a native
        # class just because it reuses a filename. Match mkjobs' precedence
        # and leave jobs with custom launch semantics (e.g. PosterBoard)
        # in the daemon class.
        daemon = f'/System/Library/LaunchDaemons/{name}'
        angel = f'/System/Library/LaunchAngels/{name}'
        entry = stock.get(angel)
        is_angel = (daemon not in stock and isinstance(entry, dict) and
                    job.get('Label') and entry.get('Label') == job['Label'] and
                    entry.get('MachServices') == job.get('MachServices'))
        cache['LaunchDaemons'][angel if is_angel else daemon] = job
with open(out, 'wb') as f:
    plistlib.dump(cache, f, fmt=plistlib.FMT_BINARY)
print(f'mkcache.py: {len(cache["LaunchDaemons"])} jobs in {out}')
