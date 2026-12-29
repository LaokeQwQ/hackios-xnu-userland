// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_anisetted.mm -- Redmi K90 (annibale) native on-device loopback Anisette
 * HTTP daemon (127.0.0.1:6969).
 *
 * Uses clean-room MIT apple-auth v0.1.6 (C++20 ADI provisioning/OTP) + MbedTLS
 * crypto, zero proprietary Apple binaries, zero CPU emulation, zero external VM.
 * Supports iOS platform=3 + Mac platform=1 auto-detect, Store V1 /md*, Store
 * V1.5 /store*, /kbsync, clean-room SEP-free Self-2FA GET /login_code, and
 * Phase A FairPlay auto-enroll (/v1/fairplay/auto_enroll, /v1/fairplay/enroll_status).
 */
#import <Foundation/Foundation.h>
#include <Security/Security.h>
#include <apple_auth/core.hpp>
#include <apple_auth/store_core.hpp>
#include "annibale_anisette_util.h"
#include "annibale_fp_enroll.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#endif

extern char **environ;

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#define RW_ANI_DEFAULT_PORT      6969u
#define RW_ANI_HAKIOS_DIR        ANNIBALE_HAKIOS_DIR
#define RW_ANI_DEFAULT_STATE_DIR "/private/var/hakios/adi"
#define RW_ANI_PLATFORM_PATH     ANNIBALE_ADI_PLATFORM_PATH
#define RW_ANI_PROFILE_NAME      "adi.pb"
#define RW_ANI_STORE_PROF_NAME   "adi.pb"
#define RW_ANI_PROV_USER_AGENT   "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"
#define RW_ANI_PROV_APP_NAME     "Setup"
#define RW_ANI_STORE_USER_AGENT  "Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"
#define RW_ANI_STORE_FINISH_URL  "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
#define RW_ANI_DEFAULT_RINFO     "17106176"

#include "annibale_anisetted_core.inc"
#include "annibale_anisetted_adi.inc"

/* ============================================================================
 * Zero-Power Event-Driven FairPlay Auto-Decryptor (kqueue EVFILT_VNODE)
 * ============================================================================ */

struct FairPlayAutoDecrypt {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	pthread_mutex_t scan_mu = PTHREAD_MUTEX_INITIALIZER;
	pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
	std::string cred_dir = RW_FPDEC_CRED_DIR_DEFAULT;
	std::string apps_root = RW_FPDEC_APPS_ROOT_DEFAULT;
	std::string fpdec_bin = RW_FPDEC_BIN_DEFAULT;
	std::string ldid_bin = RW_FPDEC_LDID_DEFAULT;
	std::string log_path = RW_FPDEC_LOG_PATH_DEFAULT;

	bool watcher_active = false;
	bool thread_started = false;
	pthread_t watch_tid{};
	int kq_fd = -1;

	uint64_t scans_total = 0ULL;
	int64_t last_scan_ts = 0;
	int last_scan_rc = 0;
	std::string last_summary = "{\"status\":\"idle\"}";

	void ensure_cred_dir(void) {
		size_t sl = cred_dir.rfind('/');
		if (sl != std::string::npos && sl > 0u) {
			std::string parent = cred_dir.substr(0, sl);
			(void)mkdir(parent.c_str(), 0755);
		}
		(void)mkdir(cred_dir.c_str(), 0700);
		struct stat st;
		if (lstat(cred_dir.c_str(), &st) == 0 && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode)) {
			(void)chmod(cred_dir.c_str(), 0700);
		}
	}

	size_t list_credentials(std::vector<std::string> &selectors_out) {
		selectors_out.clear();
		struct stat dst;
		if (lstat(cred_dir.c_str(), &dst) != 0 || S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode)) {
			return 0u;
		}
		DIR *d = opendir(cred_dir.c_str());
		if (d == NULL) return 0u;
		size_t count = 0u;
		struct dirent *de;
		while ((de = readdir(d)) != NULL && count < 32u) {
			if (!rw_fpdec_is_cred_filename(de->d_name)) continue;
			std::string full = cred_dir + "/" + de->d_name;
			struct stat fst;
			if (lstat(full.c_str(), &fst) != 0 || S_ISLNK(fst.st_mode) || !S_ISREG(fst.st_mode) ||
			    fst.st_size <= 0 || fst.st_size > 8192) {
				continue;
			}
			count++;
			char sel[18] = "";
			bool got_sel = false;
			if (fst.st_size == (off_t)RW_FPDEC_MODEL_V2_SIZE) {
				int fd = open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
				if (fd >= 0) {
					uint8_t hdr56[56];
					ssize_t nr = pread(fd, hdr56, sizeof(hdr56), 0);
					close(fd);
					if (nr == (ssize_t)sizeof(hdr56)) {
						got_sel = rw_fpdec_extract_fpsenr2_selector(hdr56, (size_t)fst.st_size, sel);
					}
				}
			}
			if (!got_sel) {
				got_sel = rw_fpdec_extract_selector_from_filename(de->d_name, sel);
			}
			std::string s = got_sel ? std::string(sel) : std::string("any");
			bool dup = false;
			for (const auto &ex : selectors_out) {
				if (ex == s) { dup = true; break; }
			}
			if (!dup) selectors_out.push_back(s);
		}
		closedir(d);
		return count;
	}

	void append_summary_log(const char *line, size_t len) {
		if (line == NULL || len == 0u) return;
		if (len > RW_FPDEC_LOG_MAX_BYTES) len = RW_FPDEC_LOG_MAX_BYTES;
		int cfd = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
		if (cfd >= 0) {
			(void)write(cfd, line, len);
			close(cfd);
		}
		pthread_mutex_lock(&log_mu);
		int lfd = open(log_path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
		if (lfd >= 0) {
			struct stat st;
			if (fstat(lfd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
				size_t cur = (size_t)st.st_size;
				if (cur > RW_FPDEC_LOG_MAX_BYTES || len > RW_FPDEC_LOG_MAX_BYTES - cur) {
					size_t keep_cap = (len < RW_FPDEC_LOG_TAIL_KEEP_BYTES)
					    ? (RW_FPDEC_LOG_TAIL_KEEP_BYTES - len) : 0u;
					size_t read_sz = (cur <= RW_FPDEC_LOG_MAX_BYTES) ? cur : RW_FPDEC_LOG_MAX_BYTES;
					off_t read_off = (off_t)(cur - read_sz);
					size_t kept_len = 0u;
					if (keep_cap > 0u && read_sz > 0u) {
						std::vector<uint8_t> tmp(read_sz);
						size_t got = 0u;
						while (got < read_sz) {
							ssize_t nr = pread(lfd, tmp.data() + got, read_sz - got, read_off + (off_t)got);
							if (nr < 0 && errno == EINTR) continue;
							if (nr <= 0) break;
							got += (size_t)nr;
						}
						if (got > 0u) {
							size_t tail_off = rw_fpdec_log_tail_offset(tmp.data(), got, keep_cap);
							size_t tail_len = got - tail_off;
							size_t written = 0u;
							while (written < tail_len) {
								ssize_t nw = pwrite(lfd, tmp.data() + tail_off + written,
								    tail_len - written, (off_t)written);
								if (nw < 0 && errno == EINTR) continue;
								if (nw <= 0) break;
								written += (size_t)nw;
							}
							if (written == tail_len) kept_len = tail_len;
						}
					}
					if (ftruncate(lfd, (off_t)kept_len) != 0) {
						(void)ftruncate(lfd, 0);
						kept_len = 0u;
					}
					(void)lseek(lfd, (off_t)kept_len, SEEK_SET);
				} else {
					(void)lseek(lfd, 0, SEEK_END);
				}
				size_t w = 0u;
				while (w < len) {
					ssize_t nw = write(lfd, line + w, len - w);
					if (nw < 0 && errno == EINTR) continue;
					if (nw <= 0) break;
					w += (size_t)nw;
				}
			}
			close(lfd);
		}
		pthread_mutex_unlock(&log_mu);
	}

	void sync_armed_marker(size_t cred_cnt, bool bin_ok) {
		std::string marker = apps_root + "/" + RW_FPDEC_ARMED_MARKER_NAME;
		if (rw_fpdec_should_spawn_scan(cred_cnt, bin_ok)) {
			int fd = open(marker.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
			if (fd >= 0) {
				struct stat st;
				if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
					(void)fchmod(fd, 0644);
					const char body[] = "1\n";
					ssize_t ignored = write(fd, body, sizeof(body) - 1u);
					(void)ignored;
				}
				close(fd);
			}
		} else {
			(void)unlink(marker.c_str());
		}
	}

	std::string run_fpdec_argv_sync(const char *trigger, char *const argv_cmd[], bool single_bundle) {
		pthread_mutex_lock(&scan_mu);
		std::vector<std::string> sels;
		size_t cred_cnt = list_credentials(sels);
		bool bin_ok = (access(fpdec_bin.c_str(), X_OK) == 0);
		sync_armed_marker(cred_cnt, bin_ok);

		if (!rw_fpdec_should_spawn_scan(cred_cnt, bin_ok)) {
			pthread_mutex_unlock(&scan_mu);
			if (cred_cnt == 0u) {
				return "{\"status\":\"ok\",\"skipped\":\"no_credentials\",\"cred_count\":0}";
			}
			return "{\"status\":\"error\",\"error\":\"fpdec_binary_missing\"}";
		}

		int pfd[2] = { -1, -1 };
		if (pipe(pfd) != 0) {
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"pipe_failed\"}";
		}
		(void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
		(void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
		int fl = fcntl(pfd[0], F_GETFL, 0);
		if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

		posix_spawn_file_actions_t fa;
		if (posix_spawn_file_actions_init(&fa) != 0) {
			close(pfd[0]); close(pfd[1]);
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"spawn_init_failed\"}";
		}
		int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (devnull >= 0) {
			(void)posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
			(void)posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
		}
		(void)posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
		(void)posix_spawn_file_actions_addclose(&fa, pfd[0]);

		pid_t pid = -1;
		int sp = posix_spawn(&pid, fpdec_bin.c_str(), &fa, NULL, argv_cmd, environ);
		posix_spawn_file_actions_destroy(&fa);
		if (devnull >= 0) close(devnull);
		close(pfd[1]);

		if (sp != 0 || pid <= 0) {
			close(pfd[0]);
			pthread_mutex_unlock(&scan_mu);
			return "{\"status\":\"error\",\"error\":\"spawn_failed\"}";
		}

		std::string cap_out;
		cap_out.reserve(2048u);
		int64_t deadline_ms = rw_ani_monotonic_ms() + 120000LL;
		bool timed_out = false;
		char buf[1024];
		for (;;) {
			if (g_stop) { timed_out = true; break; }
			int64_t now_ms = rw_ani_monotonic_ms();
			if (now_ms >= deadline_ms) { timed_out = true; break; }
			int64_t rem_ms = deadline_ms - now_ms;
			int poll_ms = (rem_ms < 500LL) ? (int)rem_ms : 500;
			struct pollfd rpf = { pfd[0], POLLIN, 0 };
			int pr = poll(&rpf, 1, poll_ms);
			if (pr > 0) {
				if ((rpf.revents & (POLLERR | POLLNVAL)) != 0 && (rpf.revents & POLLIN) == 0) break;
				ssize_t nr = read(pfd[0], buf, sizeof(buf));
				if (nr > 0) {
					if (cap_out.size() < RW_FPDEC_MAX_STDOUT_BYTES) {
						size_t take = (size_t)nr;
						if (cap_out.size() + take > RW_FPDEC_MAX_STDOUT_BYTES) {
							take = RW_FPDEC_MAX_STDOUT_BYTES - cap_out.size();
						}
						cap_out.append(buf, take);
					}
				} else if (nr == 0) {
					break;
				} else if (errno != EAGAIN && errno != EINTR) {
					break;
				}
			} else if (pr < 0 && errno != EINTR) {
				break;
			}
		}
		close(pfd[0]);
		if (timed_out) (void)kill(pid, SIGKILL);
		int status = 0;
		bool waited = false;
		for (;;) {
			pid_t wr = waitpid(pid, &status, 0);
			if (wr == pid) { waited = true; break; }
			if (wr < 0 && errno == EINTR) continue;
			break;
		}
		int exit_rc = (waited && !timed_out && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;

		char clean[RW_FPDEC_MAX_STDOUT_BYTES + 64u];
		(void)rw_fpdec_sanitize_scan_summary(cap_out.data(), cap_out.size(), clean, sizeof(clean));

		uint64_t b_scan = single_bundle ? 1ULL : 0ULL;
		uint64_t b_dec = 0ULL, bin_dec = 0ULL, pg_dec = 0ULL, errs = 0ULL;
		if (!single_bundle) {
			(void)rw_fpdec_extract_json_u64_field(clean, "bundles_scanned", &b_scan);
			(void)rw_fpdec_extract_json_u64_field(clean, "bundles_decrypted", &b_dec);
		}
		(void)rw_fpdec_extract_json_u64_field(clean, "binaries_decrypted", &bin_dec);
		(void)rw_fpdec_extract_json_u64_field(clean, "pages_decrypted", &pg_dec);
		(void)rw_fpdec_extract_json_u64_field(clean, "errors", &errs);
		if (single_bundle && bin_dec > 0ULL) b_dec = 1ULL;

		pthread_mutex_lock(&mu);
		scans_total++;
		last_scan_ts = (int64_t)time(NULL);
		last_scan_rc = exit_rc;
		last_summary = clean;
		pthread_mutex_unlock(&mu);

		char logln[256];
		int ln = snprintf(logln, sizeof(logln),
		    "annibale_fpdec[auto]: trigger=%s rc=%d bundles=%llu decrypted_bundles=%llu binaries=%llu pages=%llu errors=%llu\n",
		    trigger ? trigger : "auto", exit_rc,
		    (unsigned long long)b_scan, (unsigned long long)b_dec,
		    (unsigned long long)bin_dec, (unsigned long long)pg_dec, (unsigned long long)errs);
		if (ln > 0) {
			append_summary_log(logln, (size_t)ln < sizeof(logln) ? (size_t)ln : sizeof(logln) - 1u);
		}

		pthread_mutex_unlock(&scan_mu);
		return std::string(clean);
	}

	static bool is_valid_jbroot_name(const char *name) {
		if (name == NULL || strncmp(name, ".jbroot-", 8) != 0) return false;
		uint64_t val = 0;
		for (size_t i = 0; i < 16u; i++) {
			unsigned char c = (unsigned char)name[8u + i];
			unsigned int nib;
			if (c >= '0' && c <= '9') nib = (unsigned int)(c - '0');
			else if (c >= 'a' && c <= 'f') nib = (unsigned int)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F') nib = (unsigned int)(c - 'A' + 10);
			else return false;
			val = (val << 4) | nib;
		}
		if (name[24] != '\0' || val == 0) return false;
		uint8_t check = 0;
		for (int shift = 8; shift < 64; shift += 8) check ^= (uint8_t)(val >> shift);
		return check == (uint8_t)val;
	}

	std::string resolve_ldid_bin(void) const {
		if (!ldid_bin.empty() && access(ldid_bin.c_str(), X_OK) == 0) {
			return ldid_bin;
		}
		static const char *const k_fallbacks[] = {
			"/annibale/bin/ldid",
			"/var/jb/usr/bin/ldid",
		};
		for (size_t i = 0u; i < sizeof(k_fallbacks) / sizeof(k_fallbacks[0]); i++) {
			if (access(k_fallbacks[i], X_OK) == 0) {
				return std::string(k_fallbacks[i]);
			}
		}
		int dfd = open(apps_root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (dfd >= 0) {
			DIR *d = fdopendir(dfd);
			if (d != NULL) {
				struct dirent *de;
				while ((de = readdir(d)) != NULL) {
					if (!is_valid_jbroot_name(de->d_name)) continue;
					std::string cand = apps_root + "/" + de->d_name + "/usr/bin/ldid";
					if (access(cand.c_str(), X_OK) == 0) {
						closedir(d);
						return cand;
					}
				}
				closedir(d);
			} else {
				close(dfd);
			}
		}
		return ldid_bin;
	}

	std::string run_scan_sync(const char *trigger) {
		std::string ldid_eff = resolve_ldid_bin();
		char *argv_scan[10] = {
			(char *)fpdec_bin.c_str(),
			(char *)"--scan-installed",
			(char *)"--apps-root", (char *)apps_root.c_str(),
			(char *)"--cred-dir",  (char *)cred_dir.c_str(),
			(char *)"--resign",    (char *)ldid_eff.c_str(),
			(char *)"--json",
			NULL,
		};
		return run_fpdec_argv_sync(trigger, argv_scan, false);
	}

	std::string run_bundle_sync(const char *trigger, const std::string &raw_bundle_path) {
		char norm[1024];
		if (!rw_fpdec_normalize_bundle_path(apps_root.c_str(), raw_bundle_path.c_str(), norm, sizeof(norm))) {
			return "{\"status\":\"error\",\"error\":\"invalid_bundle_path\"}";
		}
		struct stat bst;
		if (lstat(norm, &bst) != 0 || S_ISLNK(bst.st_mode) || !S_ISDIR(bst.st_mode)) {
			return "{\"status\":\"error\",\"error\":\"bundle_not_found\"}";
		}
		char root_real[PATH_MAX];
		char bun_real[PATH_MAX];
		if (realpath(apps_root.c_str(), root_real) == NULL || realpath(norm, bun_real) == NULL) {
			return "{\"status\":\"error\",\"error\":\"realpath_failed\"}";
		}
		size_t rlen = strlen(root_real);
		if (strncmp(bun_real, root_real, rlen) != 0 || bun_real[rlen] != '/') {
			return "{\"status\":\"error\",\"error\":\"bundle_outside_root\"}";
		}
		std::string ldid_eff = resolve_ldid_bin();
		char *argv_bun[10] = {
			(char *)fpdec_bin.c_str(),
			(char *)"--bundle",   bun_real,
			(char *)"--cred-dir", (char *)cred_dir.c_str(),
			(char *)"--resign",   (char *)ldid_eff.c_str(),
			(char *)"--json",
			NULL,
		};
		return run_fpdec_argv_sync(trigger, argv_bun, true);
	}

	bool process_pending_requests(void) {
		DIR *d = opendir(apps_root.c_str());
		if (d == NULL) return false;
		std::vector<std::string> req_files;
		struct dirent *de;
		while ((de = readdir(d)) != NULL && req_files.size() < 16u) {
			if (rw_fpdec_is_req_filename(de->d_name)) {
				req_files.emplace_back(de->d_name);
			}
		}
		closedir(d);
		if (req_files.empty()) return false;

		for (const auto &fn : req_files) {
			std::string full = apps_root + "/" + fn;
			char buf[1024];
			size_t got = 0u;
			int fd = open(full.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
			if (fd >= 0) {
				struct stat st;
				if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < (off_t)sizeof(buf)) {
					ssize_t nr = read(fd, buf, sizeof(buf) - 1u);
					if (nr > 0) got = (size_t)nr;
				}
				close(fd);
			}
			if (got > 0u) {
				buf[got] = '\0';
				(void)run_bundle_sync("installd_req", std::string(buf));
			}
			(void)unlink(full.c_str());
		}
		return true;
	}

	std::string build_status_json(void) {
		std::vector<std::string> sels;
		size_t cred_cnt = list_credentials(sels);
		bool bin_ok = (access(fpdec_bin.c_str(), X_OK) == 0);

		pthread_mutex_lock(&mu);
		bool active = watcher_active;
		uint64_t scans = scans_total;
		int64_t ts = last_scan_ts;
		int rc = last_scan_rc;
		std::string summary = last_summary;
		pthread_mutex_unlock(&mu);

		std::string esc_dir = rw_json_escape(cred_dir);
		std::string out;
		out.reserve(512u + esc_dir.size() + summary.size());
		out += "{\"status\":\"ok\",\"cred_dir\":\"";
		out += esc_dir;
		char head[128];
		snprintf(head, sizeof(head),
		    "\",\"fpdec_bin_present\":%s,\"cred_count\":%zu,\"selectors\":[",
		    bin_ok ? "true" : "false", cred_cnt);
		out += head;
		for (size_t i = 0u; i < sels.size(); i++) {
			if (i > 0u) out += ",";
			out += "\"";
			out += rw_json_escape(sels[i]);
			out += "\"";
		}
		char tail[256];
		snprintf(tail, sizeof(tail),
		    "],\"watcher_active\":%s,\"scans_total\":%llu,\"last_scan_ts\":%lld,"
		    "\"last_scan_rc\":%d,\"last_summary\":",
		    active ? "true" : "false", (unsigned long long)scans,
		    (long long)ts, rc);
		out += tail;
		out += summary;
		out += "}";
		return out;
	}

#ifdef __APPLE__
	static int open_evtonly_dir(const std::string &path) {
		struct stat st;
		if (lstat(path.c_str(), &st) != 0 || S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return -1;
		int fd = open(path.c_str(), O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) return -1;
		struct stat fst;
		if (fstat(fd, &fst) != 0 || !S_ISDIR(fst.st_mode)) {
			close(fd);
			return -1;
		}
		return fd;
	}

	static void register_vnode_watch(int kq, int fd, void *udata) {
		if (kq < 0 || fd < 0) return;
		struct kevent kev;
		EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
		    NOTE_WRITE | NOTE_RENAME | NOTE_EXTEND | NOTE_LINK | NOTE_DELETE | NOTE_REVOKE,
		    0, udata);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
	}

	static void *watcher_entry(void *arg) {
		FairPlayAutoDecrypt *self = (FairPlayAutoDecrypt *)arg;
		self->watcher_loop();
		return NULL;
	}

	void watcher_loop(void) {
		pthread_mutex_lock(&mu);
		int kq = kq_fd;
		pthread_mutex_unlock(&mu);
		if (kq < 0) return;

		int cred_fd = open_evtonly_dir(cred_dir);
		int apps_fd = open_evtonly_dir(apps_root);
		register_vnode_watch(kq, cred_fd, (void *)1);
		register_vnode_watch(kq, apps_fd, (void *)2);

		pthread_mutex_lock(&mu);
		watcher_active = true;
		pthread_mutex_unlock(&mu);

		rw_fpdec_debounce_t deb;
		rw_fpdec_debounce_init(&deb);

		{
			std::vector<std::string> sels;
			size_t ccnt = list_credentials(sels);
			bool bok = (access(fpdec_bin.c_str(), X_OK) == 0);
			sync_armed_marker(ccnt, bok);
			(void)process_pending_requests();
			if (rw_fpdec_should_spawn_scan(ccnt, bok)) {
				(void)run_scan_sync("boot");
				rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
			}
		}

		while (!g_stop) {
			int64_t wait_ms = rw_fpdec_debounce_next_timeout_ms(&deb, rw_ani_monotonic_ms());
			if (wait_ms == 0) {
				if (cred_fd < 0) {
					ensure_cred_dir();
					cred_fd = open_evtonly_dir(cred_dir);
					register_vnode_watch(kq, cred_fd, (void *)1);
				}
				if (apps_fd < 0) {
					apps_fd = open_evtonly_dir(apps_root);
					register_vnode_watch(kq, apps_fd, (void *)2);
				}
				(void)run_scan_sync("kqueue");
				rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
				continue;
			}
			struct timespec wait_ts;
			const struct timespec *ts_ptr = NULL;
			if (wait_ms > 0) {
				wait_ts.tv_sec = (time_t)(wait_ms / 1000LL);
				wait_ts.tv_nsec = (long)((wait_ms % 1000LL) * 1000000LL);
				ts_ptr = &wait_ts;
			}
			struct kevent evs[4];
			int n = kevent(kq, NULL, 0, evs, 4, ts_ptr);
			if (g_stop) break;
			if (n < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (n == 0) continue;
			int64_t ev_now_ms = rw_ani_monotonic_ms();
			for (int i = 0; i < n; i++) {
				if ((evs[i].flags & EV_ERROR) != 0u) continue;
				if (evs[i].filter == EVFILT_USER) continue;
				if (evs[i].filter == EVFILT_VNODE) {
					if ((evs[i].fflags & (NOTE_DELETE | NOTE_REVOKE)) != 0u) {
						if (evs[i].udata == (void *)1) {
							if (cred_fd >= 0) close(cred_fd);
							ensure_cred_dir();
							cred_fd = open_evtonly_dir(cred_dir);
							register_vnode_watch(kq, cred_fd, (void *)1);
						} else if (evs[i].udata == (void *)2) {
							if (apps_fd >= 0) close(apps_fd);
							apps_fd = open_evtonly_dir(apps_root);
							register_vnode_watch(kq, apps_fd, (void *)2);
						}
					}
					if (evs[i].udata == (void *)1) {
						std::vector<std::string> sels;
						sync_armed_marker(list_credentials(sels), access(fpdec_bin.c_str(), X_OK) == 0);
					}
					if (evs[i].udata == (void *)2) {
						if (process_pending_requests()) {
							rw_fpdec_debounce_on_scan_done(&deb, rw_ani_monotonic_ms());
							continue;
						}
						std::vector<std::string> sels;
						if (list_credentials(sels) == 0u) continue;
					}
					rw_fpdec_debounce_on_event(&deb, ev_now_ms);
				}
			}
		}

		pthread_mutex_lock(&mu);
		watcher_active = false;
		pthread_mutex_unlock(&mu);

		if (cred_fd >= 0) close(cred_fd);
		if (apps_fd >= 0) close(apps_fd);
	}

	void start(void) {
		ensure_cred_dir();
		int kq = kqueue();
		if (kq < 0) return;
		(void)fcntl(kq, F_SETFD, FD_CLOEXEC);
		struct kevent uev;
		EV_SET(&uev, 1u, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
		(void)kevent(kq, &uev, 1, NULL, 0, NULL);
		pthread_mutex_lock(&mu);
		kq_fd = kq;
		pthread_mutex_unlock(&mu);
		if (pthread_create(&watch_tid, NULL, watcher_entry, this) == 0) {
			thread_started = true;
		} else {
			pthread_mutex_lock(&mu);
			kq_fd = -1;
			pthread_mutex_unlock(&mu);
			close(kq);
		}
	}

	void stop(void) {
		pthread_mutex_lock(&mu);
		int kq = kq_fd;
		pthread_mutex_unlock(&mu);
		if (kq >= 0) {
			struct kevent trig;
			EV_SET(&trig, 1u, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
			(void)kevent(kq, &trig, 1, NULL, 0, NULL);
		}
		if (thread_started) {
			(void)pthread_join(watch_tid, NULL);
			thread_started = false;
		}
		pthread_mutex_lock(&mu);
		if (kq_fd >= 0) {
			close(kq_fd);
			kq_fd = -1;
		}
		pthread_mutex_unlock(&mu);
	}
#else
	void start(void) { ensure_cred_dir(); }
	void stop(void) {}
#endif
};

static FairPlayAutoDecrypt g_fpdec;

#include "annibale_anisetted_enroll.inc"
#include "annibale_anisetted_http.inc"

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa_term;
	memset(&sa_term, 0, sizeof(sa_term));
	sa_term.sa_handler = handle_signal;
	sa_term.sa_flags = 0;
	(void)sigaction(SIGTERM, &sa_term, NULL);
	(void)sigaction(SIGINT, &sa_term, NULL);

	uint16_t port = RW_ANI_DEFAULT_PORT;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			unsigned long p = strtoul(argv[++i], NULL, 10);
			if (p > 0 && p <= 65535) port = (uint16_t)p;
		} else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
			g_state.state_dir = argv[++i];
		}
	}

	@autoreleasepool {
		pthread_mutex_lock(&g_state.mu);
		g_state.load_from_disk_locked();
		pthread_mutex_unlock(&g_state.mu);
		g_fpenroll.load_state();
	}

	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0) {
		perror("socket");
		return 1;
	}
	rw_set_socket_flags(lfd);
	int one = 1;
	(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		fprintf(stderr, "[annibale_anisetted] bind 127.0.0.1:%u failed: %s\n", (unsigned)port, strerror(errno));
		close(lfd);
		return 2;
	}
	if (listen(lfd, 16) != 0) {
		perror("listen");
		close(lfd);
		return 3;
	}
	fprintf(stderr, "[annibale_anisetted] listening on 127.0.0.1:%u state_dir=%s (apple-auth %s)\n",
	    (unsigned)port, g_state.state_dir.c_str(), apple_auth::version());

	g_fpdec.start();

	while (!g_stop) {
		struct pollfd pfd;
		pfd.fd = lfd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int pr = poll(&pfd, 1, -1);
		if (pr <= 0) continue;
		if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
			break;
		}
		int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) {
			if (errno == EMFILE || errno == ENFILE) {
				struct timespec nap = { 0, 50000000L };
				(void)nanosleep(&nap, NULL);
			}
			continue;
		}
		rw_set_socket_flags(cfd);
		handle_client(cfd);
	}

	g_fpdec.stop();
	close(lfd);
	fprintf(stderr, "[annibale_anisetted] clean shutdown\n");
	return 0;
}
