/*
 * gnsslog: persist the kernel's privacy-safe GNSS summary once a second.
 *
 * The console ring is bounded and is lost on reset.  The Data volume file written here
 * survives an unplugged outdoor run and can be copied back after the next boot.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/private/var/tmp/gnss-diag.log";
	int seconds = argc > 2 ? atoi(argv[2]) : 1;
	char status[512];
	char line[640];
	struct timespec now, delay;
	int fd, logged = 0;

	if (seconds < 1) {
		seconds = 1;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd < 0) {
		fprintf(stderr, "gnsslog: open %s: %s\n", path, strerror(errno));
		return 1;
	}
	for (;;) {
		size_t len = sizeof(status) - 1;
		int n;

		memset(status, 0, sizeof(status));
		if (sysctlbyname("kern.annibale.modem_loc_status", status, &len, NULL, 0) != 0) {
			snprintf(status, sizeof(status), "error=%s", strerror(errno));
		} else {
			status[sizeof(status) - 1] = '\0';
		}
		clock_gettime(CLOCK_MONOTONIC, &now);
		n = snprintf(line, sizeof(line), "t=%lld.%03ld %s\n", (long long)now.tv_sec, now.tv_nsec / 1000000L, status);
		if (n > 0) {
			ssize_t written = write(fd, line, (size_t)n);
			if (written > 0) {
				fsync(fd);
				if (logged++ < 3) {
					printf("%s", line);
				}
			}
		}
		delay.tv_sec = seconds;
		delay.tv_nsec = 0;
		while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
		}
	}
}
