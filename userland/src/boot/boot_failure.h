#ifndef ANNIBALE_BOOT_FAILURE_H
#define ANNIBALE_BOOT_FAILURE_H

/* libmini has no snprintf. Send a fixed stage label and a positive errno
 * or failure count to the loader log, even when PID 1 has no console. */
static inline void
boot_failure(const char *label, unsigned value)
{
	int saved = errno;
	char text[80], *end = text + sizeof(text), *p = end;
	if (value == 0) {
		return;
	}
	size_t n = strlen(label);

	do {
		*--p = (char)('0' + value % 10);
		value /= 10;
	} while (value);
	if (n <= (size_t)(p - text)) {
		p -= n;
		memcpy(p, label, n);
		(void)sysctlbyname("kern.annibale.say", NULL, NULL, p, (size_t)(end - p));
	}
	errno = saved;
}

#define BOOT_ERRNO(stage, error) boot_failure("boot failure " stage " errno=", (unsigned)(error))
#define BOOT_FAILURES(stage, count) boot_failure("boot failure " stage " failures=", (unsigned)(count))

#endif
