#ifndef ANNIBALE_BOOT_ARGS_H
#define ANNIBALE_BOOT_ARGS_H

/*
 * Revision 3 carries up to 4095 bytes plus the terminator in kern.annibale.bootargs;
 * fall back to kern.bootargs when running on a kernel without that sysctl.
 */
typedef char annibale_boot_args[4096];

static inline int
annibale_read_boot_args(annibale_boot_args args)
{
	size_t size = sizeof(annibale_boot_args);
	int error = sysctlbyname("kern.annibale.bootargs", args, &size, NULL, 0);

	if (error != 0) {
		size = sizeof(annibale_boot_args);
		error = sysctlbyname("kern.bootargs", args, &size, NULL, 0);
	}
	if (error != 0) {
		args[0] = 0;
		return error;
	}
	args[size < sizeof(annibale_boot_args) ? size : sizeof(annibale_boot_args) - 1] = 0;
	return 0;
}

#endif
