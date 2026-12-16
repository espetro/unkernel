// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
/* sched_yield micro-benchmarks for host-wall timing by test/sched-yield-bench.ts.
 * The guest's own clock is not trusted here: a vCPU's time can stop while it
 * runs without a host yield. usage: sched-yield MODE ITERATIONS */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <time.h>
#include <string.h>
#include <unistd.h>

struct yield2_state {
	unsigned long n;
};

static void *yield2_worker(void *arg)
{
	struct yield2_state *s = arg;
	for (unsigned long i = 0; i < s->n; i++)
		sched_yield();
	return 0;
}

static int pin_cpus(unsigned long mask)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	for (int cpu = 0; cpu < (int)(8 * sizeof(unsigned long)); cpu++)
		if (mask & (1ul << cpu))
			CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	while (len) {
		ssize_t n = write(fd, p, len);
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

/* A small independent workload shaped like umkaos' output loop: one
 * clock_gettime() per 32-bit output word, then one 512-byte write and one
 * sched_yield(). It is not umkaos code; it preserves the syscall/transport
 * shape so host-wall measurements can separate compute from stdout cost. */
static int umshape(unsigned long n, int nullout, volatile unsigned long *out)
{
	uint32_t block[128];
	struct timespec ts;
	uint32_t y = 0x9e3779b9u;
	int fd = 1;
	if (nullout && (fd = open("/dev/null", O_WRONLY)) < 0)
		return 1;
	for (unsigned long i = 0; i < n; i++) {
		if (clock_gettime(CLOCK_MONOTONIC, &ts))
			goto fail;
		y ^= (uint32_t)ts.tv_nsec + (uint32_t)i;
		y = y * 1664525u + 1013904223u;
		block[i & 127] = y;
		if ((i & 127) == 127) {
			if (write_all(fd, block, sizeof(block)) < 0)
				goto fail;
			sched_yield();
		}
	}
	if (n & 127 && write_all(fd, block, (n & 127) * sizeof(block[0])) < 0)
		goto fail;
	if (nullout)
		close(fd);
	*out += y;
	return 0;
fail:
	if (nullout)
		close(fd);
	return 1;
}

static int yield2(unsigned long n, unsigned long mask)
{
	pthread_t a, b;
	struct yield2_state s = { n / 2 };
	if (mask && pin_cpus(mask) < 0)
		return 1;
	if (pthread_create(&a, 0, yield2_worker, &s) || pthread_create(&b, 0, yield2_worker, &s))
		return 1;
	pthread_join(a, 0);
	pthread_join(b, 0);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s noop|yield|yield2|yield2pin|yield2cpu2|clock|umshape|umshapenull|getpid|spin ITERATIONS\n", argv[0]);
		return 2;
	}
	unsigned long n = strtoul(argv[2], NULL, 10);
	if (!n)
		return 2;
	volatile unsigned long x = 0;
	int rc = 0;
	if (!strcmp(argv[1], "noop")) {
	} else if (!strcmp(argv[1], "yield")) {
		for (unsigned long i = 0; i < n; i++)
			sched_yield();
	} else if (!strcmp(argv[1], "yield2")) {
		rc = yield2(n, 0);
	} else if (!strcmp(argv[1], "yield2pin")) {
		rc = yield2(n, 1);
	} else if (!strcmp(argv[1], "yield2cpu2")) {
		rc = yield2(n, 3);
	} else if (!strcmp(argv[1], "clock")) {
		struct timespec ts;
		for (unsigned long i = 0; i < n; i++) {
			if (clock_gettime(CLOCK_MONOTONIC, &ts)) {
				rc = 1;
				break;
			}
			x += (unsigned long)ts.tv_nsec;
		}
	} else if (!strcmp(argv[1], "umshape")) {
		rc = umshape(n, 0, &x);
	} else if (!strcmp(argv[1], "umshapenull")) {
		rc = umshape(n, 1, &x);
	} else if (!strcmp(argv[1], "getpid")) {
		for (unsigned long i = 0; i < n; i++)
			x += (unsigned long)getpid();
	} else if (!strcmp(argv[1], "spin")) {
		for (unsigned long i = 0; i < n; i++)
			x = x * 1664525ul + 1013904223ul;
	} else {
		return 2;
	}
	printf("%s %lu %lu\n", argv[1], n, x);
	return rc;
}
