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
		fprintf(stderr, "usage: %s noop|yield|yield2|yield2pin|yield2cpu2|getpid|spin ITERATIONS\n", argv[0]);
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
