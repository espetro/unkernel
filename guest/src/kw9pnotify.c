// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Quim T. <26749475+espetro@users.noreply.github.com>
/*
 * kw9pnotify: confirm a host-side change to the guest's 9p client (static
 * aarch64 musl), `kwbox 9pnotify` in the base's kw layer (kwbox.c). The SDK
 * uses it for Mount.notifyChange(); the kernel side is /dev/kw9pnotify
 * (kernel patch "9p: add host change notifications").
 *
 *   kw9pnotify [-d] write|attrib|create|delete PATH
 *   kw9pnotify [-d] rename PATH NEWPATH
 *
 * Paths are absolute guest paths on a 9p mount; -d says the changed path is
 * a directory (needed for a delete whose inode was never cached). The ioctl
 * returns only after the guest has revalidated the names and attributes,
 * dropped cached file data for a write, and queued the fsnotify event, and
 * fails when the host's state does not match the event. Errors print
 * "kw9pnotify: WHAT: strerror (errno N)" and exit 1.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* From the kernel's include/uapi/linux/kw9pnotify.h. */
#define KW9PNOTIFY_PATH_MAX	4096
#define KW9PNOTIFY_WRITE	1
#define KW9PNOTIFY_ATTRIB	2
#define KW9PNOTIFY_CREATE	3
#define KW9PNOTIFY_DELETE	4
#define KW9PNOTIFY_RENAME	5
#define KW9PNOTIFY_DIRECTORY	(1U << 0)
struct kw9pnotify_event {
	uint32_t type;
	uint32_t flags;
	uint32_t reserved[2];
	uint8_t path[KW9PNOTIFY_PATH_MAX];
	uint8_t new_path[KW9PNOTIFY_PATH_MAX];
};
#define KW9PNOTIFY_IOC_MAGIC	0xBC
#define KW9PNOTIFY_IOC	_IOW(KW9PNOTIFY_IOC_MAGIC, 0x00, struct kw9pnotify_event)

static int fail(const char *what)
{
	int e = errno;

	fprintf(stderr, "kw9pnotify: %s: %s (errno %d)\n", what, strerror(e), e);
	return 1;
}

static int usage(void)
{
	fprintf(stderr, "usage: kwbox 9pnotify [-d] write|attrib|create|delete PATH | kwbox 9pnotify [-d] rename PATH NEWPATH\n");
	return 2;
}

/* /dev/kw9pnotify, or a node made from /proc/misc when /dev has no devtmpfs. */
static int open_kw9pnotify(void)
{
	const char *node = "/tmp/.kw9pnotify-dev";
	char buf[4096], *p;
	unsigned int minor;
	int fd = open("/dev/kw9pnotify", O_RDWR | O_CLOEXEC), n;

	if (fd >= 0 || errno != ENOENT)
		return fd;
	fd = open("/proc/misc", O_RDONLY);
	n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
	if (fd >= 0)
		close(fd);
	buf[n > 0 ? n : 0] = 0;
	p = strstr(buf, " kw9pnotify\n");
	while (p && p > buf && p[-1] != '\n')
		p--;
	if (!p || sscanf(p, "%u kw9pnotify", &minor) != 1) {
		errno = ENODEV;
		return -1;
	}
	unlink(node);
	if (mknod(node, S_IFCHR | 0600, makedev(10, minor)))
		return -1;
	fd = open(node, O_RDWR | O_CLOEXEC);
	unlink(node);
	return fd;
}

int main(int argc, char **argv)
{
	static struct kw9pnotify_event ev;
	const char *type, *path, *new_path = NULL;
	int arg = 1, fd;

	if (argc > arg && !strcmp(argv[arg], "-d")) {
		ev.flags = KW9PNOTIFY_DIRECTORY;
		arg++;
	}
	if (argc <= arg)
		return usage();
	type = argv[arg++];
	if (!strcmp(type, "write"))
		ev.type = KW9PNOTIFY_WRITE;
	else if (!strcmp(type, "attrib"))
		ev.type = KW9PNOTIFY_ATTRIB;
	else if (!strcmp(type, "create"))
		ev.type = KW9PNOTIFY_CREATE;
	else if (!strcmp(type, "delete"))
		ev.type = KW9PNOTIFY_DELETE;
	else if (!strcmp(type, "rename"))
		ev.type = KW9PNOTIFY_RENAME;
	else
		return usage();
	if (argc <= arg)
		return usage();
	path = argv[arg++];
	if (ev.type == KW9PNOTIFY_RENAME) {
		if (argc <= arg)
			return usage();
		new_path = argv[arg++];
	}
	if (argc != arg || strlen(path) >= KW9PNOTIFY_PATH_MAX ||
	    (new_path && strlen(new_path) >= KW9PNOTIFY_PATH_MAX))
		return usage();
	memcpy(ev.path, path, strlen(path) + 1);
	if (new_path)
		memcpy(ev.new_path, new_path, strlen(new_path) + 1);

	fd = open_kw9pnotify();
	if (fd < 0)
		return fail("open /dev/kw9pnotify");
	if (ioctl(fd, KW9PNOTIFY_IOC, &ev))
		return fail("notify");
	close(fd);
	return 0;
}
