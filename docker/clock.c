/*
 * Usage: clock OFFSET_FILE PROGRAM [ARGUMENT ...]
 *
 * Runs a program whose calendar is shifted by the number of seconds in
 * OFFSET_FILE, which may change at any time. It works at the level of system
 * calls, so it does not matter how the program was built. Processes started by
 * the program are shifted too. Other clocks keep running normally.
 *
 * Programs usually read the clock through the vDSO, without a system call. So
 * the vDSO is hidden from them, which makes them fall back to the system call.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
typedef struct user_regs_struct regs_t;
#define NUMBER(r) ((r).orig_rax)
#define ARG0(r) ((r).rdi)
#define ARG1(r) ((r).rsi)
#define STACK(r) ((r).rsp)
#define RESULT(r) ((r).rax)
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
typedef struct user_regs_struct regs_t;
#define NUMBER(r) ((r).regs[8])
#define ARG0(r) ((r).regs[0])
#define ARG1(r) ((r).regs[1])
#define STACK(r) ((r).sp)
#define RESULT(r) ((r).regs[0])
#else
#error "unsupported architecture"
#endif

static const char *offset_file;
static pid_t program;

static void die(const char *what)
{
	perror(what);
	exit(125);
}

static long offset(void)
{
	char buf[32];
	int fd = open(offset_file, O_RDONLY | O_CLOEXEC);
	ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
	if (n <= 0)
		die(offset_file);
	close(fd);
	buf[n] = 0;
	return atol(buf);
}

static int get_regs(pid_t pid, regs_t *r)
{
	struct iovec io = { r, sizeof *r };
	return ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &io);
}

/* Makes the current system call return result without running it. */
static void skip_call(pid_t pid, regs_t *r, long result)
{
	struct iovec io = { r, sizeof *r };
	RESULT(*r) = result;
#if defined(__x86_64__)
	r->orig_rax = -1;
#else
	int none = -1;
	struct iovec number = { &none, sizeof none };
	ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &number);
#endif
	ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &io);
}

static int put(pid_t pid, unsigned long to, void *data, size_t size)
{
	struct iovec from = { data, size }, dest = { (void *)to, size };
	return process_vm_writev(pid, &from, 1, &dest, 1, 0) == (ssize_t)size;
}

static void read_clock(pid_t pid)
{
	regs_t r;
	struct timespec now;
	if (get_regs(pid, &r) != 0)
		return;
	clock_gettime(CLOCK_REALTIME, &now);
	now.tv_sec += offset();
	switch (NUMBER(r)) {
	case SYS_clock_gettime:
		if (put(pid, ARG1(r), &now, sizeof now))
			skip_call(pid, &r, 0);
		break;
	case SYS_gettimeofday: {
		struct timeval tv = { now.tv_sec, now.tv_nsec / 1000 };
		if (ARG0(r) && put(pid, ARG0(r), &tv, sizeof tv))
			skip_call(pid, &r, 0);
		break;
	}
#ifdef SYS_time
	case SYS_time:
		if (!ARG0(r) || put(pid, ARG0(r), &now.tv_sec, sizeof now.tv_sec))
			skip_call(pid, &r, now.tv_sec);
		break;
#endif
	}
}

/* Removes the vDSO from the auxiliary vector, which follows the arguments and
 * the environment on the stack of a new program. */
static void hide_vdso(pid_t pid)
{
	regs_t r;
	if (get_regs(pid, &r) != 0)
		return;
	unsigned long at = STACK(r) + sizeof(long);
	for (int lists = 0; lists < 2; at += sizeof(long)) {
		errno = 0;
		if (ptrace(PTRACE_PEEKDATA, pid, at, 0) == 0)
			lists++;
		if (errno)
			die("read stack");
	}
	for (;; at += 2 * sizeof(long)) {
		errno = 0;
		long type = ptrace(PTRACE_PEEKDATA, pid, at, 0);
		if (errno)
			die("read auxiliary vector");
		if (type == AT_NULL)
			return;
		if (type == AT_SYSINFO_EHDR)
			ptrace(PTRACE_POKEDATA, pid, at, AT_IGNORE);
	}
}

/* Stops the program at system calls that read the calendar. */
static void install_filter(void)
{
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(value) BPF_STMT(BPF_RET | BPF_K, value)
#define IF(value, instruction) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 1), instruction
	struct sock_filter code[] = {
		LOAD(arch),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		RETURN(SECCOMP_RET_ALLOW),
		LOAD(nr),
		IF(SYS_gettimeofday, RETURN(SECCOMP_RET_TRACE)),
#ifdef SYS_time
		IF(SYS_time, RETURN(SECCOMP_RET_TRACE)),
#endif
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 1, 0),
		RETURN(SECCOMP_RET_ALLOW),
		LOAD(args[0]),
		IF(CLOCK_REALTIME, RETURN(SECCOMP_RET_TRACE)),
		IF(CLOCK_REALTIME_COARSE, RETURN(SECCOMP_RET_TRACE)),
		RETURN(SECCOMP_RET_ALLOW),
	};
	struct sock_fprog filter = { sizeof code / sizeof *code, code };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) != 0)
		die("seccomp");
}

static void forward(int sig) { kill(program, sig); }

int main(int argc, char **argv)
{
	int status;
	if (argc < 3) {
		fprintf(stderr, "usage: clock OFFSET_FILE PROGRAM [ARGUMENT ...]\n");
		return 125;
	}
	offset_file = argv[1];
	offset();
	program = fork();
	if (program < 0)
		die("fork");
	if (program == 0) {
		raise(SIGSTOP);
		install_filter();
		execvp(argv[2], argv + 2);
		die(argv[2]);
	}
	if (waitpid(program, &status, WUNTRACED) != program)
		die("wait");
	long options = PTRACE_O_TRACESECCOMP | PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_EXITKILL;
	if (ptrace(PTRACE_SEIZE, program, 0, options) != 0)
		die("ptrace");
	signal(SIGTERM, forward);
	signal(SIGINT, forward);
	kill(program, SIGCONT);

	for (;;) {
		pid_t pid = waitpid(-1, &status, __WALL);
		if (pid < 0) {
			if (errno == EINTR)
				continue;
			die("wait");
		}
		if (WIFEXITED(status) || WIFSIGNALED(status)) {
			if (pid != program)
				continue;
			return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
		}
		int sig = WSTOPSIG(status), event = status >> 16;
		if (event == PTRACE_EVENT_SECCOMP)
			read_clock(pid);
		else if (event == PTRACE_EVENT_EXEC)
			hide_vdso(pid);
		ptrace(PTRACE_CONT, pid, 0, event ? 0 : sig);
	}
}
