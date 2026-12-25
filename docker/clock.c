/*
 * Usage: clock OFFSET_FILE PROGRAM [ARGUMENT ...]
 *
 * Runs a program whose calendar is shifted by the number of nanoseconds in
 * OFFSET_FILE, a 64-bit integer that may change at any time. When started by
 * root, it runs the program as an ordinary user without any privileges. It works at the level of system
 * calls, so it does not matter how the program was built. Processes started by
 * the program are shifted too. Other clocks keep running normally.
 *
 * Programs usually read the clock through the vDSO, without a system call. So
 * the vDSO is hidden from them, which makes them fall back to the system call.
 *
 * Timers of the kernel that wait for a moment on the calendar are not shifted.
 * A program that uses them gets a warning.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

static const _Atomic long *offset;
static pid_t program;

static void die(const char *what)
{
	perror(what);
	exit(125);
}

static void open_offset(const char *file)
{
	int fd = open(file, O_RDONLY | O_CLOEXEC);
	void *at = fd < 0 ? MAP_FAILED : mmap(NULL, sizeof *offset, PROT_READ, MAP_SHARED, fd, 0);
	if (at == MAP_FAILED)
		die(file);
	close(fd);
	offset = at;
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

/* Warns once about waiting for a moment on the calendar. */
static void warn(void)
{
	static int warned;
	if (!warned++)
		fprintf(stderr, "clock: warning: the program uses a kernel timer on the calendar clock, which does not follow the simulated date\n");
}

static void handle_call(pid_t pid)
{
	regs_t r;
	struct timespec now;
	if (get_regs(pid, &r) != 0)
		return;
	clock_gettime(CLOCK_REALTIME, &now);
	long shifted = now.tv_sec * 1000000000 + now.tv_nsec + atomic_load(offset);
	now.tv_sec = shifted / 1000000000;
	now.tv_nsec = shifted % 1000000000;
	switch (NUMBER(r)) {
	case SYS_clock_gettime:
		if (put(pid, ARG1(r), &now, sizeof now))
			skip_call(pid, &r, 0);
		break;
	case SYS_gettimeofday: {
		struct timeval tv = { now.tv_sec, now.tv_nsec / 1000 };
		struct timezone utc = { 0, 0 };
		if ((!ARG0(r) || put(pid, ARG0(r), &tv, sizeof tv)) && (!ARG1(r) || put(pid, ARG1(r), &utc, sizeof utc)))
			skip_call(pid, &r, 0);
		break;
	}
#ifdef SYS_time
	case SYS_time:
		if (!ARG0(r) || put(pid, ARG0(r), &now.tv_sec, sizeof now.tv_sec))
			skip_call(pid, &r, now.tv_sec);
		break;
#endif
	case SYS_clock_nanosleep:
		if (ARG0(r) == CLOCK_REALTIME && ARG1(r) & TIMER_ABSTIME)
			warn();
		break;
	case SYS_timerfd_create:
	case SYS_timer_create:
		if (ARG0(r) == CLOCK_REALTIME || ARG0(r) == CLOCK_REALTIME_ALARM)
			warn();
		break;
	case SYS_futex:
		warn();
		break;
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
		if (errno == ESRCH)
			return; /* The program was killed. */
		if (errno)
			die("read stack");
	}
	for (;; at += 2 * sizeof(long)) {
		errno = 0;
		long type = ptrace(PTRACE_PEEKDATA, pid, at, 0);
		if (errno == ESRCH)
			return;
		if (errno)
			die("read auxiliary vector");
		if (type == AT_NULL)
			return;
		if (type == AT_SYSINFO_EHDR)
			ptrace(PTRACE_POKEDATA, pid, at, AT_IGNORE);
	}
}

/* Stops the program at system calls that read the calendar or may wait for it. */
static void install_filter(void)
{
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(value) BPF_STMT(BPF_RET | BPF_K, value)
#define IF(value, instruction) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 1), instruction
	struct sock_filter code[] = {
		LOAD(arch),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		RETURN(SECCOMP_RET_ERRNO | ENOSYS), /* Calls of another architecture would escape the filter. */
		LOAD(nr),
		IF(SYS_gettimeofday, RETURN(SECCOMP_RET_TRACE)),
#ifdef SYS_time
		IF(SYS_time, RETURN(SECCOMP_RET_TRACE)),
#endif
		IF(SYS_clock_nanosleep, RETURN(SECCOMP_RET_TRACE)),
		IF(SYS_timerfd_create, RETURN(SECCOMP_RET_TRACE)),
		IF(SYS_timer_create, RETURN(SECCOMP_RET_TRACE)),
		/* Futexes are far too common to stop at all of them. */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_futex, 0, 11),
		LOAD(args[1]),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, FUTEX_CLOCK_REALTIME, 3, 0),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, FUTEX_CMD_MASK),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FUTEX_LOCK_PI, 1, 0), /* Always follows the calendar. */
		RETURN(SECCOMP_RET_ALLOW),
		LOAD(args[3]), /* The address of the deadline, in two halves. */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3]) + 4),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
		RETURN(SECCOMP_RET_TRACE),
		RETURN(SECCOMP_RET_ALLOW),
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

/* Becomes the user "nobody", which also gives up all capabilities. */
static void drop_privileges(void)
{
	const int nobody = 65534;
	if (setgroups(0, NULL) != 0 || setresgid(nobody, nobody, nobody) != 0 || setresuid(nobody, nobody, nobody) != 0)
		die("drop privileges");
}

static void forward(int sig) { kill(program, sig); }

int main(int argc, char **argv)
{
	int status;
	if (argc < 3) {
		fprintf(stderr, "usage: clock OFFSET_FILE PROGRAM [ARGUMENT ...]\n");
		return 125;
	}
	open_offset(argv[1]);
	program = fork();
	if (program < 0)
		die("fork");
	if (program == 0) {
		raise(SIGSTOP);
		if (getuid() == 0)
			drop_privileges();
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
			handle_call(pid);
		else if (event == PTRACE_EVENT_EXEC)
			hide_vdso(pid);
		ptrace(PTRACE_CONT, pid, 0, event ? 0 : sig);
	}
}
