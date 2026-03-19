/*
 * Dropbear - a SSH2 server
 * SSH client implementation
 * 
 * Copyright (c) 2002,2003 Matt Johnston
 * Copyright (c) 2004 by Mihnea Stoenescu
 * All rights reserved.
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */

#include "includes.h"
#include "dbutil.h"
#include "runopts.h"
#include "session.h"
#include "dbrandom.h"
#include "crypto_desc.h"
#include "netio.h"
#include "fuzz.h"

#if DROPBEAR_CLI_PROXYCMD
static void cli_proxy_cmd(int *sock_in, int *sock_out, pid_t *pid_out);
static void kill_proxy_sighandler(int signo);
#endif
#if DROPBEAR_CLI_SRUN
static int cli_srun_session(void);
#endif

#if defined(DBMULTI_dbclient) || !DROPBEAR_MULTI
#if defined(DBMULTI_dbclient) && DROPBEAR_MULTI
int cli_main(int argc, char ** argv) {
#else
int main(int argc, char ** argv) {
#endif

	int sock_in, sock_out;
	struct dropbear_progress_connection *progress = NULL;
	pid_t proxy_cmd_pid = 0;

	_dropbear_exit = cli_dropbear_exit;
	_dropbear_log = cli_dropbear_log;

	disallow_core();

	seedrandom();
	crypto_init();

	cli_getopts(argc, argv);

#ifndef DISABLE_SYSLOG
	if (opts.usingsyslog) {
		startsyslog("dbclient");
	}
#endif

        if (cli_opts.bind_address) {
		DEBUG1(("connect to: user=%s host=%s/%s bind_address=%s:%s", cli_opts.username,
			cli_opts.remotehost, cli_opts.remoteport, cli_opts.bind_address, cli_opts.bind_port))
	} else {
		DEBUG1(("connect to: user=%s host=%s/%s",cli_opts.username,cli_opts.remotehost,cli_opts.remoteport))
	}

	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		dropbear_exit("signal() error");
	}

#if DROPBEAR_CLI_SRUN
	if (cli_opts.srun_jobid) {
		return cli_srun_session();
		/* not reached */
	}
#endif
#if DROPBEAR_CLI_PROXYCMD
	if (cli_opts.proxycmd) {
		cli_proxy_cmd(&sock_in, &sock_out, &proxy_cmd_pid);
		m_free(cli_opts.proxycmd);
		if (signal(SIGINT, kill_proxy_sighandler) == SIG_ERR ||
			signal(SIGTERM, kill_proxy_sighandler) == SIG_ERR ||
			signal(SIGHUP, kill_proxy_sighandler) == SIG_ERR) {
			dropbear_exit("signal() error");
		}
	} else
#endif
	{
		progress = connect_remote(cli_opts.remotehost, cli_opts.remoteport,
			cli_connected, &ses, cli_opts.bind_address, cli_opts.bind_port,
			DROPBEAR_PRIO_LOWDELAY);
		sock_in = sock_out = -1;
	}

	cli_session(sock_in, sock_out, progress, proxy_cmd_pid);

	/* not reached */
	return -1;
}
#endif /* DBMULTI stuff */

static void exec_proxy_cmd(const void *user_data_cmd) {
	const char *cmd = user_data_cmd;
	char *usershell;

	usershell = m_strdup(get_user_shell());
	run_shell_command(cmd, ses.maxfd, usershell);
	dropbear_exit("Failed to run '%s'\n", cmd);
}

#if DROPBEAR_CLI_PROXYCMD
static void cli_proxy_cmd(int *sock_in, int *sock_out, pid_t *pid_out) {
	char * ex_cmd = NULL;
	size_t ex_cmdlen;
	int ret;

	/* File descriptor "-j &3" */
	if (*cli_opts.proxycmd == '&') {
		char *p = cli_opts.proxycmd + 1;
		int sock = strtoul(p, &p, 10);
		/* must be a single number, and not stdin/stdout/stderr */
		if (sock > 2 && sock < 1024 && *p == '\0') {
			*sock_in = sock;
			*sock_out = sock;
			return;
		}
	}

	/* Normal proxycommand */

	/* So that spawn_command knows which shell to run */
	fill_passwd(cli_opts.own_user);

	ex_cmdlen = strlen(cli_opts.proxycmd) + 6; /* "exec " + command + '\0' */
	ex_cmd = m_malloc(ex_cmdlen);
	snprintf(ex_cmd, ex_cmdlen, "exec %s", cli_opts.proxycmd);

	ret = spawn_command(exec_proxy_cmd, ex_cmd,
			sock_out, sock_in, NULL, pid_out);
	DEBUG1(("cmd: %s  pid=%d", ex_cmd,*pid_out))
	m_free(ex_cmd);
	if (ret == DROPBEAR_FAILURE) {
		dropbear_exit("Failed running proxy command");
		*sock_in = *sock_out = -1;
	}
}

static void kill_proxy_sighandler(int UNUSED(signo)) {
	kill_proxy_command();
	_exit(1);
}

#endif /* DROPBEAR_CLI_PROXYCMD */

#if DROPBEAR_CLI_SRUN

/* Resolve hostname for a SLURM job via squeue */
static char *srun_resolve_hostname(const char *jobid) {
	char sqcmd[256];
	char buf[256];
	FILE *fp;
	size_t len;

	snprintf(sqcmd, sizeof(sqcmd),
		"squeue --noheader -j %s -o %%N 2>/dev/null", jobid);
	fp = popen(sqcmd, "r");
	if (!fp) {
		dropbear_exit("Failed to run squeue");
	}
	if (fgets(buf, sizeof(buf), fp) == NULL) {
		pclose(fp);
		dropbear_exit("SLURM job %s not found or not running", jobid);
	}
	pclose(fp);

	len = strlen(buf);
	while (len > 0 && (buf[len-1] == '\n' || buf[len-1] == '\r'
			|| buf[len-1] == ' ')) {
		buf[--len] = '\0';
	}
	if (len == 0) {
		dropbear_exit("SLURM job %s has no assigned node (pending?)", jobid);
	}
	return m_strdup(buf);
}

/* TCP relay: accept connections on listen_fd, relay each to
 * the Unix socket at agent_path. Runs until killed. */
static void agent_relay_loop(int listen_fd, const char *agent_path) {
	/* Detach from terminal signals — parent will kill us */
	signal(SIGINT, SIG_IGN);
	signal(SIGHUP, SIG_IGN);

	for (;;) {
		int client_fd, agent_fd;
		struct sockaddr_un addr;

		client_fd = accept(listen_fd, NULL, NULL);
		if (client_fd < 0) break;

		/* Connect to local SSH agent */
		agent_fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (agent_fd < 0) {
			close(client_fd);
			continue;
		}
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		strlcpy(addr.sun_path, agent_path, sizeof(addr.sun_path));
		if (connect(agent_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
			close(agent_fd);
			close(client_fd);
			continue;
		}

		/* Fork a relay for this connection */
		if (fork() == 0) {
			fd_set rfds;
			close(listen_fd);
			for (;;) {
				char buf[16384];
				int maxfd = (client_fd > agent_fd) ? client_fd : agent_fd;
				ssize_t n;
				FD_ZERO(&rfds);
				FD_SET(client_fd, &rfds);
				FD_SET(agent_fd, &rfds);
				if (select(maxfd + 1, &rfds, NULL, NULL, NULL) <= 0) break;
				if (FD_ISSET(client_fd, &rfds)) {
					n = read(client_fd, buf, sizeof(buf));
					if (n <= 0) break;
					if (write(agent_fd, buf, n) != n) break;
				}
				if (FD_ISSET(agent_fd, &rfds)) {
					n = read(agent_fd, buf, sizeof(buf));
					if (n <= 0) break;
					if (write(client_fd, buf, n) != n) break;
				}
			}
			close(client_fd);
			close(agent_fd);
			_exit(0);
		}
		close(client_fd);
		close(agent_fd);
	}
}

/* Start a TCP-to-agent relay. Returns the TCP port number.
 * The relay runs in a forked child; its pid is stored in *relay_pid. */
static int start_agent_relay(pid_t *relay_pid) {
	const char *agent_path = getenv("SSH_AUTH_SOCK");
	int listen_fd;
	struct sockaddr_in sin;
	socklen_t addrlen;
	pid_t pid;

	if (!agent_path || agent_path[0] == '\0') {
		dropbear_exit("-A requires SSH_AUTH_SOCK to be set");
	}

	listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (listen_fd < 0) {
		dropbear_exit("socket(): %s", strerror(errno));
	}

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	sin.sin_port = 0; /* kernel picks a free port */

	if (bind(listen_fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		dropbear_exit("bind(): %s", strerror(errno));
	}
	if (listen(listen_fd, 8) < 0) {
		dropbear_exit("listen(): %s", strerror(errno));
	}

	addrlen = sizeof(sin);
	getsockname(listen_fd, (struct sockaddr *)&sin, &addrlen);

	pid = fork();
	if (pid < 0) {
		dropbear_exit("fork(): %s", strerror(errno));
	}
	if (pid == 0) {
		/* Child: run relay */
		agent_relay_loop(listen_fd, agent_path);
		_exit(0);
	}
	close(listen_fd);
	*relay_pid = pid;
	return ntohs(sin.sin_port);
}

/* Direct srun session — bypasses SSH entirely.
 * Execs srun which provides stdin/stdout/stderr + pty to the remote node.
 * Mirrors dropbear's execchild() logic: resolves user shell from passwd,
 * uses login-shell convention, sets HOME/SHELL/USER env. */
static int cli_srun_session(void) {
	char *hostname;
	const char *cmd;
	struct passwd *pw;
	const char *usershell;
	pid_t agent_pid = 0;
	int agent_port = 0;
	char local_hostname[256];

	/* Validate job ID is numeric */
	{
		const char *p;
		for (p = cli_opts.srun_jobid; *p; p++) {
			if (*p < '0' || *p > '9') {
				dropbear_exit("Invalid SLURM job ID '%s' (must be numeric)",
					cli_opts.srun_jobid);
			}
		}
		if (p == cli_opts.srun_jobid) {
			dropbear_exit("Empty SLURM job ID");
		}
	}

	/* Resolve hostname from job ID */
	hostname = srun_resolve_hostname(cli_opts.srun_jobid);
	fprintf(stderr, "srun: job %s on %s\n", cli_opts.srun_jobid, hostname);

	/* Determine user shell — same logic as get_user_shell() / fill_passwd() */
	pw = getpwuid(getuid());
	if (!pw) {
		dropbear_exit("Cannot determine current user");
	}

	/* Respect container overrides, then pw_shell, then /bin/sh */
	usershell = getenv("SINGULARITY_SHELL");
	if (!usershell) {
		usershell = getenv("DOCKER_SHELL");
	}
	if (!usershell || usershell[0] == '\0') {
		usershell = (pw->pw_shell && pw->pw_shell[0] != '\0')
			? pw->pw_shell : "/bin/sh";
	}

#if DROPBEAR_CLI_AGENTFWD
	/* Start agent relay if -A was requested */
	if (cli_opts.agent_fwd) {
		agent_port = start_agent_relay(&agent_pid);
		if (gethostname(local_hostname, sizeof(local_hostname)) < 0) {
			dropbear_exit("gethostname(): %s", strerror(errno));
		}
		fprintf(stderr, "srun: agent forwarding via %s:%d\n",
			local_hostname, agent_port);
	}
#endif

	cmd = cli_opts.cmd;

	/* Build argv: srun --jobid=<id> [srun_args...] [--pty] <shell> [shell_args...] */
	{
		int nargs = cli_opts.srun_nargs;
		int max_argv = 4 + nargs + 8;
		char **av = (char **)m_malloc(max_argv * sizeof(char *));
		int ac = 0;

		av[ac++] = "srun";
		av[ac++] = "--jobid";
		av[ac++] = cli_opts.srun_jobid;

		/* Extra srun args (e.g. --gres=gpu:4) */
		{
			int k;
			for (k = 0; k < nargs; k++) {
				av[ac++] = cli_opts.srun_args[k];
			}
		}

#if DROPBEAR_CLI_AGENTFWD
		if (cli_opts.agent_fwd) {
			/* Wrap the command to set up agent socket on remote via socat.
			 * socat creates a Unix socket, relays to our TCP relay. */
			char *wrapper;
			size_t wlen;
			char inner_cmd[8192];

			if (cmd == NULL && !cli_opts.no_cmd) {
				/* Interactive login shell */
				snprintf(inner_cmd, sizeof(inner_cmd),
					"exec %s --login", usershell);
			} else if (cmd) {
				snprintf(inner_cmd, sizeof(inner_cmd),
					"exec %s -c '%s'", usershell, cmd);
			} else {
				dropbear_exit("-N (no command) not supported with -S");
			}

			wlen = strlen(local_hostname) + strlen(inner_cmd) + 256;
			wrapper = (char *)m_malloc(wlen);
			snprintf(wrapper, wlen,
				"_agent_sock=/tmp/.ssh-agent-fwd-$$; "
				"socat UNIX-LISTEN:$_agent_sock,fork TCP:%s:%d & "
				"_socat_pid=$!; "
				"export SSH_AUTH_SOCK=$_agent_sock; "
				"trap 'kill $_socat_pid 2>/dev/null; rm -f $_agent_sock' EXIT; "
				"sleep 0.1; "
				"%s",
				local_hostname, agent_port, inner_cmd);

			if (cmd == NULL && !cli_opts.no_cmd) {
				av[ac++] = "--pty";
			}
			av[ac++] = "bash";
			av[ac++] = "-c";
			av[ac++] = wrapper;
		} else
#endif
		{
			if (cmd == NULL && !cli_opts.no_cmd) {
				/* Interactive login shell */
				av[ac++] = "--pty";
				av[ac++] = (char *)usershell;
				av[ac++] = "--login";
			} else if (cmd) {
				/* Command execution */
				av[ac++] = (char *)usershell;
				av[ac++] = "-c";
				av[ac++] = (char *)cmd;
			} else {
				dropbear_exit("-N (no command) not supported with -S");
			}
		}
		av[ac] = NULL;

#if DROPBEAR_CLI_AGENTFWD
		if (agent_pid) {
			/* Fork so parent can clean up relay when srun exits */
			pid_t srun_pid = fork();
			if (srun_pid < 0) {
				dropbear_exit("fork(): %s", strerror(errno));
			}
			if (srun_pid == 0) {
				/* Child: exec srun */
				execvp("srun", av);
				_exit(127);
			}
			/* Parent: wait for srun, then kill relay */
			{
				int status;
				waitpid(srun_pid, &status, 0);
				kill(agent_pid, SIGTERM);
				waitpid(agent_pid, NULL, 0);
				m_free(hostname);
				return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
			}
		}
#endif
		execvp("srun", av);
		dropbear_exit("Failed to exec srun: %s", strerror(errno));
	}

	m_free(hostname);
	return 1;
}

#endif /* DROPBEAR_CLI_SRUN */
