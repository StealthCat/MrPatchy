"""Read-only review of bounded stored startup metadata and parsed cron jobs, never job/default attestation."""
from . import fail2ban_jails, autofs_program_maps, ifplugd_hotplug, ifplugd_init, pam_namespace_init, clamav_event_commands, dkms_hooks, collectd_exec, cron_loading, cups_backends, dhcpd_command_line, dhcpd_execute, dovecot_services, gdm_scripts, git_system_config, haproxy_programs, lighttpd_commands, lvm_commands, persistence, postgresql_commands, rsnapshot_commands, rsnapshot_invocations, runit_services, samba_commands, squid_helpers, strongswan_ipsec_conf, strongswan_updown, syslog_ng_programs, syslog_ng_service
from . import autofs_provenance, lvm_provenance, request_key_provenance
from . import dpkg_provenance, systemd_specifier_gate
from . import kdump_hooks
from . import lighttpd_provenance
from . import cloud_init_scripts
from . import syslog_ng_provenance
from . import dbus_system_activation
from .db import Host
from .incidents import digest
import ast
import fnmatch
import posixpath
import re

CATALOG=(
    ('systemd_local','Local systemd definitions','/etc/systemd/system'),
    ('cron','System cron definitions','/etc/cron'),
    ('at','Debian-family at job queue',persistence.AT_SPOOL_DIR),
    ('cron_spool','User/root cron spool files','/var/spool/cron'),
    ('sysv','SysV init scripts','/etc/init.d'),
    ('shell','System profile snippets','/etc/profile.d'),
    ('boot','Local boot script','/etc/rc.local'),
    ('loader','Loader preload configuration','/etc/ld.so.preload'),
    ('anacron','anacron table','/etc/anacrontab'),
    ('tcp_wrappers_allow','TCP wrappers allow rules','/etc/hosts.allow'),
    ('tcp_wrappers_deny','TCP wrappers deny rules','/etc/hosts.deny'),
    ('rsnapshot','rsnapshot configuration','/etc/rsnapshot.conf'),
    ('git_system','System git configuration','/etc/gitconfig'),
    ('tuned','TuneD local profiles','/etc/tuned'),
    ('tuned_vendor','TuneD vendor profiles','/usr/lib/tuned'),
    ('mercurial_system','System Mercurial configuration','/etc/mercurial'),
    ('mercurial_system_local','System Mercurial configuration (/usr/local prefix)','/usr/local/etc/mercurial'),
    ('mercurial_system_usr','System Mercurial configuration (/usr prefix)','/usr/etc/mercurial'),
    ('kdump','kdump crash-capture configuration','/etc/kdump.conf'),
    ('kdump_hooks','kdump crash-capture hook directories','/etc/kdump'),
    ('autofs','autofs master map','/etc/auto.master'),
    ('autofs_nss','automount source selection','/etc/nsswitch.conf'),
    ('autofs_conf','autofs configuration','/etc/autofs.conf'),
    ('autofs_defaults','autofs service defaults','/etc/default/autofs'),
    ('autofs_sysconfig','autofs service options','/etc/sysconfig/autofs'),
    ('request_key','keyutils request-key configuration','/etc/request-key.conf'),
    ('request_key_d','keyutils request-key drop-ins','/etc/request-key.d'),
    ('clamav','ClamAV configuration','/etc/clamav'),
    ('clamav_clamd_d','ClamAV clamd configuration','/etc/clamd.d'),
    ('clamav_freshclam','ClamAV freshclam configuration','/etc/freshclam.conf'),
    ('dovecot','Dovecot configuration','/etc/dovecot'),
    ('dovecot_protocols','Dovecot packaged protocol includes','/usr/share/dovecot/protocols.d'),
    ('strongswan','strongSwan swanctl configuration','/etc/swanctl'),
    ('strongswan_rpm','strongSwan configuration','/etc/strongswan'),
    ('strongswan_conf','strongSwan daemon configuration','/etc/strongswan.conf'),
    ('strongswan_conf_d','strongSwan daemon configuration drop-ins','/etc/strongswan.d'),
    ('ipsec_conf','Legacy IPsec ipsec.conf configuration','/etc/ipsec.conf'),
    ('ipsec_d','Legacy IPsec ipsec.d configuration and credentials','/etc/ipsec.d'),
    ('runit','runit service directory','/etc/service'),
    ('runit_stages','runit stages and run levels','/etc/runit'),
    ('runit_sv','runit service definitions','/etc/sv'),
    ('lighttpd','lighttpd configuration','/etc/lighttpd'),
    ('lvm','LVM configuration','/etc/lvm/lvm.conf'),
    ('lvm_local','LVM local configuration','/etc/lvm/lvmlocal.conf'),
    ('dhcpd','ISC dhcpd configuration','/etc/dhcp/dhcpd.conf'),
    ('dhcpd6','ISC dhcpd DHCPv6 configuration','/etc/dhcp/dhcpd6.conf'),
    ('dhcpd_defaults','ISC DHCP server defaults','/etc/default/isc-dhcp-server'),
    ('dhcpd_ltsp','ISC dhcpd LTSP configuration','/etc/ltsp/dhcpd.conf'),
    ('postgresql','PostgreSQL cluster configuration','/etc/postgresql'),
    ('postgresql_auto','PostgreSQL ALTER SYSTEM settings (postgresql.auto.conf)','/var/lib/postgresql'),
    ('postgresql_rpm','PostgreSQL RPM-family data-directory configuration','/var/lib/pgsql'),
    ('cloud_init_scripts','cloud-init per-boot, per-instance and per-once scripts','/var/lib/cloud/scripts'),
    ('syslog_ng','syslog-ng configuration','/etc/syslog-ng'),
    ('syslog_ng_defaults','syslog-ng command-line defaults','/etc/default/syslog-ng'),
    ('syslog_ng_sysconfig','syslog-ng command-line options','/etc/sysconfig/syslog-ng'),
    ('collectd','collectd configuration','/etc/collectd'),
    ('collectd_rpm','collectd main configuration','/etc/collectd.conf'),
    ('collectd_d','collectd configuration drop-ins','/etc/collectd.d'),
    ('samba','Samba configuration','/etc/samba'),
    ('samba_sysconfig','Samba daemon options','/etc/sysconfig/samba'),
    ('cups','CUPS configuration','/etc/cups'),
    ('fail2ban','fail2ban configuration','/etc/fail2ban'),
    ('squid','Squid configuration','/etc/squid'),
    ('squid_sysconfig','Squid service options','/etc/sysconfig/squid'),
    ('haproxy','HAProxy configuration','/etc/haproxy'),
    ('haproxy_defaults','HAProxy service defaults','/etc/default/haproxy'),
    ('haproxy_sysconfig','HAProxy service options','/etc/sysconfig/haproxy'),
    ('ifplugd','ifplugd configuration','/etc/ifplugd'),
    ('ifplugd_defaults','ifplugd service defaults','/etc/default/ifplugd'),
    ('dkms','DKMS configuration','/etc/dkms'),
    ('exim4','Exim configuration (Debian family)','/etc/exim4'),
    ('exim4_generated','Exim generated configuration','/var/lib/exim4'),
    ('exim','Exim configuration','/etc/exim'),
    ('gdm3','GDM configuration (Debian family)','/etc/gdm3'),
    ('gdm','GDM configuration','/etc/gdm'),
    ('dbus_system_local','D-Bus system services (local)','/usr/local/share/dbus-1/system-services'),
    ('dbus_system','D-Bus system services','/usr/share/dbus-1/system-services'),
    ('dbus_system_lib','D-Bus system services (/lib)','/lib/dbus-1/system-services'),
    ('pam_namespace','pam_namespace configuration','/etc/security/namespace.conf'),
    ('pam_namespace_d','pam_namespace drop-ins','/etc/security/namespace.d'),
    ('pam_namespace_init','pam_namespace init script','/etc/security/namespace.init'),
    ('pam_stacks','PAM service stacks','/etc/pam.d'),
    ('pam_vendor','Vendor PAM service stacks','/usr/lib/pam.d'),
)
GAPS=[
    'Cron jobs are parsed only from crontab-format files (/etc/crontab, /etc/cron.d and user spool crontabs) by agents that report them. Command redaction is best-effort and pattern-based, so unusual credential forms can remain; commands are bounded, standard input after an unescaped % is not stored, control characters are shown escaped, and environment values are not exported, and run-parts scripts (cron.daily and similar) are not parsed into jobs; anacron and at queue parsing is described separately below.',
    'Parsed jobs are data from the hashed file only: referenced scripts are not inspected. Each job shows the SHELL and PATH its crontab file assigns above it, as reported by agents that support it; cron daemon defaults, /etc/environment, PAM-supplied environment and how the shell resolves the command are not evaluated, and whether the cron daemon runs is not evaluated. /etc/crontab and /etc/cron.d files are checked against the distribution cron defaults for names, root ownership and permission bits from stored metadata; '+cron_loading.LIMITATION+' User spool crontab ownership/mode rules are not evaluated.',
    'Vendor/user systemd units, effective precedence, generated/transient units and runtime state are not enumerated.',
    '/var/spool/anacron timestamps, user login/autostart/SSH hooks, udev and module-load mechanisms are not comprehensively inventoried.',
    'Exception for anacron: /etc/anacrontab is hashed and its jobs are parsed into period, delay, job identifier and command from the hashed bytes by agents that report them, with the START_HOURS_RANGE and RANDOM_DELAY settings. Other environment values are counted, never stored; commands use the same best-effort redaction and are bounded to 64 jobs; lines anacron would reject are counted as unparsed. Scripts that run-parts commands execute, anacron timestamps and whether anacron runs (cron, systemd timer or boot) are not evaluated.',
    'TCP wrappers: /etc/hosts.allow and /etc/hosts.deny are hashed as startup files, and agents that report them parse their spawn, twist and aclexec commands from the hashed bytes with the libwrap 7.6.q (Debian patch set) rules: backslash continuations, the 2048-byte line limit, first-match order and option errors. Each command runs through /bin/sh -c as the daemon process user, often root, because the patched user and group options change no identity. A command after an entry that matches every daemon and client is shown as shadowed; weaker patterns are never treated as shadowing. Commands use the same best-effort redaction, are bounded to 64 per file and other option values are not stored. Updated agents sample visible processes mapping libwrap. Static links, transient processes, actual rule use, daemon and client matches for a request and command effects remain unconfirmed.',
    'rsnapshot: /etc/rsnapshot.conf is hashed as a startup file, and agents that report it split it, from the hashed bytes, into the logical lines rsnapshot 1.4.5 reads (comments, continuation lines, tab-separated fields and the final-0 stop). This view shows the cmd_preexec and cmd_postexec hooks, backup_script and backup_exec commands and backtick include_conf commands rsnapshot runs, with argv or /bin/sh -c, when each runs, what a failure does and the configured program paths (cmd_rsync, cmd_ssh, cmd_cp, cmd_rm, cmd_logger, cmd_du, cmd_rsnapshot_diff and linux_lvm_cmd_*), and says when rsnapshot rejects the configuration so no backup command runs. Only those directives, snapshot_root and backup sources keep their values; every other directive keeps only its name. Commands use the same best-effort redaction as cron commands and values are bounded to 512 characters; either makes the view incomplete. Newer agents also read, without following symlinks, up to 16 direct and nested files that /etc/rsnapshot.conf or its includes name with an exact absolute include_conf path below /etc, masking every directive name rsnapshot does not know and every line with no tab; their commands, program paths and backup levels are evaluated in the order rsnapshot reads them. Other includes (older agents, paths outside /etc or relative, redacted values, files beyond the shared limit, symlinks and files over 1 MiB) are blocking gaps, and backtick include output is not modelled. Reported cron and anacron jobs that run rsnapshot are listed with their account, schedule, command (backup level, -t, du, configtest and similar) and configuration file; commands that mention rsnapshot in a form that is not a plain command are shown as not understood. New agents check backup levels for up to four conventional /etc rsnapshot configurations named by direct absolute -c jobs. Other alternate files, program existence, indirect scripts and arbitrary timer targets are not evaluated. The timer table covers loaded timers targeting rsnapshot-named services.',
    'autofs: /etc/auto.master is hashed as a startup file, and agents that report it also send its text (up to 64 KiB). This view lists its entries (mount point and map) with the autofs 5.1.9 master-map rules, but the agent never looks up the map paths they name, because a lookup at or below an automount point can mount a map or run a program map. Which maps are program maps that automount runs as root on each key lookup is therefore not resolved, and every entry stays unknown. Also not evaluated: the map files and their + includes and sub-maps, the /etc/auto.master.d directory, master-map + includes, the /etc/auto_master fallback, a master map named on the automount command line by a unit drop-in, autofs.conf amd sections, complex nsswitch actions, remote (LDAP, NIS, SSS) maps and whether automount runs. The result is never complete. Updated agents report the plain automount source order from /etc/nsswitch.conf. They omit unrelated entries and refuse unrecognized rules. Agents that report them also hash /etc/autofs.conf and the Debian-family /etc/default/autofs or RPM-family /etc/sysconfig/autofs service environment file as startup files, metadata and SHA-256 only: automount reads master_map_name, the [amd] sections and its other settings from autofs.conf, and the packaged unit passes OPTIONS from the environment file to automount, which also reads settings such as MASTER_MAP_NAME from it. A changed hash there can redirect automount to a different master map or change how it runs maps. Agents that reduce them report only section headers and plainly written master_map_name or MASTER_MAP_NAME settings, with fixed placeholders for lines that cannot be read; every other value stays on the host. This view selects the master map from those reduced lines (the environment file read by the host package family, or the one present file when the family is unknown) and lists /etc/auto.master entries as effective only when that selection is /etc/auto.master. Any other selected master map is not captured and has no listed entries. If a file was not reported, is a symlink, was refused by the agent or cannot be read with the modelled rules, the selection is undetermined and /etc/auto.master is listed only as the assumed default, with blocking gaps. /etc/autofs_ldap_auth.conf (directory credentials) is not hashed. A custom /etc/default or /etc/sysconfig path saved earlier keeps its own scope and leaves these files to built-in scope.',
    'System git configuration: /etc/gitconfig is hashed as a startup file, and agents that report it parse it, from the hashed bytes, with git 2.43 config.c rules. This view shows the shell aliases, pagers, editors, ssh/proxy/askpass commands, fsmonitor hooks, hook paths, credential helpers, gpg programs and diff, filter, merge, difftool, mergetool and browser drivers it can make every git invocation run, and says when git refuses the file so every git command fails. Only those entries, include paths and protocol.allow keep their values; every other entry is only counted. Values use the same best-effort redaction as cron commands, URL userinfo is withheld and values are bounded to 512 characters; either makes the view incomplete. Newer agents also read the files it includes (include.path, and includeIf.<condition>.path as possible overrides) when the exact value resolves, relative to the including file, to a normalised path below /etc, following nested includes depth first to the nesting depth git allows and at most 16 files, without following symlinks; each is reduced the same way and its commands are evaluated in the order git reads them. Other includes (older agents, ~/ and %(prefix)/ paths, paths outside /etc or with . or .. parts, redacted or whitespace-dependent values, symlinks, files over 1 MiB or the parse limit and includes past the file limit) are blocking gaps. Per-user, XDG and repository configuration, GIT_CONFIG_* and GIT_PAGER-style environment overrides, gitattributes driver activation, whether an includeIf condition matches, inner-whitespace handling of other git versions and which accounts or jobs run git are not evaluated.',
    'System Mercurial configuration: agents that report it hash every file under /etc/mercurial (hgrc, the hgrc.d/*.rc drop-ins and any other files it holds) and under the prefix directories /usr/local/etc/mercurial and /usr/etc/mercurial, as startup files. Every hg invocation, by any account, reads hgrc and the sorted hgrc.d/*.rc files in <prefix>/etc/mercurial and then /etc/mercurial, runs their [hooks] shell commands as the invoking account on repository events, loads their [extensions] Python code into the hg process and offers their ! shell aliases. <prefix> is the parent of the directory of the hg path as invoked: /usr/local for an hg found in /usr/local/bin or /usr/local/sbin, /usr for /usr/bin or /usr/sbin, and none for /bin or /sbin. Which of these an account uses depends on its PATH, which is not observed, so a prefix directory\'s files apply only to accounts that invoke hg there. Older agents report metadata only. Updated agents report execution types and source lines in effective order using the collector PATH. Commands and unrelated values are omitted. External %include files require separately selected .rc or hgrc paths. The prefix directory beside an hg installed elsewhere (for example a virtual environment or /opt), HGRCPATH, per-user ~/.hgrc and $XDG_CONFIG_HOME/hg/hgrc, repository .hg/hgrc files, the bundled mercurial/defaultrc resources, whether Mercurial is installed and the hook programs and extensions themselves are not observed or evaluated.',
    'kdump: /etc/kdump.conf is hashed as a startup file, and agents that report it parse its kdump_pre, kdump_post and kdump_emergency programs and core_collector argv from the hashed bytes with the kdump-utils 7bf4714 rules, in capture order. Each runs as root in the crash-capture environment after a kernel crash. Options kdumpctl rejects (unknown, deprecated, empty, repeated, a second dump target or a second --mount) are listed with their line, and such a configuration loads no capture kernel, so nothing runs. Programs use the same best-effort redaction, other option values are never stored, and text over 64 KiB, with 2048 or more lines, not UTF-8 or with NUL bytes is shown as unparsed. Agents that report it also hash every file under /etc/kdump (the pre.d, post.d and emergency.d hook directories) as startup files, metadata and SHA-256 only; the capture environment runs each executable pre.d entry before the dump, each post.d entry after it and each emergency.d entry when the capture fails, all as root. This view evaluates that listing with the kdump-utils 7bf4714 rules from the recorded mode and kind: entries whose name starts with a dot, without an execute bit, dangling or not regular files are skipped, and the rest join the sequence in byte order (kdump_pre, pre.d, the dump, post.d with the dump status, kdump_post, then emergency.d and kdump_emergency). Empty directories are not recorded, so an absent and an empty hook directory both mean no hooks, and only when /etc/kdump was absent or the inventory is a complete collection. Symlinked entries or directories (targets are not followed), an incomplete inventory and agents that do not hash /etc/kdump are blocking gaps. The hook programs themselves, other kdumpctl checks, whether the loaded crash-capture initramfs matches the current files and the Debian kdump-tools configuration are not evaluated.',
    'keyutils request-key: /etc/request-key.conf and the /etc/request-key.d drop-in directory are hashed as startup files, and agents that report them parse each file /sbin/request-key reads (drop-ins named *.conf, not starting with a dot, that are regular files) from the hashed bytes with the keyutils 1.6.3 rules. Each rule shows its operation, key type, description and callout patterns, whether the kernel upcall (create) reaches it, the pipe mode and the command it runs as root, with requester-controlled inputs (%d, %c, %{type:description} and piped callout information) named. Lines that abort lookups (4096 bytes or more, or ending before the program) are listed with the patterns a request must match first; one that matches every kernel lookup in any read file makes every lookup abort. Commands use the same best-effort redaction, patterns are bounded to 256 characters, rules and aborts to 64 per file, and text over 64 KiB, not UTF-8 or with NUL bytes is shown as unparsed. Agents that report it give the readdir() order their walk met each drop-in in; files are shown with their read position (drop-ins first, then request-key.conf) when the inventory is complete, or with only the observed relative order when it is incomplete, because uncaptured drop-ins may be read before or between them; and a rule whose four patterns repeat a rule read earlier is marked as never running, because request-key keeps the first line read on a tie (patterns at the 256-character limit are not compared). Older agents do not report the order, so with two or more drop-ins only rules within one file are compared. Rules with different patterns that still tie for a particular request are not identified. The programs themselves, which key types an unprivileged requester may ask for, whether the kernel has key support and /sbin/request-key installed, and which processes request keys are not evaluated.',
    'ClamAV: the Debian-family /etc/clamav directory (clamd.conf, freshclam.conf and the onupdateexecute.d and onerrorexecute.d directories), the RPM-family /etc/clamd.d directory and /etc/freshclam.conf are hashed as startup files, and agents that report them parse /etc/clamav/clamd.conf, /etc/clamav/freshclam.conf, the RPM-family /etc/freshclam.conf and each /etc/clamd.d/<instance>.conf (the file a clamd@<instance> service loads) from the hashed bytes with the ClamAV 1.5.4 option-parser rules. This view shows the VirusEvent command clamd runs through /bin/sh on every detection, waiting under a lock shared by every scan, and the OnUpdateExecute, OnErrorExecute and OnOutdatedExecute commands freshclam runs through system(), with their line and account. A file the parser rejects (unknown option, Example line, bad value or quoting) loads nothing, and its reason and line are shown. Commands use the same best-effort redaction and are bounded to 512 characters; the User, DatabaseOwner and daemon values are kept and every other value, including proxy passwords, is dropped. Account predictions use the corresponding systemd unit when recorded and otherwise assume packaged root startup. Whether freshclam runs in daemon mode is not observed, so which text OnOutdatedExecute runs and whether an EXIT_<n> command exits instead of running are shown as conditional. Unit activation does not prove which configuration was selected. Options given on the command line, alternate files passed with --config-file, and the commands themselves are not evaluated. Direct run-parts references and script metadata do not prove execution.',
    'Dovecot: the /etc/dovecot directory (dovecot.conf, conf.d and any other files it holds, including passdb/userdb and key files, as metadata and SHA-256 only) is hashed as startup files by agents that report it, and agents that report parsed statements let this view evaluate the non-default service executables the root master process execs from dovecot.conf, as root unless drop_priv_before_exec is set. Only section headers, include patterns and the service and global settings the evaluation reads are stored; every other value is dropped. Agents that report it also hash and reduce /usr/share/dovecot/protocols.d, where Debian and Ubuntu protocol packages (dovecot-imapd, -pop3d, -lmtpd and others) add the protocols that the stock dovecot.conf includes with !include_try, so a stock configuration evaluates; a saved custom /usr, /usr/share or /usr/share/dovecot path keeps its own walk and leaves the directory unevaluated. Other included files outside these two directories, files under a coverage gap and symlinked files are not observed, so an evaluation that reaches them stops with a blocking gap. /etc/passwd and /etc/group are not captured, so accounts are shown by name only. Configuration passed with -c, whether dovecot runs, the programs themselves, checkpassword passdb/userdb programs, quota_warning and sieve extprograms are not evaluated.',
    'strongSwan: the Debian-family /etc/swanctl directory (swanctl.conf, conf.d and the x509, private and other credential directories, as metadata and SHA-256 only) and the RPM-family /etc/strongswan directory (swanctl/, strongswan.conf and strongswan.d) are hashed as startup files, and agents that report them parse every *.conf file under /etc/swanctl and /etc/strongswan/swanctl from the hashed bytes with the strongSwan 5.9.13 settings rules. This view evaluates swanctl.conf and its includes and shows the updown command charon runs through /bin/sh for each connection child on CHILD_SA up and down, with its source line, shell syntax and whether swanctl discards the connection. Only section names, include patterns, setting names and updown commands are stored; every other value, including secrets, is dropped, and commands use the same best-effort redaction. Included files that are not *.conf files under those directories, symlinked files and files over 1 MiB, not UTF-8 or with NUL bytes are not observed, so an evaluation that reaches them reports a blocking gap. A visible charon effective UID takes precedence over the packaged root assumption. Agents that report them also parse the Debian-family /etc/strongswan.conf and /etc/strongswan.d, and the RPM-family /etc/strongswan/strongswan.conf and strongswan.d, keeping only load and load_modular values, and this view shows whether charon loads the updown plugin; a command does not run when the plugin is not loaded, and older agents leave that question not assessed. The legacy /etc/ipsec.conf and /etc/ipsec.d (credentials included) are hashed as metadata and SHA-256 only. Agents that report them also reduce /etc/ipsec.conf, /etc/strongswan/ipsec.conf and the *.conf files under /etc/ipsec.d and /etc/strongswan/ipsec.d (never private/) to section names, include patterns, setting names and only the auto, also, left, right, leftfirewall, rightfirewall, leftupdown and rightupdown values, and this view evaluates /etc/ipsec.conf and the RPM-family strongSwan /etc/strongswan/ipsec.conf with their includes: strongSwan starter sends the leftupdown (or, for the local right end, rightupdown) command of each conn loaded with auto=add, route or start, or the ipsec _updown iptables command for leftfirewall=yes, to charon, which runs it through /bin/sh as root on CHILD_SA up and down. Libreswan reads /etc/ipsec.conf too. Absent, mixed or incomplete starter evidence leaves a blocking gap. Updated agents report only local matches for configured literal addresses. Missing observations leave specific addresses unresolved. Whether the charon daemon starter launches loads the updown plugin is decided from the same reported strongswan.conf, reading only the charon section (that daemon, unlike charon-systemd, ignores charon-systemd settings); a command does not run when the plugin is not loaded, and older agents leave that question not assessed. Whether the other settings of each connection load, files ipsec.conf includes from outside /etc/ipsec.conf and /etc/ipsec.d (such as /var/lib/strongswan/ipsec.conf.inc), /etc/ipsec.secrets, configuration passed with swanctl --file, connections loaded over vici by other clients, whether charon runs and the commands themselves are not evaluated.',
    'runit: /etc/service (on Debian and Ubuntu a symlink to runit/runsvdir/current, recorded, not followed), the /etc/runit directory (the 1, 2 and 3 stage scripts, ctrlaltdel and the runsvdir run-level directories of service links) and the /etc/sv service definitions (run, finish, log/run, down and control files) are hashed as startup files, as metadata and SHA-256 only, by agents that report them. Startup Files evaluates which run, finish, log/run and control programs runsv runs for each service in /etc/service, from this recorded metadata only: symlinks are resolved through recorded entries inside these paths, never on the host, and a link leading elsewhere stays unobserved. Newer agents record directory paths and permission bits within these roots. Older reports infer directories from descendant files, so an empty down, log or control directory may appear absent. It also shows recorded boot-enablement evidence for runit.service from /etc/systemd/system metadata (.wants, .requires and .upholds links, a mask to /dev/null, a local unit file and drop-ins); a link is configuration, not proof that runsvdir runs. Service directories outside these paths (such as /usr/share/runit/sv or a runsvdir started with another directory), the supervise state under /run/runit, the contents of run scripts (including any chpst privilege drop), whether runsvdir runs (and so whether programs start automatically and as which account), and the programs themselves are not evaluated. Newer agents check the noexec mount flag on the open file while hashing. This describes the agent mount namespace only.',
    'lighttpd: the /etc/lighttpd directory (lighttpd.conf, conf-available, conf-enabled and any other files it holds, including certificates and keys, as metadata and SHA-256 only) is hashed as startup files, and agents that report them reduce every *.conf file under it, from the hashed bytes, to lighttpd 1.4.74 configuration tokens. This view evaluates /etc/lighttpd/lighttpd.conf and its includes and shows the include_shell commands lighttpd runs through $SHELL -c as root while it parses the configuration, the piped loggers (server.errorlog, server.breakagelog and accesslog.filename starting with |) and the FastCGI/SCGI bin-path backends it starts as server.username, each with its source line and enclosing conditional. Keys, references and integers are kept; strings are kept only for include targets, conditional selector fields and patterns, var.* values (a key without a dot, such as conf_dir in the Fedora stock file, is the var.* key of that name, as lighttpd reads it), the account, logger and syslog settings, keys the same file references (except credential-named keys such as passwords, secrets, tokens, keys and auth.*, mysql-vhost.*, secdownload.* and ssl.* settings and the names their values are built from, whose values are dropped and make a command built from them a blocking gap), and backend extension and option names with bin-path and max-procs values. Every other string, including socket paths, bin-environment names and values and any bare string outside those positions (also in files lighttpd would reject), is dropped, and kept strings use the same best-effort redaction. include_shell output is not captured, so a configuration that uses include_shell reports a blocking gap. /etc/passwd and /etc/group are not captured either; instead, agents look up through NSS each literal string a file assigns to server.username or server.groupname (only those names, and only uid and gid) when they collect it, so commands show the UID and GID lighttpd drops to and whether lighttpd rejects an unknown user or group. These lookups are a snapshot from collection time; an account built from variables or with +, and older agents, leave a blocking gap with the account shown by name; symlinks are followed only to a reported file under /etc/lighttpd, and included files outside it (such as /usr/share/lighttpd helper scripts), files over 1 MiB, not UTF-8 or with NUL bytes are not observed. On dpkg hosts agents also report dpkg-query -S/-W output for every reduced file with the md5 of the hashed bytes, and this view classifies each file and the file each command comes from (through a conf-enabled symlink to the file it names) as custom, modified, unverifiable or unknown. A matching digest comes from the package database on the target itself, so it is never shown as verified; RPM hosts and older agents report no package evidence. The service is assumed to start as root with SHELL unset in /. Configuration passed with -f, cgi.assign interpreters, mod_magnet scripts, module load success, whether lighttpd runs and the commands themselves are not evaluated.',
    'LVM2: /etc/lvm/lvm.conf and /etc/lvm/lvmlocal.conf are hashed as startup files, and agents that report them parse both from the hashed bytes with the lvm2 2.03.16 libdm-config rules. This view shows the thin/cache check, dump and repair executables, vdoformat and fsadm programs lvm commands run as root, the lvmlockctl kill command with the argv lvmlockctl --kill runs (read back through lvm config, at most 256 characters, absolute path only, the VG name appended, split without a shell, at most 32 arguments), and the dmeventd executable, plugin libraries and thin/vdo commands, with each value\'s source after the lvm.conf, lvmlocal.conf and host-tag merge. Agents keep only those settings, section tags filters and the tags section; every other value is dropped, command settings use best-effort redaction and values are bounded to 512 characters. A file LVM would reject is shown with its reason and line, because every LVM command then fails. Newer agents also list /etc/lvm one level deep and reduce each host-tag file (/etc/lvm/lvm_<tag>.conf) the same way, so the cascade follows every host tag; a tag file an agent did not report, or one behind a symlink, stays a blocking gap. A custom path inside /etc/lvm, or /etc/lvm itself, keeps its own walk instead of the listing. Profiles, the archive, backup, cache and devices directories, configuration passed with --config or LVM_SYSTEM_DIR, copies in the initramfs, whether dmeventd runs, which volumes are thin, cache, VDO or monitored, and the programs themselves are not observed or evaluated. A custom /etc/lvm path saved earlier keeps its own scope and leaves the two files to built-in scope. On dpkg hosts newer agents also report bounded dpkg-query -S/-W output for the cascade files they reduced, and each file is classified as custom, modified, unverifiable (its md5 matches the package database, which is not authentication) or unknown, with the file and class behind each program setting and the settings named in unverified files listed for review. Older agents and RPM hosts show that provenance was not reported. A provenance class is never a safety verdict.',
    'ISC dhcpd: /etc/dhcp/dhcpd.conf, /etc/dhcp/dhcpd6.conf and the Debian-family /etc/default/isc-dhcp-server command-line defaults are hashed as startup files, as metadata and SHA-256 only (dhcpd.conf can hold TSIG and OMAPI key secrets, which are never stored), and agents that report them reduce /etc/dhcp/dhcpd.conf, from the hashed bytes, to the dhcpd 4.4.3-P1 conflex tokens. This view shows which execute() programs dhcpd runs on lease commit, release, expiry and transmission, in which scope and under which conditions, as the -user account it drops to, and which global-scope ones it runs as root at every start and dhcpd -t, with replacement by later or inner on statements. Only structural punctuation, keywords and the values of execute() arguments, include targets, scope declarations and if, elsif and switch conditions are stored; every other value, including key secrets, is dropped with its punctuation, and kept strings use the same best-effort redaction. Agents that report /etc/default/isc-dhcp-server reduce it to its variable names and the INTERFACESv4/INTERFACESv6 values (every other value is dropped) and record whether /etc/ltsp/dhcpd.conf exists, and the view builds the packaged isc-dhcp-server.service command line from them: interface words that add -user, -group, -cf, -t or an option dhcpd rejects change the account, the configuration read or whether dhcpd reads it at all, and other exported variables are blocking gaps. Without that report the -user account assumes the packaged unit (-user dhcpd -group dhcpd). Unit drop-ins, whether the accounts exist, whether a class or host matches a client and argument expressions are not evaluated. /etc/ltsp/dhcpd.conf, which the Debian-family unit passes with -cf when it exists, is reduced and evaluated the same way, and when dhcpd reads it the /etc/dhcp/dhcpd.conf view names it as the evaluated file. dhcpd6.conf is hashed but not parsed. Agents that report them also read the files include statements in these two files name, when the target is a normalised absolute path below /etc, without following symlinks, depth first to a nesting depth of 8 and at most 32 files, and reduce them the same way; the view evaluates them with the including file, and every program, error and gap names its file. Included files are not hashed as startup files, so a change to one shows only through the evaluated programs. Other include targets (relative, outside /etc, symlinked or past the limits), the rest of /etc/dhcp (dhclient hooks are described separately, leases are not captured), the RPM-family /etc/sysconfig/dhcpd, configuration passed with -cf, whether dhcpd runs and the programs themselves are not observed or evaluated. A custom /etc/dhcp or /etc/default path saved earlier keeps its own scope and leaves these files to built-in scope.',
    'PostgreSQL: the Debian-family /etc/postgresql directory (postgresql.conf, conf.d, pg_hba.conf, pg_ident.conf, start.conf, pg_ctl.conf and environment for each version and cluster, as metadata and SHA-256 only) is hashed as startup files by agents that report it, and agents that report parsed statements let this view evaluate, for each /etc/postgresql/<version>/<cluster>/postgresql.conf, which archive, restore, recovery and ssl_passphrase commands the server runs through /bin/sh -c and which archive and preload libraries it loads as the postgres account, with the PostgreSQL 16 rules. Only include directives and the settings the evaluation reads keep their values; every other value is dropped, and lines PostgreSQL rejects keep only their line number. Commands use the same best-effort credential redaction as cron commands. postgresql.auto.conf (written by ALTER SYSTEM, read last) is collected and parsed the same way from Debian-family cluster data directories (/var/lib/postgresql/<version>/<cluster>/postgresql.auto.conf only; nothing else in the data directory is read, and symlinked version or cluster directories are not followed). An evaluation whose data_directory names any other location, or whose postgresql.auto.conf was not reported (older agents, or a missing file), keeps a blocking gap for it. On the RPM family, postgresql.conf and postgresql.auto.conf are collected and parsed the same way from the distribution data directory /var/lib/pgsql/data and PGDG /var/lib/pgsql/<version>/data only; nothing else in those data directories is read, symlinked version or data directories are not followed, and each such postgresql.conf is evaluated with its own directory as the -D data directory (a unit whose PGDATA names another location is not evaluated). Included files outside /etc/postgresql and symlinked files are not observed. /etc/postgresql-common, settings passed on the command line, recovery and standby signal files, whether the server runs and the commands themselves are not evaluated.',
    'cloud-init scripts: agents that report it hash every file under /var/lib/cloud/scripts (the per-boot, per-instance, per-once and vendor directories) as startup files, metadata and SHA-256 only, with symlinks recorded and not followed. cloud-init\'s final stage runs, as root and with no shell, every executable regular file in per-boot on every boot, in per-instance once per instance ID and in per-once once, sorted by name and including dotfiles and backup names that run-parts would skip. Fixed boot and semaphore markers are checked as metadata. Instance user-data and vendor-data contents are not read. Agents that also report the per-boot, per-instance and per-once listing (directory state, noexec mount flag, entry type and mode, symlink text and followed stat, never contents) have it evaluated with the cloud-init 24.4 runparts rules, which shows the scripts that would run in order and the skipped entries with reasons; incomplete or unobserved listings are blocking gaps, and agents that do not report the listing leave it unevaluated. A non-default cloud_dir, effective enablement, cloud_final_modules membership, user-data scripts and the scripts themselves are not evaluated. A saved custom /var/lib or /var/lib/cloud path keeps its own walk and leaves this directory to it.',
    'syslog-ng: the /etc/syslog-ng directory (syslog-ng.conf, conf.d, scl.conf, patterndb.d and any other files it holds, as metadata and SHA-256 only) and the Debian-family /etc/default/syslog-ng or RPM-family /etc/sysconfig/syslog-ng option files (which supply SYSLOGNG_OPTS, such as --user and -f) are hashed as startup files by agents that report them. Agents that report them also reduce each option file, from the hashed bytes, to its SYSLOGNG_OPTS values (other variables are dropped), and this view evaluates the packaged service command line with the syslog-ng 4.3.1 and systemd 255 rules: the account the configured commands run as (--user/--group, otherwise root), the configuration file syslog-ng loads and whether it starts, exits or refuses its options. Agents that report them also reduce every regular file under /etc/syslog-ng, from the hashed bytes, to the statements, names, references and redacted command strings the syslog-ng 4.3.1 command contract reads (other values never leave the host), and this view evaluates /etc/syslog-ng/syslog-ng.conf and its includes: the program() sources and destinations, hook-commands() and confgen exec() commands, whether each is referenced by a log path, its source line, and the account from the service command line. Include globs, included directories and missing include targets are evaluated only from a complete collection of /etc/syslog-ng; an include target with no recorded file is evaluated as an empty directory with a blocking gap, because inventories do not record empty directories. Refused, unreported and symlinked files leave a blocking gap. New agents also capture reduced SCL files under /usr/share/syslog-ng/include and the system unit with its drop-ins. Other include roots, other init systems, runtime state and command behavior remain unobserved. A custom /etc/default or /etc/sysconfig path saved earlier keeps its own scope and leaves these files to built-in scope.',
    'collectd: the Debian-family /etc/collectd directory (collectd.conf, collectd.conf.d, collection.conf, filters.conf and thresholds.conf), the RPM-family /etc/collectd.conf and the /etc/collectd.d directory are hashed as startup files, as metadata and SHA-256 only (network plugin passwords and other values are never stored), by agents that report them, and agents that report parsed items let this view evaluate, for /etc/collectd/collectd.conf and /etc/collectd.conf, which Exec programs the exec plugin starts and which NotificationExec programs it runs on every notification, with which argv and as which user[:group], with the collectd 5.12.0 rules. Only top-level Include (with Filter), LoadPlugin, AutoLoadPlugin and PluginDir items and <Plugin exec> blocks keep their values; every other value, including network plugin passwords, is dropped. Exec arguments use the same best-effort credential redaction as cron commands. /etc/passwd and /etc/group are not captured; instead, agents look up each Exec and NotificationExec user and group name through NSS when they collect a file (only those names, and only uid and gid), so each program shows its uid, gid and effective gid, whether collectd refuses it as root or as an unknown user, and whether it keeps the root group. These lookups are a snapshot from collection time, and older agents leave accounts shown by name only. Agents can identify an explicit -C file among captured configurations. An additional saved path can cover a collectd.conf or files ending in .conf within collectd or collectd.d. Uncaptured Include targets, symlinks, unsupported text, Python and Perl plugins and the programs themselves remain unassessed. Process sightings do not prove which version was loaded.',
    'Samba: the /etc/samba directory (smb.conf, files it includes there, and any other files it holds, such as smbpasswd or lmhosts, as metadata and SHA-256 only) and the RPM-family /etc/sysconfig/samba options file (which supplies SMBDOPTIONS and NMBDOPTIONS) are hashed as startup files, and agents that report them reduce every regular file under /etc/samba from the hashed bytes to logical lines with the Samba 4.19 tini.c rules. This view evaluates /etc/samba/smb.conf and its includes and shows which root preexec/postexec commands smbd runs as root, which preexec/postexec commands it runs as the connecting user or force user account, for which share (including the implicit IPC$ share), whether a failing command refuses the connection, which dfree command programs it runs on a free-space query (as the same account, keeping the root group) and which magic script names make it run a client-written file when the client closes it, which print, lpq, lprm, lppause, lpresume, queuepause and queueresume commands the generic print backend runs on printable shares (every printing type except cups and iprint, including the defaults that printing = sets in a share), with the account each runs as: print as the share account, lpq as root from samba-bgqd and also as the share account, lprm, lppause and lpresume as the account the client authenticated as on the SPOOLSS pipe (force user and admin users do not change it), and queuepause and queueresume as root, and which global user, group, share and printer management scripts, panic action and other configured programs it runs, with each source line, and which % substitutions each command holds: for root preexec/postexec and preexec/postexec, what smbd substitutes for each and whether the connecting client chooses that text (%U, %m, %L and %M; smbd keeps only lowercase letters, digits, dot, dash, underscore and space in the first three, and /bin/sh splits that text at spaces); for dfree command and magic script, the same client-chosen macros under the global substitution smbd uses, which leaves the account and share macros %u, %g, %G, %H, %S and %P literal, with dfree command executed as one program path without a shell (so a value with a space never runs) and magic script naming the file whose close runs it. Only section names and the parameters the evaluation reads keep their text; every other line, including passwords and smbpasswd entries, is dropped, and commands use the same best-effort redaction as cron commands. A file Samba would reject is shown with its line, because smbd then does not load it. Files included from outside /etc/samba, symlinked files, % substituted includes, the registry configuration backend, the contents of /etc/passwd (instead, agents look up each force user name through NSS when they collect a file, the controller resolves a force user only from the lookup made for that file, and a missing lookup is a blocking gap), the private and state directories under /var/lib/samba, options set in the service unit or passed on the command line (-s), AD DC commands, the content of client-written magic scripts, whether smbd runs and the commands themselves are not observed or evaluated. A custom /etc/sysconfig path saved earlier keeps its own scope and leaves the options file to built-in scope.',
    'CUPS: the /etc/cups directory (printers.conf, classes.conf, cups-files.conf, cupsd.conf, ppd, ssl and any other files it holds, as metadata and SHA-256 only; certificates and keys are never stored) is hashed as startup files, and agents that report it reduce printers.conf and cups-files.conf from the hashed bytes to the directives the CUPS 2.4.7 rules read (queue sections, DeviceURI, State, User, Group, ServerRoot and ServerBin). DeviceURI values are sent as the argv[0] cupsd builds, without the user:password part. A DeviceURI that could still carry a credential (an @ left after that part, as in smb://workgroup/user:password@server/share, a fragment, or a query option other than the known backend options such as serial, uuid or waitjob) is withheld and shown as a gap, so device URI credentials never leave the host. For such a URI, agents send only its scheme when the scheme is a plain URI scheme whose backend exists under /usr/lib/cups/backend, so that queue still shows its backend, file check and run-as account with argv[0] withheld; any other withheld URI hides the row of its queue and leaves the view incomplete. This view shows, for each printers.conf queue, the <ServerBin>/backend/<scheme> program cupsd runs on every print job, its argv[0], whether cupsd refuses it on ownership or permissions, and whether it runs as root (a backend with no world-execute bit) or as the configured User (normally lp), from read-only stat() metadata of the backends under /usr/lib/cups and passwd/group lookups of the accounts cups-files.conf names. The scheduler UID is observed when available, otherwise the view assumes the packaged root service. ServerBin locations outside /usr/lib/cups require /usr/libexec/cups or a separately selected directory. Class counts omit member names. cupsd rewrites printers.conf and subscriptions.conf when queue state changes, so a changed hash there does not by itself mean an administrator edited a device URI. Filters and notifiers (which never run as root through this path), class routing, configuration passed with cupsd -c or -s and the backend programs themselves are not observed or evaluated.',
    'fail2ban: updated agents hash /etc/fail2ban and reduce the settings the jail contract reads from jail.conf, jail.local and jail.d. They also report bounded action.d and filter.d definitions, server settings and visible directory selection (-c). Startup Files shows enabled jails, root action templates, family variants and unresolved tags. Redaction is best effort. Python actions (*.py), live filter matches, directories outside inspection scope and real ticket values remain unverified. Nothing is executed.',
    'Squid: the /etc/squid directory (squid.conf, conf.d and any other files it holds, such as cachemgr.conf, mime.conf or errorpage.css, as metadata and SHA-256 only; helper credentials, cachemgr passwords and other values are never stored) is hashed as startup files. Agents that report it split /etc/squid/squid.conf and every other regular file under /etc/squid, from the hashed bytes, into the logical lines Squid 6.10 reads (first-CR cut, # comments, backslash continuation and the 8 KiB line limit), and this view shows the url_rewrite_program, store_id_program, auth_param program and external_acl_type helpers squid starts for proxied requests, with their executable, argv and whether they run as cache_effective_user or the compiled-in default account. Only helper, include, if/else/endif, cache_effective_user/group and configuration_includes_quoted_values lines keep their text, and other helper directives keep only their name; every other value, including cachemgr passwords, stays on the host. Helper lines use the same best-effort redaction as cron commands and kept text is bounded to 512 characters; either makes the view incomplete. Absolute include paths below /etc/squid are resolved from a complete inventory with the glob(3) rules squid uses (the matches of each word sorted, * and ? never matching a leading dot, no match being fatal) and the matched files are evaluated; includes outside /etc/squid or relative to the squid working directory, bracket expressions and wildcards in directory names, symlinks, matched directories, files from older agents or not UTF-8, an incomplete inventory and several matches whose order would depend on the squid locale are blocking gaps. Empty directories are not recorded by the inventory. Agents that report it also hash the RPM-family /etc/sysconfig/squid unit environment file as a startup file, metadata and SHA-256 only: the packaged squid.service passes its SQUID_OPTS and SQUID_CONF to squid as options and squid -f, and its ExecStartPre script cache_swap.sh sources the file as root shell code. A changed hash there can point squid at a different configuration file or change how it starts. The file is not yet parsed, so the configuration this view evaluates is still assumed to be /etc/squid/squid.conf. Per-process macros, configuration passed with squid -f or set in the service unit or a drop-in, the compiled-default helpers (unlinkd, pinger, logfile daemon) and SSL helper programs, whether squid runs and the helper programs themselves are not observed or evaluated. A custom /etc/sysconfig path saved earlier keeps its own scope and leaves the options file to built-in scope.',
    'DKMS: the /etc/dkms directory (framework.conf, the framework.conf.d drop-ins, per-module overrides such as <module>.conf or <module>-<version>.conf, and any other files it holds, such as signing helpers or packaging templates) is hashed as startup files by agents that report it. dkms sources framework.conf, every framework.conf.d/*.conf file and each matching per-module override with bash as root on every add, build, install, status and remove, including when a kernel package or module package triggers it, so any line in them runs as root. Agents that report them also reduce framework.conf, each non-hidden framework.conf.d/*.conf drop-in and each top-level /etc/dkms/*.conf override, from the hashed bytes, to their non-comment lines (a line the best-effort credential redaction would change or over 4096 characters is withheld by number, and more than 1024 lines truncate; either makes the view incomplete). This view evaluates them with the dkms 3.0.11 rules: the framework files in source order, whether each holds only literal assignments, the dkms_tree and sign_file they set, and each override\'s POST_ADD, PRE_BUILD, POST_BUILD, PRE_INSTALL, POST_INSTALL and POST_REMOVE hook and MAKE, MAKE_MATCH and CLEAN values, including values dkms re-parses and command substitutions that run when it sources them. Agents that report it also list /usr/src once (never walking the source trees) and reduce each /usr/src/<module>-<version>/dkms.conf the same way; when the file\'s literal PACKAGE_NAME and PACKAGE_VERSION name its directory, this view evaluates that module\'s chain (dkms.conf, then its /etc/dkms overrides) and shows where each hook program would run from. For each literal hook path a module dkms.conf names, agents that report it also give the lstat kind and execute bit of that path inside /usr/src/<module>-<version> (without following symlinks or reading the file), so this view shows whether dkms runs or skips the hook, assuming the dkms tree source link points there and build is its cp -a copy. Modules whose source tree is elsewhere, which modules are actually added to the dkms tree (/var/lib/dkms) and for which kernels, the contents of the hook scripts, the bits of hooks set by /etc/dkms overrides or through symlinks, which MAKE a kernel selects, the kernel postinst.d hooks that start dkms, whether dkms is installed and the programs themselves are not observed or evaluated, so the result is never complete.',
    'ifplugd: agents that report it hash every file under /etc/ifplugd (ifplugd.action, the action.d programs and any other files it holds) and the Debian-family /etc/default/ifplugd defaults file as startup files, metadata and SHA-256 only. ifplugd runs its -r program, by default /etc/ifplugd/ifplugd.action, as root on every link up and down, and the stock action script hands the event to run-parts over /etc/ifplugd/action.d, so a new or changed executable there runs as root on the next cable or carrier change. The init script and the udev hotplug agent (/lib/udev/ifplugd.agent) source /etc/default/ifplugd as root shell code, and its INTERFACES, HOTPLUG_INTERFACES and ARGS values decide which daemons start with which options. Agents that report it also reduce /etc/default/ifplugd to the INTERFACES, HOTPLUG_INTERFACES, ARGS, ARGS_*, IFPLUGD and DAEMON assignments (other values are withheld), and this view evaluates which ARGS the init script and the udev agent pass. Those agents also list /sys/class/net read-only (each interface name, whether it has a device entry and its type) and report whether /usr/sbin/ifplugd passes the executable test of the udev agent, so this view resolves which interfaces get a daemon at boot and on hotplug. That listing is taken at collection time, not at boot or at the hotplug event, and an older agent, an unreadable listing or an unexpected interface name keeps interface selection a blocking gap. Each listed start shows its daemon-specific ARGS overrides (-r, -x and -I) and the selected interface. The default action.d ordering applies only to the stock program. Custom program contents are not evaluated. Updated agents report package status, the visible daemon executable and the fixed udev helper digest at inspection time. Local dpkg evidence cannot authenticate files. Other service options, udev rules and script contents remain unassessed. A custom /etc/default path saved earlier keeps its own scope and leaves the defaults file to built-in scope.',
    'pam_namespace: This view evaluates /etc/security/namespace.conf, /etc/security/namespace.d and /etc/security/namespace.init, including iscript= paths. pam_namespace.so may run initialization scripts as root. Service entries show possible calls, subject to stack controls and the login context.',
    'PAM service stacks: session includes and namespace references under /etc/pam.d and /usr/lib/pam.d are evaluated from reduced evidence. Authentication settings, application service choices and runtime control flow are not observed or evaluated.',
    'HAProxy: the /etc/haproxy directory (haproxy.cfg, the RPM-family conf.d directory, error pages, Lua files and any other files it holds, including certificates and keys, as metadata and SHA-256 only) and the Debian-family /etc/default/haproxy or RPM-family /etc/sysconfig/haproxy unit environment files (which supply CONFIG, EXTRAOPTS and OPTIONS) are hashed as startup files. Agents that report it tokenize /etc/haproxy/haproxy.cfg and each .cfg file the RPM-family unit loads from /etc/haproxy/conf.d, from the hashed bytes, with the HAProxy 2.8 parse_line rules and keep only the words the evaluation reads (section headers, dot directives, check-type options, external-check, master-worker, chroot, lua-load, default-path and program command lines in full; server, user and group lines with their first value; every other line as its keyword alone, so userlist passwords and stats credentials stay on the host). This view shows which program sections the master process starts with which argv and as which user, which external-check commands workers fork for health checks, and which lua-load and lua-load-per-thread files run under the starting account (normally as root) while the configuration is parsed. command and lua-load values use the same best-effort redaction as cron commands, and kept text is bounded to 512 characters; either makes the view incomplete, as does a line using $.SECTION. The conf.d files are evaluated after haproxy.cfg as one configuration, in the order HAProxy loads them: entries whose name does not start with a dot and whose first .cfg ends the name, sorted by byte value (HAProxy does not set a locale); directories and other non-regular entries are skipped, as HAProxy skips them. The Debian-family unit loads haproxy.cfg only, so entries from conf.d run there only when the unit is changed. A conf.d file from an older agent, not UTF-8 or behind a symlink, a symlinked conf.d directory and an incomplete /etc/haproxy inventory are blocking gaps. Detailed inspections check the merged service command, -f arguments and supported environment settings. Configuration files and Lua files outside /etc/haproxy, unsupported unit settings, whether haproxy runs and the programs, check commands and Lua code themselves are not observed or evaluated. A custom /etc/default or /etc/sysconfig path saved earlier keeps its own scope and leaves these files to built-in scope.',
    'Exim: detailed inspections of /etc/exim4, /var/lib/exim4 and /etc/exim can show pipe and queryprogram command sites, router references, configured accounts and package evidence. Arguments and expansion bodies are withheld. Custom configuration, effective accounts, aliases, filters and generated source lines can remain unknown.',
    'GDM: agents that report them hash every file under the Debian-family /etc/gdm3 directory and the upstream and RPM-family /etc/gdm directory (the Init, PostLogin, PreSession and PostSession script directories, custom.conf or daemon.conf, Xsession and any other files they hold) as startup files. Scripts are recorded by metadata and SHA-256. gdm runs, as root, the first executable regular file among <phase>/<display name>, <phase>/<remote host> and <phase>/Default in each of those script directories: Init when it starts a legacy Xorg display (never for XDMCP, remote-login or user-display-server sessions), PostLogin and PreSession before the user session starts (a non-zero exit blocks the login) and PostSession after it ends. This view evaluates each directory\'s stored metadata (whether each candidate is a regular file with an execute bit) to show, per phase, every script gdm could run, the display name or remote host that selects it, whether its failure blocks the login, and the inert entries. Symlinked scripts are not followed and an incomplete inventory leaves the evaluation incomplete, both as blocking gaps; an empty directory is indistinguishable from an absent one and runs nothing either way. Agents reduce six settings for the effective GDM display configuration, including the /run/gdm/custom.conf override. Unknown build options leave affected phases unresolved. The compiled GDMCONFDIR, live displays, remote hosts, daemon state, symlink targets and the scripts\' contents and behaviour are not observed or evaluated.',
    'D-Bus system bus: agents that report them list /usr/local/share/dbus-1/system-services, /usr/share/dbus-1/system-services and /lib/dbus-1/system-services once each and hash their top-level *.service files, including local package comparisons when available (symlinked files are recorded, not followed, and at most 128 files per directory are captured). When any client asks for a name that is not yet owned, dbus-daemon --system either asks systemd to start the file\'s SystemdService= unit or has the setuid-root dbus-daemon-launch-helper run its Exec= command as its User=, usually root. On merged-usr hosts /lib is a symlink to usr/lib and is not followed: the /lib directory is reported missing when /usr/lib/dbus-1/system-services is also absent, and is a coverage gap otherwise. A saved custom path that equals, contains or is inside one of these directories keeps its own walk instead of the listing. Agents that report them also reduce each captured regular file, from the hashed bytes, to the first [D-BUS Service] Name, Exec, User, SystemdService and AssumedAppArmorLabel values, with the same best-effort Exec redaction as cron commands, and report each fully listed directory\'s readdir() order. This view evaluates them with the dbus 1.14.10 rules: which file dbus-daemon loads first for each name, whether activation hands off to a systemd unit, waits for systemd or runs dbus-daemon-launch-helper, which <Name>.service file the helper reads, and the exact argv and User it runs. A directory without a recorded order, a symlinked or truncated file and a redacted Exec are gaps. The view assumes the packaged default <servicedir> list and --systemd-activation, because the <servicedir> entries in /etc/dbus-1/system.conf, /usr/share/dbus-1/system.conf and system.d and the dbus-daemon command line are not observed, so the result is never complete. Session-bus services, whether dbus-daemon runs, whether the User account exists, bus security policy, the systemd units named by SystemdService and the programs themselves are not evaluated.',
    'Symlink targets are recorded, not followed. Custom scope does not imply individual jobs or referenced scripts were inspected.',
    'Package ownership/default authenticity and custom-versus-vendor origin are not assessed; no AI classification is made.',
    'Exception for at queues: Debian-family at job files in /var/spool/cron/atjobs are parsed into a queue, job number, scheduled time, owner and up to 32 command lines from the hashed bytes by agents that report them. Exported environment values are counted, never stored; commands use the same best-effort redaction; unrecognized layouts are shown as unparsed. Whether atd runs is not evaluated, and the RHEL-family /var/spool/at queue is outside built-in scope.',
]


def within(path,roots):
    return any(path==root or path.startswith(root+'/') for root in roots)


def mechanism(path):
    # Host-tag files are the only /etc/lvm names the built-in listing captures (#1599); the rest of a
    # custom /etc/lvm walk stays additional scope.
    if persistence.lvm_tag_file(path):return 'lvm_tags','LVM host-tag configuration'
    # Only the two RPM data-directory configuration files are PostgreSQL configuration (#1597); the rest of
    # a custom /var/lib/pgsql walk stays additional scope.
    if (path==persistence.POSTGRESQL_RPM_ROOT or path.startswith(persistence.POSTGRESQL_RPM_ROOT+'/')) and not persistence.POSTGRESQL_RPM_FILE.fullmatch(path):
        return 'additional','Additional inventory scope'
    # Module dkms.conf files are the only /usr/src names the built-in listing captures (#1524 increment 4).
    if persistence.dkms_module_conf(path):return 'dkms_modules','DKMS module configuration'
    # Top-level *.service files are the only D-Bus service directory names the built-in listing captures
    # (#1874 increment 2); the rest of a custom walk over those directories stays additional scope.
    if persistence.dbus_service_root(path) and not persistence.dbus_service_file(path):
        return 'additional','Additional inventory scope'
    for key,label,prefix in CATALOG:
        if path==prefix or path.startswith(prefix+'/') or (prefix=='/etc/cron' and (path.startswith('/etc/cron.') or path=='/etc/crontab')):
            return key,label
    return 'additional','Additional inventory scope'


CRON_FILES=('/etc/crontab',)
CRON_DIRS=('/etc/cron.d','/var/spool/cron/crontabs','/var/spool/cron')


def jobs_state(entry):
    """Whether parsed jobs exist, were not reported (older agent) or do not apply."""
    if 'cron' in entry:return 'parsed'
    path=entry['path'];parent=path.rsplit('/',1)[0]
    return 'not_reported' if entry['kind']=='regular' and (path in CRON_FILES or parent in CRON_DIRS) else 'not_crontab'


def at_state(entry):
    """Whether a parsed at job exists, was not reported (older agent) or does not apply."""
    if 'at' in entry:return 'parsed'
    path=entry['path'];name=path.rsplit('/',1)
    return 'not_reported' if entry['kind']=='regular' and name[0]==persistence.AT_SPOOL_DIR and re.fullmatch(r'[a-zA-Z=][0-9a-f]{13}',name[1]) else None


def anacron_state(entry):
    """Whether parsed anacron jobs exist, were not reported (older agent) or do not apply."""
    if 'anacron' in entry:return 'parsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path']==persistence.ANACRONTAB else None


def anacron_text(entry):
    return ' '.join(j['identifier']+' '+j['command'] for j in entry.get('anacron',{}).get('jobs',()))


def tcp_wrappers_state(entry):
    """Whether parsed TCP wrappers commands exist, were not reported (older agent) or do not apply."""
    if 'tcp_wrappers' in entry:return 'parsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path'] in persistence.TCP_WRAPPERS_FILES else None


def tcp_wrappers_view(entry,inventory):
    """Parsed commands with reachability: a match in hosts.allow returns before hosts.deny is read,
    unless an aclexec up to that entry can unmatch it; later entries in a file are never read."""
    parsed=dict(entry['tcp_wrappers']);allow=persistence.TCP_WRAPPERS_FILES[0];shadow=None;unknown=None
    if entry['path']!=allow:
        other=next((e for e in inventory['entries'] if e['path']==allow),None)
        if other is None:unknown=None if allow in inventory['missing_roots'] else 'hosts.allow was not collected in this inventory'
        elif other['kind']!='regular':unknown='hosts.allow is a symlink, which is recorded and not followed'
        elif 'tcp_wrappers' not in other:unknown='hosts.allow commands were not reported by this agent version'
        elif not other['tcp_wrappers']['parsed']:unknown='hosts.allow could not be parsed'
        elif other['tcp_wrappers']['unconditional_line'] is not None and not other['tcp_wrappers']['aclexec_through_unconditional']:
            shadow={'path':allow,'line':other['tcp_wrappers']['unconditional_line']}
    first=parsed['unconditional_line'];commands=[]
    for item in parsed['commands']:
        item=dict(item);local={'path':entry['path'],'line':first} if first is not None and item['line']>first else None
        by=local or shadow
        item.update(reachability='shadowed' if by else 'unknown' if unknown else 'reachable',shadowed_by=by)
        commands.append(item)
    if 'tcp_wrapper_host' in inventory:
        host = inventory['tcp_wrapper_host']
        parsed['libwrap'] = {k: host[k] for k in ('executables', 'limited')}
        if 'setup' in host:
            parsed['rpm_setup'] = ('unknown' if host['setup'] is None else
                                   'owned' if entry['path'] in host['setup'] else 'not_listed')
    parsed.update(commands=commands,reachability_unknown=unknown,
                  reachable=sum(c['reachability']=='reachable' for c in commands))
    return parsed


def kdump_state(entry):
    """Whether parsed kdump hooks exist, were not reported (older agent) or do not apply."""
    if 'kdump' in entry:return 'parsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path']==persistence.KDUMP_CONF else None


KDUMP_DIR='/etc/kdump'


def kdump_directory_listings(inventory):
    """Build kdump_hooks.assess listings for /etc/kdump/{pre,post,emergency}.d from the stored inventory (#1538).

    The inventory records files and symlinks only, never directories, so an absent and an empty hook directory
    look the same; both run nothing. Either counts as observed only when /etc/kdump was a missing root or the
    inventory is a complete collection that covered it. Returns ``(listings, gaps)``; each gap blocks."""
    entries={e['path']:e for e in inventory['entries'] if e['path']==KDUMP_DIR or e['path'].startswith(KDUMP_DIR+'/')}
    missing=any(KDUMP_DIR==root or KDUMP_DIR.startswith(root+'/') for root in inventory['missing_roots'])
    scoped=any(KDUMP_DIR==root or KDUMP_DIR.startswith(root+'/') for root in inventory['scope'])
    listings={};gaps=[]
    for stage,directory in kdump_hooks.HOOK_DIRS.items():
        if missing:listings[stage]={'state':'absent'};continue
        if not scoped:
            gaps.append({'code':'directory_not_in_scope','path':directory,'blocking':True})
            continue
        # A symlinked /etc/kdump or hook directory is recorded without being followed, so nothing behind it is seen.
        link=next((p for p in (KDUMP_DIR,directory) if entries.get(p,{}).get('kind')=='symlink'),None)
        if link:
            gaps.append({'code':'directory_symlink_not_followed','path':link,'blocking':True})
            continue
        if entries.get(directory,{}).get('kind')=='regular':listings[stage]={'state':'not_directory'};continue
        children={}
        for path,entry in entries.items():
            if not path.startswith(directory+'/'):continue
            name,_,rest=path[len(directory)+1:].partition('/')
            if rest:children.setdefault(name,{'name':name,'type':'directory','mode':None})
            elif entry['kind']=='symlink':children[name]={'name':name,'type':'symlink','mode':entry['mode']}
            else:children[name]={'name':name,'type':'file','mode':entry['mode']}
        if inventory['state']!='collected':
            gaps.append({'code':'inventory_incomplete','path':directory,'blocking':True})
        if children or inventory['state']=='collected':listings[stage]={'state':'listed','entries':list(children.values())}
    return listings,gaps


def kdump_view(entry,inventory):
    """The crash-time run sequence: the parsed kdump.conf hooks with the captured hook directories in kdumpctl order.

    The kdump.conf hooks come from the agent's report of the hashed bytes; the directory entries are evaluated with
    app/kdump_hooks rules from stored mode and kind. Hook contents are never read. Never a safety verdict."""
    report=entry['kdump']
    listings,gaps=kdump_directory_listings(inventory)
    # assess() needs configuration text only for the refusal checks the agent already made; an empty text gives
    # the directory entries and the default collector, and the agent-reported hooks replace the rest.
    result=kdump_hooks.assess('',listings)
    gaps+=[{'code':g['code'],'path':g.get('path'),'detail':g.get('detail',''),'blocking':g['code'] in kdump_hooks.BLOCKING} for g in result['gaps'] if g['code']!='directory_not_observed']
    directories={stage:{'path':kdump_hooks.HOOK_DIRS[stage],'state':(listings.get(stage) or {}).get('state','not_observed'),
                        'entries':result['directory_entries'][stage]} for stage in kdump_hooks.HOOK_DIRS}
    sequence=[];hooks={h['source']:h for h in report['hooks']}
    def directory_hooks(stage,args,extra=()):
        for item in result['directory_entries'][stage]:
            if item['runs'] is False:continue
            sequence.append({'line':None,'source':stage+'.d','stage':stage,'program':item['path'],'args':list(args),'program_truncated':False,
                             'redacted':False,'on_failure':'warn','observations':list(extra)+([] if item['runs'] else ['unresolved'])})
    if report['parsed'] and report['starts']:
        if 'kdump_pre' in hooks:sequence.append(hooks['kdump_pre'])
        directory_hooks('pre',())
        sequence.append(hooks['core_collector'])
        directory_hooks('post',('<dump status>',))
        if 'kdump_post' in hooks:sequence.append(hooks['kdump_post'])
        directory_hooks('emergency',(),('runs_on_capture_failure',))
        if 'kdump_emergency' in hooks:sequence.append(hooks['kdump_emergency'])
    else:sequence=list(report['hooks'])
    blocking=any(g['blocking'] for g in gaps)
    return {'directories':directories,'sequence':sequence,'gaps':gaps[:100],'directories_observed':not blocking,
            'origin':'not_assessed','authorizes_response':False,'contract_version':kdump_hooks.CONTRACT_VERSION}


def kdump_text(entry):
    kdump=entry.get('kdump',{})
    return ' '.join([h['source']+' '+h['program']+' '+' '.join(h['args']) for h in kdump.get('hooks',())]+[r['option'] for r in kdump.get('refusals',())])


def request_key_state(entry):
    """Whether parsed request-key rules exist, were not reported (older agent), or request-key skips the file."""
    if 'request_key' in entry:return 'parsed'
    path=entry['path']
    if persistence.request_key_reads(path):
        if entry['kind']=='regular':return 'not_reported'
        # request-key opens request-key.conf with fopen(), which follows a symlink the inventory does not.
        return 'skipped_kind' if path!=persistence.REQUEST_KEY_CONF else 'not_followed'
    if path.startswith(persistence.REQUEST_KEY_DIR+'/'):
        return 'skipped_subdirectory' if '/' in path[len(persistence.REQUEST_KEY_DIR)+1:] else 'skipped_name'
    return None


def request_key_lookups(inventory):
    """Lines in any read file that make every kernel lookup abort, and whether every read file was parsed."""
    aborts=[];complete=True
    for entry in inventory['entries']:
        state=request_key_state(entry)
        if state in ('not_reported','not_followed') or (state=='parsed' and not entry['request_key']['parsed']):complete=False
        if state=='parsed' and entry['request_key']['universal_abort_line'] is not None:
            aborts.append(f"{entry['path']}:{entry['request_key']['universal_abort_line']}")
    order=request_key_read_order(inventory)
    # An incomplete inventory may have missed drop-ins, so the captured order is only the relative order
    # of the files observed: absolute read positions are not established (#1632 review).
    return {'universal_aborts':sorted(aborts),'complete':complete,'read_order':order,
            'read_order_complete':order is not None and inventory['state']=='collected',
            'shadowed':request_key_shadowed(inventory,order),'provenance':request_key_provenance_view(inventory)}


REQUEST_KEY_PROVENANCE_GAPS=24


def request_key_provenance_view(inventory):
    """Package provenance from RPM or dpkg with controller-maintained archive pins (#1632).

    ``state`` is ``not_reported`` (older agent, or a host without a dpkg database), ``query_failed``,
    ``too_many_files`` or ``evaluated``. Records come from app/request_key_provenance: custom, modified,
    unverifiable, unknown or an authenticated default. Never a safety verdict."""
    rpm='request_key_rpm' in inventory
    data=inventory.get('request_key_rpm' if rpm else 'request_key_dpkg')
    base={'records':{},'complete':False,'gaps':[],'safety':'not_assessed','authorizes_response':False}
    if rpm:base['backend']='rpm'
    if data is None:
        return {**base,'state':'not_reported','gaps':[{'code':'provenance_not_reported','detail':'Package evidence for request-key files was not reported.'}]}
    if data['error'] is not None:
        return {**base,'state':data['error'],'gaps':[{'code':data['error'],'detail':('RPM' if rpm else 'dpkg-query')+' evidence for request-key files was not collected.'}]}
    sha={e['path']:e['sha256'] for e in inventory['entries'] if 'request_key' in e}
    files=[{'path':f['path'],'sha256':sha[f['path']],'md5':f['md5']} for f in data['files']]
    if rpm:result=request_key_provenance.evaluate_rpm(files,data['search'],data['packages'])
    else:result=request_key_provenance.evaluate(files,data['search'],data['packages'],use_archive=True)
    records={r['path']:{k:r.get(k) for k in ('provenance','basis','verification','request_key_file')}|{'gaps':[{'code':g['code'],'detail':g['detail']} for g in r['gaps'][:8]]}
             for r in result['records']}
    return {**base,'state':'evaluated','records':records,'complete':result['complete'],
            'gaps':[{'code':g['code'],'detail':g['detail'],**({'path':g['path']} if g.get('path') else {})} for g in result['gaps'][:REQUEST_KEY_PROVENANCE_GAPS]]}


def request_key_read_order(inventory):
    """The files /sbin/request-key reads, in its order: drop-ins in readdir() order, then request-key.conf (#1632).

    None when two or more drop-ins were captured but the agent did not report the order its walk met them."""
    entries=inventory['entries'];dropins=persistence.request_key_dropins(entries)
    order=inventory.get('request_key_order')
    if order is None:
        if len(dropins)>1:return None
        order=dropins
    conf=[e['path'] for e in entries if e['path']==persistence.REQUEST_KEY_CONF]
    return list(order)+conf


def request_key_shadowed(inventory,order):
    """Rules that never run because a rule read earlier has the same four patterns, keyed by path then line.

    request-key picks the smallest wildcard skip and keeps the first line read on a tie, so identical
    patterns tie on every request. Patterns at the 256-character limit may be truncated and are not
    compared. Without a known read order, only rules within one file are compared."""
    entries={e['path']:e for e in inventory['entries'] if 'request_key' in e}
    groups=[order] if order is not None else [[p] for p in entries]
    shadowed={}
    for group in groups:
        first={}
        for path in group:
            report=entries.get(path,{}).get('request_key')
            if not report or not report['parsed']:continue
            for rule in report['rules']:
                key=(rule['op'],rule['type'],rule['description'],rule['callout_info'])
                if any(len(p)>=256 for p in key):continue
                if key in first:shadowed.setdefault(path,{})[rule['line']]=first[key]
                else:first[key]=f"{path}:{rule['line']}"
    return shadowed


def request_key_view(entry,lookups):
    """One file's parsed rules with its read position and the earlier rule that shadows each one."""
    order=lookups['read_order'];shadowed=lookups['shadowed'].get(entry['path'],{})
    report=entry['request_key']
    return {**report,'rules':[{**r,'shadowed_by':shadowed.get(r['line'])} for r in report['rules']],
            'read_position':order.index(entry['path'])+1 if lookups['read_order_complete'] and entry['path'] in order else None,
            'lookups':{'universal_aborts':lookups['universal_aborts'],'complete':lookups['complete'],'read_order':order,
                       'read_order_complete':lookups['read_order_complete']},
            'provenance':request_key_file_provenance(entry['path'],lookups['provenance'])}


def request_key_file_provenance(path,view):
    """One file's provenance record, with the evaluation state and its shared gaps."""
    record=view['records'].get(path)
    return {**({'backend':'rpm'} if view.get('backend')=='rpm' else {}),
            'state':view['state'],'provenance':record['provenance'] if record else 'unknown',
            'basis':record['basis'] if record else None,'verification':record['verification'] if record else None,
            'gaps':(record['gaps'] if record else [])+view['gaps'],'complete':view['complete'],
            'safety':'not_assessed','authorizes_response':False}


def request_key_text(entry):
    report=entry.get('request_key',{})
    return ' '.join(' '.join((r['op'],r['type'],r['description'],r['callout_info'],r['command'])) for r in report.get('rules',()))


def tcp_wrappers_text(entry):
    return ' '.join(c['option']+' '+c['command']+' '+' '.join(c['daemons']) for c in entry.get('tcp_wrappers',{}).get('commands',()))


AUTOFS_CAPTURE_GAPS=(
    {'code':'map_paths_not_observed','detail':'The agent never looks up map paths, because a lookup at or below an automount point can mount a map or run a program map; whether each named map is a program, a text map or missing is unknown.','blocking':True},
    {'code':'nsswitch_not_observed','detail':'The automount: sources in /etc/nsswitch.conf were not captured; files is assumed, and other sources can add maps.','blocking':True},
)
AUTOFS_SOURCE_STATES=('reported','absent','not_in_scope','not_reported','not_followed','over_limit','binary','not_utf8')


def autofs_state(entry):
    """Whether master-map entries were reported, refused, not reported (older agent) or do not apply."""
    if 'autofs' in entry:return 'resolved' if entry['autofs']['error'] is None else entry['autofs']['error']
    return 'not_reported' if entry['kind']=='regular' and entry['path']==persistence.AUTOFS_MASTER else None


def _autofs_source(inventory,path):
    """The select_master_map input for one autofs configuration file, and why it is or is not observed.

    A file the agent did not report is absent only when this inventory's complete scope covered its path; an
    older agent, a symlink (never followed) or a refused reduction is not observed."""
    entry=next((e for e in (inventory or {}).get('entries',()) if e['path']==path),None)
    if entry is None:
        return ({'missing':True},'absent') if inventory and _lvm_absent(inventory,path) else (None,'not_in_scope')
    if entry['kind']!='regular':return None,'not_followed'
    report=entry.get('autofs_config')
    if report is None:return None,'not_reported'
    if report['error'] is not None:return None,report['error']
    return {'text':report['text']},'reported'


AUTOFS_FAMILY_ENVIRONMENT={'debian':'/etc/default/autofs','rpm':'/etc/sysconfig/autofs'}


def autofs_selection(inventory,family=None):
    """Select the master map from the agent-reduced autofs.conf and service environment file (#1375 increment 7).

    The packaged unit reads /etc/default/autofs on Debian-family hosts and /etc/sysconfig/autofs on RPM-family
    hosts. When the host's package family is unknown, the one present file is used only when the other is proven
    absent; both present, or the other not observed, is a blocking gap."""
    conf,conf_state=_autofs_source(inventory,persistence.AUTOFS_CONF)
    envs={p:_autofs_source(inventory,p) for p in persistence.AUTOFS_ENVIRONMENT_FILES}
    present=[p for p,(_,state) in envs.items() if state not in ('absent','not_in_scope')]
    extra=[]
    if family in AUTOFS_FAMILY_ENVIRONMENT:env_path=AUTOFS_FAMILY_ENVIRONMENT[family];env=envs[env_path][0]
    elif len(present)==1 and all(state=='absent' for q,(_,state) in envs.items() if q!=present[0]):
        env_path=present[0];env=envs[env_path][0]
    elif len(present)==1:
        # The counterpart was not observed, so it may exist; an unobserved file is never treated as absent.
        env_path=present[0];env=None
        extra.append({'code':'environment_file_not_observed','detail':'The host package family is unknown and the other autofs service environment file was not in this inventory\'s scope; which file the autofs unit reads is undetermined.','blocking':True})
    else:
        env_path=persistence.AUTOFS_ENVIRONMENT_FILES[0]
        # Neither file present: the packaged units read the file only if it exists (EnvironmentFile=-).
        env={'missing':True} if all(state=='absent' for _,state in envs.values()) else None
        if len(present)>1:
            env=None
            extra.append({'code':'environment_file_ambiguous','detail':'Both /etc/default/autofs and /etc/sysconfig/autofs exist; which one the autofs unit reads depends on the installed package and is not modelled.','blocking':True})
    selection=autofs_program_maps.select_master_map(conf,env,env_path)
    sources=[{'path':persistence.AUTOFS_CONF,'state':conf_state}]+[{'path':p,'state':state} for p,(_,state) in envs.items()]
    gaps=[{'code':g['code'],'detail':g['detail'],'blocking':bool(g.get('blocking')),
           **{k:str(g[k])[:200] for k in ('path','line') if g.get(k) is not None}} for g in selection['gaps']]+extra
    complete=selection['complete'] and not extra
    effective=selection['effective_name'] if complete else None
    return {'master_map_name':selection['master_map_name'] if complete else None,'effective_name':effective,
            'source':selection['source'] if complete else 'undetermined','environment_path':env_path,
            'family':family if family in AUTOFS_FAMILY_ENVIRONMENT else None,
            'candidates':[str(c)[:200] for c in selection['candidates'][:8]],'sources':sources,'gaps':gaps,'complete':complete,
            # None: undetermined, so /etc/auto.master is listed only as the assumed default.
            'reads_auto_master':None if not complete else effective in (autofs_program_maps.DEFAULT_MASTER_MAP_NAME,persistence.AUTOFS_MASTER)}


def _autofs_nss(inventory):
    row=next((r for r in (inventory or {}).get('entries',()) if r['path']==persistence.AUTOFS_NSS),None)
    data=(row or {}).get('autofs_nss') or {}
    state=data.get('state','not_reported')
    report=None
    if state in ('reported','default'):
        report={'text':'automount: '+' '.join(data['sources'])+'\n' if state=='reported' else ''}
    elif row is not None and row['kind']!='regular':
        state='not_followed'
    elif row is None and inventory and persistence.AUTOFS_NSS in inventory.get('missing_roots',()):
        state='missing'
        report={'missing':True}
    parsed=autofs_program_maps.parse_automount_nsswitch(report)
    return {'state':state,'sources':parsed['nss_sources']},parsed['gaps']


def autofs_view(entry,inventory=None,family=None):
    """Master-map entries from the reported text, read as the master map that autofs.conf and the service
    environment file select. No map path is observed, so none resolves to a program; never a safety verdict."""
    data=entry['autofs']
    selection=autofs_selection(inventory,family)
    # Only /etc/auto.master itself is observed (its stat is the hashed row). Every other path is unobserved.
    stats={persistence.AUTOFS_MASTER:{'kind':'regular','mode':entry['mode']}}
    name=selection['master_map_name'] if selection['complete'] else None
    nss,nss_gaps=_autofs_nss(inventory)
    result=autofs_program_maps.evaluate_master(name,files={persistence.AUTOFS_MASTER:data['text']},stats=stats,
                                               nss_sources=nss['sources'])
    gaps=[dict(g) for g in AUTOFS_CAPTURE_GAPS if g['code']!='nsswitch_not_observed']
    gaps+=nss_gaps
    gaps+=selection['gaps']
    gaps+=result['gaps']
    entries=[{k:e.get(k) for k in ('mount_point','type','format','map','resolved','path')} for e in result['entries']]
    view={'programs':[{k:p[k] for k in ('path','argv','user','cwd','trigger')} for p in result['programs']],
            'entries':entries,'gaps':[{'code':g['code'],'detail':g['detail'],'blocking':bool(g.get('blocking')),
            **{k:str(g[k])[:200] for k in ('path','mount_point','source','line') if g.get(k) is not None}} for g in gaps[:autofs_program_maps.MAX_GAPS]],
            'selection':{k:v for k,v in selection.items() if k!='gaps'},
            'complete':False,'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}
    view['nsswitch']=nss
    view['provenance']=autofs_provenance_view(inventory,view)
    return view


AUTOFS_PROVENANCE_GAPS=24


def autofs_provenance_view(inventory,view):
    """Package provenance of the files automount reads, from agent dpkg-query evidence (#1375 increment 10).

    ``state`` is ``not_reported`` (older agent, or a host without a dpkg database), ``query_failed``,
    ``too_many_files`` or ``evaluated``. ``records`` come from app/autofs_provenance.evaluate: custom, modified,
    unverifiable (a stock autofs ucf template) or unknown, never ``verified_default``. ``files``, ``selection``,
    ``entries`` and ``review`` come from app/autofs_provenance.view_origins: the class of every file automount
    reads, the file that chose the master map, each master-map entry's defining file and what to review
    (``review.required``). ``complete`` is evidence coverage: a complete result can still require review. Never a
    safety verdict, never authorizes a response, and missing provenance never changes the master-map evaluation."""
    data=(inventory or {}).get('autofs_dpkg')
    base={'records':{},'files':[],'selection':None,'entries':[],'review':{'required':False,'files':[],'entries':[]},'complete':False,'gaps':[],
          'safety':'not_assessed','authorizes_response':False}
    if data is None:
        return {**base,'state':'not_reported','gaps':[{'code':'provenance_not_reported','detail':'The agent did not report package-database evidence for autofs files (older agent or a host without dpkg).'}]}
    if data['error'] is not None:
        return {**base,'state':data['error'],'gaps':[{'code':data['error'],'detail':'dpkg-query evidence for autofs files was not collected.'}]}
    sha={e['path']:e['sha256'] for e in inventory['entries'] if e['path'] in persistence.AUTOFS_DPKG_PATHS}
    files=[{'path':f['path'],'sha256':sha[f['path']],'md5':f['md5']} for f in data['files']]
    result=autofs_provenance.evaluate(files,data['search'],data['packages'])
    origins=autofs_provenance.view_origins(view,result)
    records={r['path']:{k:r.get(k) for k in ('provenance','basis','verification','autofs_file','generated_by')}|{'gaps':[{'code':g['code'],'detail':g['detail']} for g in r['gaps'][:8]]}
             for r in result['records']}
    gaps=[{'code':g['code'],'detail':g['detail'],**({'path':g['path']} if g.get('path') else {})} for g in result['gaps']+origins['gaps']]
    return {**base,'state':'evaluated','records':records,'files':origins['files'],'selection':origins['selection'],
            'entries':origins['entries'][:autofs_provenance.MAX_ENTRIES],'review':origins['review'],
            'complete':result['complete'] and origins['complete'],'gaps':gaps[:AUTOFS_PROVENANCE_GAPS]}


def autofs_text(entry,inventory=None,family=None):
    if 'autofs' not in entry or entry['autofs']['error'] is not None:return ''
    view=autofs_view(entry,inventory,family)
    return ' '.join(p['path'] for p in view['programs'])+' '+' '.join((e['mount_point'] or '')+' '+(e['map'] or '')+' '+(e['path'] or '') for e in view['entries'])


def clamav_state(entry):
    """Whether parsed ClamAV options exist, were not reported (older agent) or the symlink is not followed.

    Debian /etc/clamav files and the RPM /etc/freshclam.conf and /etc/clamd.d/<instance>.conf are parsed."""
    if 'clamav' in entry:return 'parsed'
    if persistence.clamav_tool(entry['path']):return 'not_reported' if entry['kind']=='regular' else 'not_followed'
    return None


def clamav_view(entry):
    """The commands clamd or freshclam runs, rebuilt by the contract from the agent's parsed values.

    Accounts use unit settings if reported and otherwise assume packaged root startup. Daemon mode is not
    observed. Never a safety verdict and never authorizes a response."""
    report=entry['clamav'];tool=persistence.clamav_tool(entry['path'])
    view={'tool':tool,'instance':persistence.clamav_instance(entry['path']),'parsed':report['parsed'],'accepted':report['accepted'],'error':report['error'],'redacted':report['redacted'],
          'commands':[],'daemon_line':None,'origin':'not_assessed','authorizes_response':False,
          'contract_version':clamav_event_commands.CONTRACT_VERSION}
    unit = entry.get('clamav_unit')
    start = unit['account'] if unit else 'root'
    once = entry.get('clamav_once_unit')
    if once:
        view['once_unit'] = {**once, 'name': 'clamav-freshclam-once.service'}
        # An inactive oneshot can still run later. Never pick an account
        # based on which service happens to be active at inspection time.
        possible = {u['account'] for u in (unit, once) if u and u['load'] != 'not-found'}
        start = possible.pop() if len(possible) == 1 else None
    root = None if start is None else start == 'root'
    if unit:
        view['unit'] = {**unit, 'name': persistence.clamav_unit_name(entry['path'])}
    if not report['parsed']:return view
    values=report['values'];by_line={v['line']:v for v in values.values()}
    if 'daemon' in values:view['daemon_line']=values['daemon']['line']
    plain={n:{'value':v['value'],'line':v['line']} for n,v in values.items()}
    rows=clamav_event_commands.commands_from_values(tool,report['accepted'],plain,entry['path'],started_as_root=root,freshclam_daemon=None)
    # Outside daemon mode freshclam applies its own substitutions (OnOutdatedExecute loses its first %v)
    # before EXIT_<n> is read, so the conditional exit comes from the contract's foreground result.
    foreground={r['directive']:r['exit_status_instead'] for r in clamav_event_commands.commands_from_values(
        tool,report['accepted'],plain,entry['path'],started_as_root=root,freshclam_daemon=False)} if tool=='freshclam' else {}
    for row in rows:
        source=by_line[row['line']]
        if root is False:
            row['account'] = {'name': start, 'source': 'systemd'}
        view['commands'].append({'directive':row['directive'],'line':row['line'],'trigger':row['trigger'],'runs':row['runs'],
            'command':row['configured'],'truncated':source['truncated'],'redacted':source['redacted'],'argv':row['argv'],
            'account':{k:row['account'][k] for k in ('name','source','line') if k in row['account']},
            'waits':row['waits'] if tool=='clamd' else None,'substitutions':row['substitutions'],
            'command_source':row.get('command_source'),
            'exit_status_outside_daemon':foreground.get(row['directive'])})
    return view


FRESHCLAM_DIRS = ('/etc/clamav/onupdateexecute.d', '/etc/clamav/onerrorexecute.d')


def freshclam_scripts(inventory):
    """Default run-parts naming and mode evidence, never shell parsing or script execution."""
    references = {directory: [] for directory in FRESHCLAM_DIRS}
    for entry in inventory['entries']:
        if entry['path'] != '/etc/clamav/freshclam.conf' or 'clamav' not in entry:
            continue
        view = clamav_view(entry)
        for event in view['commands']:
            if (not event['runs'] or event['truncated'] or event['redacted']
                    or event['directive'] not in ('OnUpdateExecute', 'OnErrorExecute')):
                continue
            match = re.fullmatch(r'(?:(?:/usr)?/bin/)?run-parts[ \t]+(/etc/clamav/on(?:update|error)execute\.d)/?',
                                 event['command'].strip(' \t'))
            if match:
                references[match[1]].append(event['directive'])
    records = {}
    for entry in inventory['entries']:
        parent, name = posixpath.split(entry['path'])
        if parent not in references:
            continue
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', name):
            state = 'name_excluded'
        elif entry['kind'] != 'regular':
            state = 'unknown_target'
        elif entry['mode'] & 0o111:
            state = 'candidate'
        else:
            state = 'no_execute_bit'
        records[entry['path']] = {'selection': state, 'directives': references[parent],
                                  'authorizes_response': False, 'complete': False}
    return records


def clamav_text(entry):
    if 'clamav' not in entry:return ''
    return ' '.join(c['directive']+' '+c['command']+' '+(c['account']['name'] or '') for c in clamav_view(entry)['commands'])



def lvm_state(entry):
    """Whether the reduced LVM tree was parsed, rejected, not reported (older agent) or behind a symlink."""
    if not persistence.lvm_reads(entry['path']):return None
    if 'lvm' in entry:return 'parsed' if entry['lvm']['parsed'] else 'rejected'
    return 'not_reported' if entry['kind']=='regular' else 'not_followed'


def _lvm_quote(value):
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def _lvm_values_text(values):
    if values is None:return None
    parts=[]
    for kind,value in values:
        if kind=='string':parts.append(_lvm_quote(value))
        elif kind=='int':parts.append(str(value))
        elif kind=='float':parts.append(value)
    if values[0][0]=='empty_array':return '[]'
    return parts[0] if len(values)==1 else '['+', '.join(parts)+']'


def lvm_text(report):
    """Canonical libdm-config text for the agent's reduced tree; app/lvm_commands.parse rebuilds the same tree."""
    lines=[]
    def assign(item):
        text=_lvm_values_text(item['values'])
        return _lvm_quote(item['key'])+(' { }' if text is None else ' = '+text)
    for section in report['sections']:
        lines.append(_lvm_quote(section['key'])+' {')
        lines+=['\t'+assign(v) for v in section['values']]
        for tag in section.get('tags',()):
            lines.append('\t'+_lvm_quote(tag['key'])+' {')
            lines+=['\t\t'+assign(v) for v in tag['values']]
            lines.append('\t}')
        lines.append('}')
    return '\n'.join(lines)+'\n'


def _lvm_absent(inventory,path):
    """An unreported file is absent only when this inventory's complete scope covered its path."""
    if any(path==root or path.startswith(root+'/') for root in inventory['missing_roots']):return True
    return inventory['state']=='collected' and any(path==root or path.startswith(root+'/') for root in inventory['scope'])


def lvm_view(inventory):
    """Evaluate app/lvm_commands over the agents' reduced /etc/lvm trees, including the host-tag
    lvm_<tag>.conf files newer agents report (#1599). A tag file outside the collected scope, unreported
    or symlinked stays a blocking gap. LVM commands run as root. Never a safety verdict and never
    authorizes a response."""
    entries={e['path']:e for e in inventory['entries']}
    tagged=sorted(p for p in entries if persistence.lvm_tag_file(p))
    files=[];inexact=[];nodename=None
    for path in (*persistence.LVM_FILES,*tagged):
        entry=entries.get(path);state=lvm_state(entry) if entry else None
        if entry is None:
            files.append({'path':path,'state':'absent' if _lvm_absent(inventory,path) else 'unknown'})
        elif state=='parsed':
            report=entry['lvm'];nodename=nodename or report['nodename']
            inexact+=[{'path':path,'setting':s} for s in report['inexact']]
            files.append({'path':path,'state':'regular','text':lvm_text(report)})
        elif state=='rejected':
            files.append({'path':path,'state':'regular','parse_error':entry['lvm']['error']})
        else:
            files.append({'path':path,'state':'not_regular' if state=='not_followed' else 'unknown'})
    result=lvm_commands.assess(files,hostname=nodename)
    # A tag file the cascade names but nobody reported: absent when the complete scope covered it. Absent
    # files add no tags, so one more pass settles the cascade.
    named=[f['path'] for f in result['files'] if f['path'] not in entries and f['path'] not in persistence.LVM_FILES]
    if any(_lvm_absent(inventory,p) for p in named):
        files+=[{'path':p,'state':'absent'} for p in named if _lvm_absent(inventory,p)]
        result=lvm_commands.assess(files,hostname=nodename)
    gaps=[{**{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in g},'blocking':True} for g in result['gaps']]
    # Only files the cascade reads can make it incomplete: a tag file no active tag names is never loaded.
    read={f['path'] for f in result['files']}
    inexact=[i for i in inexact if i['path'] in read]
    for entry in (entries.get(p) for p in (*persistence.LVM_FILES,*tagged) if p in read):
        if entry is not None and lvm_state(entry)=='not_reported':
            gaps.append({'reason':'not_reported_by_agent','path':entry['path'],'blocking':True})
        if entry is not None and lvm_state(entry)=='not_followed':
            gaps.append({'reason':'symlink_not_followed','path':entry['path'],'blocking':True})
    gaps+=[{'reason':'agent_value_inexact','path':i['path'],'setting':i['setting'][:300],'blocking':True} for i in inexact[:64]]
    return {'source_versions':result['source_versions'],
            'settings':result['settings'],'tags':result['tags'][:64],'files':[{k:f[k] for k in ('path','state','parse_error','parsed') if k in f} for f in result['files']],
            'warnings':result['warnings'][:64],'lvm_starts':result['lvm_starts'],'run_as':result['run_as'],'nodename':nodename,
            'complete':result['complete'] and not gaps,'gaps':gaps[:100],'not_modelled':result['not_modelled'],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version'],
            'provenance':lvm_provenance_view(inventory,result)}


LVM_PROVENANCE_GAPS=24


def lvm_provenance_view(inventory,assessment):
    """Package provenance of the LVM cascade files from agent dpkg-query or RPM evidence (#1599).

    ``state`` is ``not_reported``, ``query_failed``, ``too_many_files`` or ``evaluated``.
    ``records`` come from app/lvm_provenance: custom, modified,
    unverifiable or unknown, never ``verified_default``. ``settings`` says which file and class each
    program or library setting comes from, and ``review`` lists the settings named in a file whose bytes
    are not shown to match the package. Never a safety verdict and never authorizes a response."""
    rpm='lvm_rpm' in inventory
    data=inventory.get('lvm_rpm' if rpm else 'lvm_dpkg')
    base={'records':{},'settings':[],'review':[],'complete':False,'gaps':[],'safety':'not_assessed','authorizes_response':False}
    if rpm:base['backend']='rpm'
    if data is None:
        return {**base,'state':'not_reported','gaps':[{'code':'provenance_not_reported','detail':'The agent did not report package-database evidence for LVM configuration files.'}]}
    if data['error'] is not None:
        return {**base,'state':data['error'],'gaps':[{'code':data['error'],'detail':('RPM' if rpm else 'dpkg-query')+' evidence for LVM configuration files was not collected.'}]}
    sha={e['path']:e['sha256'] for e in inventory['entries'] if 'lvm' in e}
    files=[{'path':f['path'],'sha256':sha[f['path']],'md5':f['md5']} for f in data['files']]
    evaluate=lvm_provenance.evaluate_rpm if rpm else lvm_provenance.evaluate
    result=evaluate(files,data['search'],data['packages'])
    origins=lvm_provenance.setting_origins(assessment,result)
    records={r['path']:{k:r.get(k) for k in ('provenance','basis','verification','lvm_file')}|{'gaps':[{'code':g['code'],'detail':g['detail']} for g in r['gaps'][:8]]}
             for r in result['records']}
    gaps=[{'code':g['code'],'detail':g['detail'],**({'path':g['path']} if g.get('path') else {})} for g in result['gaps']+origins['gaps']]
    return {**base,'state':'evaluated','records':records,'settings':origins['settings'],'review':origins['review'],
            'complete':result['complete'] and origins['complete'],'gaps':gaps[:LVM_PROVENANCE_GAPS]}


def lvm_origin(provenance,path):
    """The package provenance of one LVM cascade file for its own Startup Files row (#1599 increment 8).

    ``provenance`` is ``None`` unless the view was evaluated and has a record for this path; a class is
    never a safety verdict."""
    record=provenance['records'].get(path) if provenance['state']=='evaluated' else None
    return {'state':provenance['state'],'provenance':record and record['provenance'],'basis':record and record['basis'],
            'verification':record and record['verification']}


def lvm_text_search(entry):
    return ' '.join(v[1] for s in entry.get('lvm',{}).get('sections',()) for i in s['values'] for v in (i['values'] or ()) if v[0]=='string')

def rsnapshot_state(entry):
    """Whether /etc/rsnapshot.conf lines were parsed, could not be decoded, are not reported (older agent) or sit behind a symlink."""
    if entry['path']!=persistence.RSNAPSHOT_CONF:return None
    if 'rsnapshot' in entry:return 'parsed' if entry['rsnapshot']['parsed'] else 'undecodable'
    return 'not_reported' if entry['kind']=='regular' else 'not_followed'


def rsnapshot_text(report):
    """Rebuild configuration text app/rsnapshot_commands reads identically: each logical line at its own line number."""
    statements=report['statements']
    lines=['']*(statements[-1]['end'] if statements else 0)
    for item in statements:lines[item['line']-1]=persistence.rsnapshot_line(item)
    return ''.join(line+'\n' for line in lines)


def _rsnapshot_bounded(item):
    return {k:(v[:300] if isinstance(v,str) else v) for k,v in item.items()}


def _rsnapshot_assessment(entry):
    """Evaluate app/rsnapshot_commands over the agent-reported /etc/rsnapshot.conf lines and, from newer agents,
    the direct and nested include_conf files they read below /etc (#1530). An include agents did not read
    (older agent, outside /etc, relative, redacted or over the limit) stays a blocking gap, as do symlinked,
    oversized or undecodable files. Never a safety verdict and never authorizes a response."""
    report=entry['rsnapshot']
    files=[{'path':entry['path'],'state':'regular','text':rsnapshot_text(report)}]
    reports=[(None,report)]
    for item in (*entry.get('rsnapshot_includes',()),*entry.get('rsnapshot_nested',())):
        if item['state']=='regular':
            files.append({'path':item['path'],'state':'regular','text':rsnapshot_text(item['rsnapshot'])})
            reports.append((item['path'],item['rsnapshot']))
        else:files.append({'path':item['path'],'state':item['state']})
    return rsnapshot_commands.assess_config(files,config_path=entry['path'],reduced=True),reports


def rsnapshot_view(entry):
    result,reports=_rsnapshot_assessment(entry)
    gaps=[{**_rsnapshot_bounded(g),'blocking':True} for g in result['gaps']]
    for path,item in reports:
        where={'file':path} if path else {}
        if item['truncated']:gaps.append({'reason':'statement_limit_reached','limit':persistence.RSNAPSHOT_STATEMENTS,**where,'blocking':True})
        gaps+=[{'reason':'agent_value_inexact','line':line,**where,'blocking':True} for line in item['inexact'][:64]]
    return {'commands':[_rsnapshot_bounded({k:v for k,v in c.items() if k not in ('argv','dropped_fields')})|{'argv':[a[:300] for a in c['argv'][:64]],'dropped_fields':[d[:300] for d in c.get('dropped_fields',())]} for c in result['commands'][:128]],
            'programs':[_rsnapshot_bounded({k:v for k,v in p.items() if k!='argv_prefix'})|({'argv_prefix':p['argv_prefix'][:16]} if 'argv_prefix' in p else {}) for p in result['programs'][:64]],
            'config_errors':[_rsnapshot_bounded(e) for e in result['config_errors'][:64]],'config_error_count':len(result['config_errors']),
            'warnings':result['warnings'][:64],'rejected_by_parser':result['rejected_by_parser'],'backup_commands_run':result['backup_commands_run'],
            'ssh_backup_points':result.get('ssh_backup_points'),'lvm_backup_points':result.get('lvm_backup_points'),
            'files':[{'path':f['path'],'state':f['state']} for f in result['files'][:64]],'run_as':result['run_as'],
            'complete':result['complete'] and not gaps,'gaps':gaps[:100],'not_modelled':result['not_modelled'],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def _rsnapshot_levels_bounded(levels):
    out={k:v for k,v in levels.items() if k in ('state','reason','level_count','sync_first','exits','line')}
    if 'levels' in levels:out['levels']=[{'name':l['name'][:120],'count':l['count'],'line':l['line'],**({'file':l['file']} if 'file' in l else {})} for l in levels['levels'][:64]]
    if 'errors' in levels:out['errors']=[_rsnapshot_bounded(e) for e in levels['errors'][:32]]
    return out


def rsnapshot_levels(inventory):
    """The backup levels and sync_first of the agent-reported /etc/rsnapshot.conf (#1530 increment 5), or why they
    are not known. Use the same bounded include order as the command assessment, retaining original line numbers."""
    entry=next((e for e in inventory['entries'] if e['path']==persistence.RSNAPSHOT_CONF),None)
    state=rsnapshot_state(entry) if entry else 'not_listed'
    if state!='parsed':return {'state':'not_checked','reason':f'config_{state}'}
    return _rsnapshot_entry_levels(entry)


def _rsnapshot_entry_levels(entry):
    result,reports=_rsnapshot_assessment(entry)
    if not result['complete']:
        return {'state':'not_checked','reason':result['gaps'][0]['reason']}
    by_source={}
    for path,report in reports:
        if report['inexact'] or report['truncated']:
            return {'state':'not_checked','reason':'config_lines_inexact'}
        for statement in report['statements']:
            source=(path or entry['path'],statement['line'])
            by_source[source]={**statement,'file':path} if path else statement
    ordered=[]
    for source in result['level_sources']:
        if source not in by_source:return {'state':'not_checked','reason':'level_source_unknown'}
        ordered.append(by_source[source])
    return rsnapshot_invocations.config_levels(ordered,accepted=not result['rejected_by_parser'])


def rsnapshot_timer_view(inventory,levels):
    if 'rsnapshot_timers' not in inventory:return None
    timers=[]
    for row in inventory['rsnapshot_timers']:
        item={**row,'state':'unknown'}
        if row['level']:
            parsed=rsnapshot_invocations.parse_argv([row['level']])
            item['state']=parsed['state']
            if parsed['state']=='backup_run':
                item.update(rsnapshot_invocations.check_level(parsed,levels))
        timers.append(item)
    return timers


def rsnapshot_invocations_view(inventory,loading):
    """Which reported cron and anacron jobs run rsnapshot (#1530 increment 4), from app/rsnapshot_invocations.
    Loaded timer relationships are shown separately from cron jobs. Never a safety verdict."""
    jobs=[]
    for entry in inventory['entries']:
        load=loading.get(entry['path'])
        for job in entry.get('cron',{}).get('jobs',()):
            jobs.append({'mechanism':'cron','path':entry['path'],'line':job['line'],'account':job['account'],'command':job['command'],
                         'schedule':job['schedule'],'shell':job.get('shell'),'redacted':job.get('redacted') or job.get('shell_truncated'),
                         'command_truncated':job.get('command_truncated'),'loading':load['state'] if load else None})
        report=entry.get('anacron')
        if report and report.get('parsed'):
            for job in report['jobs']:
                # anacron runs every job as root through /bin/sh; SHELL lines are not reported by agents.
                jobs.append({'mechanism':'anacron','path':entry['path'],'line':job['line'],'account':'root','command':job['command'],
                             'period_days':job['period_days'],'period_name':job['period_name'],'delay_minutes':job['delay_minutes'],
                             'redacted':job.get('redacted'),'command_truncated':job.get('command_truncated')})
    graphs=inventory.get('rsnapshot_alternate_includes',{})
    alternates={item['path']:_rsnapshot_entry_levels({**item,'rsnapshot_nested':graphs.get(item['path'],())})
                for item in inventory.get('rsnapshot_alternates',())
                if item['state']=='regular'}
    levels=rsnapshot_levels(inventory)
    result=rsnapshot_invocations.assess(jobs,levels,alternates=alternates)
    gaps=[_rsnapshot_bounded(g) for g in result['gaps'][:100]]
    if any(e['cron']['truncated'] or e['cron']['unparsed'] for e in inventory['entries'] if 'cron' in e):
        gaps.append({'reason':'cron_jobs_not_all_parsed','blocking':True})
    if any(jobs_state(e)=='not_reported' for e in inventory['entries']):
        gaps.append({'reason':'cron_jobs_not_reported','blocking':True})
    if inventory['state']!='collected':gaps.append({'reason':'inventory_incomplete','blocking':True})
    rows=[]
    for item in result['invocations']:
        row=_rsnapshot_bounded({k:v for k,v in item.items() if k not in ('source','flags','arguments')})
        row['source']=_rsnapshot_bounded(item['source']);row['flags']=[f[:16] for f in item.get('flags',())[:16]]
        row['arguments']=[a[:300] for a in item.get('arguments',())[:16]]
        rows.append(row)
    return {'timers':rsnapshot_timer_view(inventory,levels),'invocations':rows,'backup_runs':result['backup_runs'],'backup_accounts':result['backup_accounts'][:32],
            'uncertain_backup_runs':result['uncertain_backup_runs'],'uncertain_backup_accounts':result['uncertain_backup_accounts'][:32],
            'not_loaded_backup_runs':result['not_loaded_backup_runs'],
            'unknown_level_runs':result['unknown_level_runs'],'hook_runs':result['hook_runs'],'levels':_rsnapshot_levels_bounded(result['levels']),
            'unknown':result['unknown'],'complete':False,'gaps':gaps,'not_observed':result['not_observed'],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def git_system_state(entry):
    """Whether /etc/gitconfig entries were parsed, were over the size limit or undecodable, are not reported (older agent) or sit behind a symlink."""
    if entry['path']!=persistence.GIT_SYSTEM_CONFIG:return None
    if 'git_config' in entry:
        report=entry['git_config']
        if report['parsed']:return 'parsed'
        return 'over_limit' if report['error']=='over_limit' else 'undecodable'
    return 'not_reported' if entry['kind']=='regular' else 'not_followed'


def _git_parsed(report):
    syntax=report['syntax_error']
    return {'syntax_error':(syntax['line'],syntax['reason'])} if syntax else {'entries':report['entries']}


def git_system_view(entry):
    """Evaluate app/git_system_config over the agent-reported /etc/gitconfig entries and, from newer agents, the
    files it includes below /etc (#1535 increment 4). An include agents did not read (older agent, per-user,
    outside /etc, redacted, symlinked, oversized, undecodable or over the file limit) stays a blocking gap. Never a
    safety verdict and never authorizes a response."""
    report=entry['git_config'];syntax=report['syntax_error']
    files={persistence.GIT_SYSTEM_CONFIG:_git_parsed(report)}
    reports=[(None,report)];extra=[];collected=[]
    for item in entry.get('git_config_includes',()):
        included=item['git_config']
        if item['state']=='absent':files[item['path']]=None
        elif item['state']=='regular' and included['parsed']:
            files[item['path']]=_git_parsed(included);reports.append((item['path'],included))
            collected.append({'path':item['path'],'state':'read','git_refuses_file':included['syntax_error'] is not None})
            continue
        else:
            reason='included_file_'+(('over_limit' if included['error']=='over_limit' else 'undecodable') if included else item['state'])
            extra.append({'reason':reason,'file':item['path'],'blocking':True})
        collected.append({'path':item['path'],'state':'read' if item['state']=='regular' else item['state'],'git_refuses_file':False})
    result=git_system_config.assess_system_gitconfig(files)
    gaps=[{**_rsnapshot_bounded(g),'blocking':True} for g in result['gaps']]+extra
    warnings=[_rsnapshot_bounded(w) for w in result['warnings'][:64]]
    withheld=0
    for path,item in reports:
        where={'file':path} if path else {}
        withheld+=item['withheld']
        if item['truncated']:gaps.append({'reason':'entry_limit_reached','limit':persistence.GIT_CONFIG_REPORTED,**where,'blocking':True})
        gaps+=[{'reason':'agent_value_inexact','line':line,**where,'blocking':True} for line in item['inexact'][:64]]
        warnings+=[{'reason':'inner_whitespace_git_version_dependent','line':line,**where} for line in item['whitespace_dependent'][:64]]
    refused=next(({**_rsnapshot_bounded(g)} for g in result['gaps'] if g['reason']=='syntax_error' and g.get('detail')!='include_without_value'),None)
    return {'executions':[_rsnapshot_bounded(e) for e in result['executions'][:256]],
            'includes':[_rsnapshot_bounded(i) for i in result['includes'][:64]],
            'included_files':collected[:persistence.GIT_CONFIG_INCLUDES],'includes_reported':'git_config_includes' in entry,
            'transport_risks':[_rsnapshot_bounded(t) for t in result['transport_risks'][:64]],
            'syntax_error':syntax,'git_refuses_file':syntax is not None,
            'git_refuses_include':refused if syntax is None and refused else None,'withheld_entries':withheld,
            'complete':result['complete'] and not gaps,'gaps':gaps[:100],'warnings':warnings[:128],
            'inner_whitespace':result['inner_whitespace'],'source_versions':result['source_versions'],
            'run_as':'invoking_user','origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def git_system_text_search(entry):
    reports=[entry.get('git_config',{})]+[i['git_config'] for i in entry.get('git_config_includes',()) if i['git_config']]
    return ' '.join(' '.join(p for p in (e['subsection'],e['key'],e['value']) if p) for r in reports for e in r.get('entries',()))


def rsnapshot_text_search(entry):
    reports=[entry.get('rsnapshot',{})]+[i['rsnapshot'] for i in (*entry.get('rsnapshot_includes',()),*entry.get('rsnapshot_nested',())) if i['rsnapshot']]
    return ' '.join(v for r in reports for i in r.get('statements',()) for v in (i['values'] or ()))


def squid_state(entry):
    """Whether /etc/squid lines were parsed, could not be decoded, are not reported (older agent) or sit behind a
    symlink. Other /etc/squid files are include candidates: they report a state only when the agent parsed them."""
    if entry['path']!=persistence.SQUID_CONF:
        if not entry['path'].startswith(persistence.SQUID_DIR+'/') or 'squid' not in entry:return None
        return 'included_parsed' if entry['squid']['parsed'] else 'included_undecodable'
    if 'squid' in entry:return 'parsed' if entry['squid']['parsed'] else 'undecodable'
    return 'not_reported' if entry['kind']=='regular' else 'not_followed'


# A dropped line that used a per-process macro is rebuilt as this macro alone: app/squid_helpers then reports the
# same runtime_macro gap at the same line and ignores the line otherwise, as it would the original.
SQUID_MACRO_PLACEHOLDER='${process_name}'


def squid_text(report):
    """Rebuild configuration text app/squid_helpers reads identically: each kept logical line at its own line number."""
    statements=report['statements']
    lines=['']*(statements[-1]['end'] if statements else 0)
    for item in statements:lines[item['line']-1]=SQUID_MACRO_PLACEHOLDER if item['text'] is None else item['text']
    return ''.join(line+'\n' for line in lines)


def _squid_bounded(value,depth=0):
    if isinstance(value,str):return value[:300]
    if isinstance(value,list):return [_squid_bounded(v,depth+1) for v in value[:64]]
    if isinstance(value,dict) and depth<4:return {k:_squid_bounded(v,depth+1) for k,v in value.items()}
    return value


# Include globbing (#1519 increment 4). parseManyConfigFiles() passes each include word to glob(3) without
# GLOB_PERIOD, GLOB_BRACE or GLOB_TILDE, so * and ? never match a leading dot and every other character is literal
# (backslashes and quotes are already contract gaps). Bracket expressions are not modelled. Words are resolved only
# when they are absolute paths below /etc/squid with literal directory components, from a complete collection whose
# entries are not behind a symlink; anything else stays the contract's include_not_observed gap.
_SQUID_WILDCARDS=frozenset('*?')
# glibc glob sorts each word's matches with strcoll in squid's locale, which is not observed. Byte order and the
# usual UTF-8 collations agree for distinct lowercase ASCII names built from letters, digits and single separators
# that sort the same with separators ignored; any other set of several matches makes the order a blocking gap.
_SQUID_PLAIN_NAME=re.compile(r'[a-z0-9]+(?:[._-][a-z0-9]+)*')


def _squid_component_match(pattern,name):
    if name.startswith('.') and not pattern.startswith('.'):return False
    return fnmatch.fnmatchcase(name,pattern.replace('[','[[]'))


def _squid_order_certain(names):
    if len(names)<2:return True
    if not all(_SQUID_PLAIN_NAME.fullmatch(n) for n in names):return False
    keys=[re.sub(r'[._-]','',n) for n in names]
    return len(set(keys))==len(keys) and sorted(names)==sorted(names,key=lambda n:re.sub(r'[._-]','',n))


def squid_includes(inventory):
    """Map each include word the reported /etc/squid files use to its glob(3) matches, from the inventory.

    Returns (includes, notes): includes holds only the words whose matches are fully observed, each as a list of
    {'path','text','report'}; notes explain why other words, or matched files, are not observed or uncertain."""
    entries={e['path']:e for e in inventory.get('entries',()) if e['path'].startswith(persistence.SQUID_DIR+'/')}
    complete=inventory.get('state')=='collected' and persistence.SQUID_DIR not in inventory.get('missing_roots',())
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    words=[]
    for entry in entries.values():
        for item in (entry.get('squid') or {}).get('statements',()):
            text=item['text']
            if text and persistence.squid_statement_kind(text)=='include' and '"' not in text and '\\' not in text:
                words+=[w for w in squid_helpers.split_words(text[8:]) if w not in words]
    includes={};notes=[]
    def note(word,code,detail,path=None,blocking=True):
        notes.append({'code':code,'pattern':word,**({'file':path} if path else {}),'blocking':blocking,'detail':detail})
    for word in words[:256]:
        parts=word.split('/')
        if not word.startswith(persistence.SQUID_DIR+'/') or len(parts)<4 or any(p in ('','.','..') for p in parts[1:]):
            note(word,'include_outside_collection','Only absolute paths below /etc/squid are collected; squid would read this include from elsewhere or relative to its working directory.');continue
        if any(c in part for part in parts[3:-1] for c in _SQUID_WILDCARDS|{'['}) or '[' in parts[-1]:
            note(word,'include_pattern_unmodelled','Bracket expressions and wildcards in directory names are not resolved from the inventory.');continue
        if not complete:
            note(word,'include_collection_incomplete','The startup inventory was not completely collected, so which files this include matches is not known.');continue
        directory='/'.join(parts[:-1])
        if any(directory==link or directory.startswith(link+'/') for link in links):
            note(word,'include_behind_symlink','The include goes through a symlink, which the inventory does not follow.');continue
        children=sorted({p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')})
        name=parts[-1]
        matched=[c for c in children if (_squid_component_match(name,c) if set(name)&_SQUID_WILDCARDS else c==name)]
        paths=[directory+'/'+c for c in matched]
        blocked=False
        for path in paths:
            entry=entries.get(path)
            if entry is None:note(word,'include_matches_directory','glob matched a directory, which squid opens as a configuration file; this is not modelled.',path);blocked=True
            elif entry['kind']!='regular':note(word,'include_behind_symlink','glob matched a symlink, which the inventory does not follow.',path);blocked=True
            elif 'squid' not in entry:note(word,'include_not_reported','This agent version did not report the lines of the included file.',path);blocked=True
            elif not entry['squid']['parsed']:note(word,'include_undecodable','The included file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated.',path);blocked=True
        if blocked:continue
        if not _squid_order_certain(matched):
            note(word,'include_order_uncertain','glob sorts these matches in squid\'s locale, which is not observed; they are evaluated in byte order.')
        includes[word]=[{'path':p,'text':squid_text(entries[p]['squid']),'report':entries[p]['squid']} for p in paths]
    return includes,notes


class _SquidIncludes(dict):
    """The contract's include map, recording which words it looked up (only those files were read)."""
    def __init__(self,values):
        super().__init__(values);self.requested=[]
    def get(self,key,default=None):
        if key not in self.requested:self.requested.append(key)
        return super().get(key,default)


def _squid_report_gaps(report,path):
    gaps=[{'code':'line_too_long','file':path,'line':line,'blocking':True,
           'detail':'fgets would split this line into several configuration lines.'} for line in report['long_lines']]
    if report['truncated']:gaps.append({'code':'statement_limit_reached','file':path,'blocking':True,
                                        'detail':'The agent stopped at its statement or long-line limit; later lines are not evaluated.'})
    gaps+=[{'code':'agent_value_inexact','file':path,'line':line,'blocking':True,
            'detail':'The agent redacted or shortened this line, so its helper or setting may differ.'} for line in report['inexact'][:64]]
    return gaps


def squid_view(entry,inventory=None):
    """Evaluate app/squid_helpers over the agent-reported squid.conf lines and the included /etc/squid files the
    inventory observed (none without an inventory). Unobserved includes stay blocking gaps. Never a safety verdict
    and never authorizes a response."""
    report=entry['squid']
    found,notes=squid_includes(inventory) if inventory is not None else ({},[])
    includes=_SquidIncludes({w:[{'path':m['path'],'text':m['text']} for m in matches] for w,matches in found.items()})
    result=squid_helpers.evaluate({'config':{'path':persistence.SQUID_CONF,'text':squid_text(report)},'includes':includes})
    gaps=[{**g,'blocking':g['code'] in squid_helpers.BLOCKING} for g in result['gaps']]
    gaps+=_squid_report_gaps(report,persistence.SQUID_CONF)
    read=[];seen=set()
    for word in includes.requested:
        for match in found.get(word,()):
            if match['path'] not in seen:seen.add(match['path']);read.append(match['path']);gaps+=_squid_report_gaps(match['report'],match['path'])
    gaps+=[n for n in notes if n['pattern'] in includes.requested]
    return {'helpers':_squid_bounded(result['helpers'][:64]),'helper_count':len(result['helpers']),'run_as':_squid_bounded(result['run_as']),
            'complete':result['complete'] and not any(g['blocking'] for g in gaps),'gaps':_squid_bounded(gaps[:100]),
            'included_files':read[:64],'included_file_count':len(read),
            'unobserved':result['unobserved'],'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version'],'reference':result['reference']}


def squid_text_search(entry):
    return ' '.join(i['text'] for i in entry.get('squid',{}).get('statements',()) if i['text'])


def haproxy_state(entry):
    """Whether the statements of /etc/haproxy/haproxy.cfg, or of a conf.d file the RPM-family unit loads, were
    parsed, could not be decoded, are not reported (older agent) or sit behind a symlink. HAProxy skips a conf.d
    directory or other non-regular entry, so it has no state."""
    path=entry['path']
    if path!=persistence.HAPROXY_CONF and not persistence.haproxy_loads(path):return None
    if 'haproxy' in entry:return 'parsed' if entry['haproxy']['parsed'] else 'undecodable'
    if entry['kind']=='regular':return 'not_reported'
    return 'not_followed' if path==persistence.HAPROXY_CONF or entry['kind']=='symlink' else None


# A line the agent could not tokenize is rebuilt as the shortest text parse_line rejects with the same error, so
# app/haproxy_programs reports the same gap at the same place and stops where it would have stopped.
HAPROXY_ERROR_TEXT={'environment_variable':'"$X"','quote_unmatched':'"','brace_unmatched':'"${.LINE"',
                    'variable_name_invalid':'"$1"','hex_escape_invalid':'\\x','word_expand_invalid':'"${.LINE[x]}"',
                    'too_many_words':' '.join(['x']*65)}


def haproxy_text(report):
    """Rebuild configuration text app/haproxy_programs reads identically: each kept statement at its own line number,
    every other line empty, and the missing final LF reproduced on the last line."""
    lines=['']*(report['nul_line']-1 if report['nul_line'] else report['lines'])
    for item in report['statements']:
        if item['text'] is not None:lines[item['line']-1]=item['text']
        else:lines[item['line']-1]=HAPROXY_ERROR_TEXT.get(item['error'],'')
    if not report['final_lf'] and not report['nul_line']:
        if lines and not lines[-1]:lines[-1]='#'
        return '\n'.join(lines)
    return ''.join(line+'\n' for line in lines)


def _haproxy_bounded(value,depth=0):
    if isinstance(value,str):return value[:300]
    if isinstance(value,list):return [_haproxy_bounded(v,depth+1) for v in value[:64]]
    if isinstance(value,dict) and depth<4:return {k:_haproxy_bounded(v,depth+1) for k,v in value.items()}
    return value


def _haproxy_report_gaps(report,path):
    gaps=[{'code':'agent_line_withheld','path':path,'line':item['line'],'blocking':True,
           'detail':'The agent withheld this line ($.SECTION or a word it cannot quote back), so it is not evaluated.'}
          for item in report['statements'] if item['error']=='agent_line_withheld'][:64]
    if report['nul_line'] and not report['final_lf']:gaps.append({'code':'missing_final_lf','path':path,'line':report['lines'],'blocking':True,'detail':'HAProxy 2.8 rejects a configuration whose last line has no LF.'})
    if report['nul_line']:gaps.append({'code':'nul_byte','path':path,'line':report['nul_line'],'blocking':True,'detail':'HAProxy stops reading the file at a NUL byte and refuses to start.'})
    if report['truncated']:gaps.append({'code':'statement_limit_reached','path':path,'blocking':True,'detail':'The agent stopped at its statement limit; later lines are not evaluated.'})
    gaps+=[{'code':'agent_value_inexact','path':path,'line':line,'blocking':True,
            'detail':'The agent redacted or shortened this line, so its command or file may differ.'} for line in report['inexact'][:64]]
    return gaps


HAPROXY_DIRECTORY_GAPS={
    'undecodable':('config_directory_file_undecodable','HAProxy loads this file, but it was not UTF-8 or had too many lines, so nothing from it is evaluated.'),
    'not_reported':('config_directory_file_not_reported','HAProxy loads this file, but this agent version does not report its statements.'),
    'not_followed':('config_directory_symlink_not_followed','HAProxy follows this symlink and loads its target (or refuses to start when the target is missing), but the inventory does not follow it.')}


def _haproxy_directory(inventory):
    """The conf.d entries the RPM-family unit's "-f /etc/haproxy/conf.d" loads, in HAProxy's scandir(alphasort)
    order. HAProxy never calls setlocale(), so alphasort compares bytes as in the C locale. Returns the entries and
    the gaps that stop the listing from being complete."""
    entries=inventory.get('entries',())
    loaded=sorted((e for e in entries if persistence.haproxy_loads(e['path'])),key=lambda e:e['path'].encode('utf-8','surrogatepass'))
    gaps=[]
    directory=persistence.HAPROXY_CONF_DIR
    if any(e['path']==directory and e['kind']=='symlink' for e in entries):
        gaps.append({'code':'config_directory_not_followed','path':directory,'blocking':True,
                     'detail':'conf.d is a symlink. HAProxy loads the .cfg files in its target, which the inventory does not follow.'})
    # Agent gaps are "<path>: <reason>" strings. A gap inside /etc/haproxy, or the inventory budget running out,
    # can hide a loaded file. A non-regular, non-symlink entry is skipped by HAProxy too, so it hides nothing.
    root=persistence.HAPROXY_CONF.rpartition('/')[0]
    def hides(gap):
        if not isinstance(gap,str) or gap.endswith(': Non-regular entry excluded'):return False
        return gap.startswith((root+':',root+'/','Inventory:'))
    if any(hides(g) for g in inventory.get('gaps',())):
        gaps.append({'code':'config_directory_listing_incomplete','path':directory,'blocking':True,
                     'detail':'The inventory of /etc/haproxy is incomplete, so conf.d may hold .cfg files that were not observed.'})
    return loaded,gaps


def haproxy_view(entry,inventory=None):
    """Evaluate app/haproxy_programs over the agent-reported haproxy.cfg statements, followed by the .cfg files the
    RPM-family unit loads from /etc/haproxy/conf.d, in HAProxy's load order, as one configuration. Never a safety
    verdict and never authorizes a response."""
    report=entry['haproxy'];path=persistence.HAPROXY_CONF
    files=[{'path':path,'text':haproxy_text(report)}]
    gaps=_haproxy_report_gaps(report,path)
    from . import haproxy_inventory
    selection=haproxy_inventory.selection(inventory) if inventory else None
    use_directory=selection is None or selection['family']=='rpm'
    if selection:
        gaps.extend(selection['gaps'])
    loaded,directory_gaps=_haproxy_directory(inventory) if inventory is not None and use_directory else ([],[])
    evaluated=[]
    for other in loaded:
        state=haproxy_state(other)
        if state=='parsed':
            files.append({'path':other['path'],'text':haproxy_text(other['haproxy'])});evaluated.append(other['path'])
            gaps+=_haproxy_report_gaps(other['haproxy'],other['path'])
        elif state in HAPROXY_DIRECTORY_GAPS:
            code,detail=HAPROXY_DIRECTORY_GAPS[state]
            gaps.append({'code':code,'path':other['path'],'blocking':True,'detail':detail})
    result=haproxy_programs.evaluate(files)
    gaps=[{**g,'blocking':g['code'] in haproxy_programs.BLOCKING} for g in result['gaps']]+gaps+directory_gaps
    if evaluated:
        gaps.append({'code':'config_directory_rpm_unit','path':persistence.HAPROXY_CONF_DIR,'blocking':False,
                     'detail':f'The RPM-family unit loads {len(evaluated)} .cfg file{"" if len(evaluated)==1 else "s"} here after haproxy.cfg (-f /etc/haproxy/conf.d), and they are evaluated with it. The Debian-family unit loads haproxy.cfg only, so entries from these files run there only when the unit or its -f options are changed.'})
    if selection and selection['observed']:
        if not result['master_worker_in_config'] and not set(selection['argv']).intersection(('-W','-Ws')):
            gaps.append({'code':'master_worker_unconfirmed','blocking':True,'detail':'Master-worker mode was not confirmed.'})
        for program in result['programs']:
            if program['user'] is None:
                program['runs_as']['user_note']='Service account '+selection['user']
    return {'selection':selection,'programs':_haproxy_bounded(result['programs'][:64]),'program_count':len(result['programs']),
            'external_checks':_haproxy_bounded(result['external_checks'][:64]),'external_check_count':len(result['external_checks']),
            'lua_loads':_haproxy_bounded(result['lua_loads'][:64]),'lua_load_count':len(result['lua_loads']),
            'lua_prepend_paths':_haproxy_bounded(result['lua_prepend_paths'][:64]),
            'master_worker_in_config':result['master_worker_in_config'],
            'evaluated_files':[path]+evaluated[:63],'evaluated_file_count':1+len(evaluated),
            'complete':result['complete'] and not any(g['blocking'] for g in gaps),'gaps':_haproxy_bounded(gaps[:100]),
            'unobserved':result['unobserved'],'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version'],'reference':result['reference']}


def haproxy_text_search(entry):
    return ' '.join(i['text'] for i in entry.get('haproxy',{}).get('statements',()) if i['text'])


def _dovecot_quote(value):
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def dovecot_text(report):
    """Rebuild configuration text the contract reads identically: each statement on its own line number."""
    lines={}
    for item in report['statements']:
        op=item['op']
        if op=='include':text=('!include_try ' if item['optional'] else '!include ')+_dovecot_quote(item['pattern'])
        elif op=='close':text='}'
        elif op=='open':text=item['kind']+(' '+_dovecot_quote(item['name']) if item['name'] is not None else '')+' {'
        elif op=='set':text=item['key']+' = '+('<not_captured' if item['file'] else _dovecot_quote(item['value'] or ''))
        else:text='{'
        lines[item['line']]=text
    return '\n'.join(lines.get(n,'') for n in range(1,max(lines,default=0)+1))+'\n'


def _dovecot_dir(path):
    return next((d for d in persistence.DOVECOT_DIRS if path.startswith(d+'/')),None)


def _dovecot_observed_dirs(inventory):
    """The Dovecot directories whose absent paths and glob matches the stored inventory observes: /etc/dovecot
    whenever the collection is complete and the directory exists (as before), the packaged protocols.d
    (#1620 increment 4) only when this agent put it in scope and reported no gap at, inside or above it. A
    missing protocols.d is observed as empty, because a glob there matches nothing."""
    if inventory['state']!='collected':return set()
    observed=set() if persistence.DOVECOT_DIR in inventory['missing_roots'] else {persistence.DOVECOT_DIR}
    root=persistence.DOVECOT_PROTOCOLS_DIR
    gaps=[str(g).split(': ',1)[0] for g in inventory.get('gaps') or ()]
    # A full gap list may have dropped the gap that matters.
    full=len(inventory.get('gaps') or ())<inventory.get('skipped',0)
    if root in (inventory.get('scope') or ()) and not full and not any(g==root or g.startswith(root+'/') or root.startswith(g.rstrip('/')+'/') for g in gaps):
        observed.add(root)
    return observed


def dovecot_state(entry):
    """Whether Dovecot statements were reported, refused or not reported (older agent) for this file."""
    if 'dovecot' in entry:return 'parsed' if entry['dovecot']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and _dovecot_dir(entry['path']) else None


def dovecot_view(inventory):
    """Evaluate app/dovecot_services over the reported statements. Unreported, unparsed, truncated and
    symlinked files stay unobserved; absent paths and glob matches are observed only when the stored
    inventory is a complete collection. passwd/group are not captured. Never a safety verdict."""
    entries={e['path']:e for e in inventory['entries'] if _dovecot_dir(e['path'])}
    observed_dirs=_dovecot_observed_dirs(inventory)
    files={};gaps=[]
    # The agent records a symlink without traversing it, so nothing behind one is observed.
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    def behind_link(path):return any(path.startswith(link+'/') for link in links)
    for path,entry in entries.items():
        state=dovecot_state(entry)
        if state=='parsed' and not entry['dovecot']['truncated']:files[path]=dovecot_text(entry['dovecot'])
        elif state=='parsed':gaps.append({'code':'statements_truncated','path':path,'blocking':True})
    class Observed(dict):
        def __contains__(self,path):
            return dict.__contains__(self,path) or (_dovecot_dir(path) in observed_dirs and path not in entries and not behind_link(path)
                                                   and not any(p.startswith(path+'/') for p in entries))
        def __getitem__(self,path):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            if path in self:return None
            raise KeyError(path)
        def get(self,path,default=None):
            return dict.get(self,path) if dict.__contains__(self,path) else (None if path in self else default)
    globs={}
    for entry in entries.values():
        for item in entry.get('dovecot',{}).get('statements',()):
            if item['op']!='include' or not re.search(r'[*?\[]',item['pattern']):continue
            pattern=posixpath.normpath(posixpath.join(posixpath.dirname(entry['path']),item['pattern']))
            directory,name=posixpath.split(pattern)
            if _dovecot_dir(directory+'/') not in observed_dirs or behind_link(directory+'/') or directory in links or re.search(r'[*?\[]',directory):continue
            children={p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')}
            matched=sorted(c for c in children if not c.startswith('.') and fnmatch.fnmatchcase(c,name))
            # A matching subdirectory is not a file Dovecot can read, and the inventory does not record it as one.
            if any(directory+'/'+c not in entries for c in matched):continue
            globs[pattern]=[directory+'/'+c for c in matched]
    result=dovecot_services.evaluate(files=Observed(files),globs=globs)
    gaps+=[{'code':'passwd_group_not_captured','blocking':True,'detail':'/etc/passwd and /etc/group are not captured, so service accounts are shown by name without UID or GID.'}]
    keep=('code','blocking','path','glob','source','line','service','user','group','key','section','limit')
    gaps+=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in keep if k in g} for g in result['gaps'] if g['code'] not in ('passwd_not_captured','group_not_captured')]
    return {'services':[{k:r[k] for k in ('service','builtin','argv','program','wrapper','exec_account','exec_account_basis','program_account',
                                          'expected_drop_account','service_user','drop_priv_before_exec','protocol','enabled','starts','source','line')}
                        for r in result['services']],
            'root_exec':result['root_exec'],'protocols':result['protocols'],'files':[f['path'] for f in result['files']],
            'config_accepted':result['config_accepted'],'complete':False,'gaps':gaps[:100],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


COLLECTD_ROOTS=(persistence.COLLECTD_DIRS[0],persistence.COLLECTD_FILE,persistence.COLLECTD_DIRS[1])
COLLECTD_CONFIGS=(collectd_exec.DEFAULT_CONFIG,persistence.COLLECTD_FILE)


def collectd_state(entry):
    """Whether collectd items were parsed, rejected by the parser, refused (NUL/UTF-8), truncated or not reported (older agent)."""
    if 'collectd' in entry:
        report=entry['collectd']
        if not report['parsed']:return 'undecodable'
        return 'syntax_error' if report['syntax_error'] else 'truncated' if report['truncated'] else 'parsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.collectd_reads(entry['path']) else None


def _collectd_values(values):
    return [(kind,collectd_exec._strtod(raw) if kind=='number' else raw) for kind,raw in (values or ())]


def collectd_items(report):
    """The items app/collectd_exec.parse returns for the file, from the agent's reduced items."""
    def convert(item):
        children=[convert(c) for c in item['children']]
        # A block whose children the agent withheld still is a block (exec_option_is_block).
        if item['block'] and not children:children=[{'key':'withheld','values':[],'children':[],'line':item['line']}]
        return {'key':item['key'],'values':_collectd_values(item['values']),'children':children,'line':item['line']}
    items=[convert(i) for i in report['items']]
    # Withheld items still count: a file whose kept items expand to nothing is not empty to collectd.
    if report['dropped']:items.append({'key':'withheld','values':[],'children':[],'line':1})
    return items


def collectd_account_text(entries):
    """passwd/group text for app/collectd_exec from the agents' NSS lookups of the Exec account names (#1551), or None
    with a blocking gap. Every parsed file must carry its lookups: a name without an entry then means NSS had none."""
    passwd={};groups={}
    for entry in entries:
        if collectd_state(entry)!='parsed':continue
        report=entry['collectd']
        if 'accounts' not in report:
            return None,None,{'code':'passwd_group_not_captured','blocking':True,'path':entry['path'],
                              'detail':'This agent version does not look up the Exec account names, so each program shows the user[:group] it names, without UID, GID or whether collectd refuses it. Update the agent and collect a new integrity inspection.'}
        if not report['accounts']['complete']:
            return None,None,{'code':'account_lookup_incomplete','blocking':True,'path':entry['path'],
                              'detail':'The agent ran out of inventory time before it finished the Exec account lookups, so accounts are shown by name only.'}
        for table,found in ((passwd,{k:tuple(v) for k,v in report['accounts']['passwd'].items()}),(groups,report['accounts']['group'])):
            for name,value in found.items():
                # A name the contract's passwd/group reader cannot hold is not guessed.
                if ':' in name or name.splitlines()!=[name]:
                    return None,None,{'code':'account_name_unrepresentable','blocking':True,'path':entry['path'],
                                      'detail':'An Exec account name contains a colon or line break, so accounts are shown by name only.'}
                if table.setdefault(name,value)!=value:
                    return None,None,{'code':'account_lookup_conflict','blocking':True,'path':entry['path'],
                                      'detail':f'Files report different lookups for {name[:64]!r}, so accounts are shown by name only.'}
    return (''.join(f'{name}:x:{uid}:{gid}:::\n' for name,(uid,gid) in passwd.items()),
            ''.join(f'{name}:x:{gid}:\n' for name,gid in groups.items()),None)


def _collectd_within(path):
    return any(path==root or path.startswith(root+'/') for root in COLLECTD_ROOTS)


def collectd_view(inventory,config):
    """Evaluate app/collectd_exec for one main configuration file over the agent-reported items. Unreported,
    refused, truncated and symlinked files stay unobserved; directory listings and absent paths come only
    from a complete collection. Accounts come only from the agents' NSS lookups of the Exec account names
    (collectd_account_text). Never a safety verdict."""
    host=inventory.get('collectd_host',{})
    selected=host.get('config')
    selection=host.get('selection','unknown')
    if selected and selected!=config:selection='other'
    entries={e['path']:e for e in inventory['entries'] if _collectd_within(e['path']) or 'collectd' in e}
    complete=inventory['state']=='collected'
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    def behind_link(path):return any(path.startswith(link+'/') for link in links)
    files={};parsed={};directories={};gaps=[]
    for path,entry in entries.items():
        state=collectd_state(entry)
        if state=='parsed':files[path]='';parsed[path]=collectd_items(entry['collectd'])
        elif state=='syntax_error':
            error=entry['collectd']['syntax_error'];files[path]='';parsed[path]=collectd_exec.ParseError(error['line'],error['reason'])
        elif state=='undecodable':files[path]='\x00'
        elif state=='truncated':gaps.append({'code':'items_truncated','path':path,'blocking':True})
        elif state=='not_reported':gaps.append({'code':'not_reported_by_agent','path':path,'blocking':True})
    if complete:
        for path in entries:
            parts=path.split('/')
            for depth in range(2,len(parts)):
                directory='/'.join(parts[:depth])
                if _collectd_within(directory) and directory not in links and not behind_link(directory):
                    directories.setdefault(directory,set()).add(parts[depth])
        for root in COLLECTD_ROOTS:
            if root in inventory['missing_roots']:files.setdefault(root,None)
            elif root!=persistence.COLLECTD_FILE and root not in directories and root not in entries:directories[root]=set()
        named=[v[1] for e in entries.values() for i in e.get('collectd',{}).get('items',()) if i['key'].lower()=='include'
               for v in (i['values'] or ())[:1] if v[0]=='string']
        for value in named:
            path=collectd_exec._norm(value)
            for candidate,kind in ((path,files),(collectd_exec._norm(path.rpartition('/')[0] or '/'),directories)):
                if (_collectd_within(candidate) and candidate not in files and candidate not in directories and not behind_link(candidate)
                        and candidate not in entries and not any(p.startswith(candidate+'/') for p in entries)):
                    kind[candidate]=None
    passwd_text,group_text,account_gap=collectd_account_text(entries.values())
    result=collectd_exec.evaluate(files=files,directories={k:(sorted(v) if v is not None else None) for k,v in directories.items()},
                                  parsed=parsed,config_path=config,collectd_uid=0,passwd_text=passwd_text,group_text=group_text)
    if account_gap:gaps.append(account_gap)
    def bounded(g):
        return {k:(v[:300] if isinstance(v,str) else [str(x)[:300] for x in v[:64]] if isinstance(v,list) else v)
                for k,v in g.items() if isinstance(v,(str,int,bool,list)) or v is None}
    gaps+=[bounded(g) for g in result['gaps'] if g['code'] not in ('passwd_not_supplied','group_not_supplied')]
    notes=[bounded(n) for n in result['notes']]
    reports=[e['collectd'] for e in entries.values() if 'collectd' in e]
    programs=[{k:(v[:300] if isinstance(v,str) else v) for k,v in r.items() if k in ('kind','file','line','option','user','group','executable','path_search',
                                                                                  'uid','gid','effective_gid','refused','group_status','runs_with_root_group')}
              |{'argv':[a[:300] for a in r['argv'][:64]],'starts':r['starts'],'supplementary_gids':r['supplementary_gids']} for r in result['programs'][:128]]
    resolved=passwd_text is not None
    return {'selection':selection,'config_file':config,'config_accepted':result['config_accepted'],'exec_plugin_loaded':result['exec_plugin_loaded'],
            'programs':programs,'program_count':len(result['programs']),'files':[bounded(f) for f in result['files'][:64]],
            'accounts_resolved':resolved,'root_group_programs':len(result['root_group_programs']),
            'path_search_note':result['path_search_note'],
            'run_as':('collectd runs as root under the packaged service; each program runs as the user[:group] its line names, '
                      +('resolved from the agent\'s NSS lookups when it collected the file (collectd resolves them again when it starts the program)'
                        if resolved else 'shown by name because the accounts were not resolved')),
            'redacted':any(r['redacted'] for r in reports),'dropped':sum(r['dropped'] for r in reports),
            'notes':notes[:50],'complete':False,'gaps':gaps[:100],'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version']}


def collectd_text_search(entry):
    found=[]
    def walk(items):
        for item in items:
            found.append(item['key']);found.extend(str(v[1]) for v in (item['values'] or ()) if v[0]=='string');walk(item['children'])
    walk(entry.get('collectd',{}).get('items',()))
    return ' '.join(found)


# Debian /etc/postgresql/<version>/<cluster>/postgresql.conf, or the RPM-family data directory's own
# postgresql.conf (/var/lib/pgsql/data or /var/lib/pgsql/<version>/data, #1597 increment 5).
POSTGRESQL_MAIN=re.compile(r'/etc/postgresql/[^/]+/[^/]+/postgresql\.conf|/var/lib/pgsql/(?:[0-9]{1,3}(?:\.[0-9]{1,2})?/)?data/postgresql\.conf')


def postgresql_state(entry):
    """Whether PostgreSQL statements were reported, refused or not reported (older agent) for this file."""
    if 'postgresql' in entry:return 'parsed' if entry['postgresql']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and postgresql_path(entry['path']) else None


def postgresql_path(path):
    """A file this view evaluates: under /etc/postgresql, a cluster's postgresql.auto.conf, or an RPM-family
    data directory's postgresql.conf and postgresql.auto.conf (#1597)."""
    return (path.startswith(persistence.POSTGRESQL_DIR+'/') or persistence.POSTGRESQL_AUTO_CONF.fullmatch(path) is not None
            or persistence.POSTGRESQL_RPM_FILE.fullmatch(path) is not None)


def _postgresql_quote(value):
    out=[]
    for c in value:
        if c=="'":out.append("''")
        elif c=='\\':out.append('\\\\')
        elif ord(c)<0x20 or c=='\x7f':out.append('\\%03o'%ord(c))
        else:out.append(c)
    return "'"+''.join(out)+"'"


def postgresql_text(report):
    """Rebuild configuration text app/postgresql_commands parses identically: each statement on its own line number."""
    lines={}
    for item in report['statements']:
        if item['op']=='error':lines[item['line']]='='
        else:lines[item['line']]=(item['directive'] if item['op']=='include' else item['name'])+' = '+_postgresql_quote(item['value'])
    return '\n'.join(lines.get(n,'') for n in range(1,max(lines,default=0)+1))+'\n'


def postgresql_view(inventory,config):
    """Evaluate app/postgresql_commands for one main configuration file over the reported statements.
    Unreported, unparsed, truncated and symlinked files stay unobserved; absent paths are observed only
    from a complete collection; include_dir listings come from the agent. Never a safety verdict."""
    root=persistence.POSTGRESQL_DIR
    entries={e['path']:e for e in inventory['entries'] if postgresql_path(e['path'])}
    complete=inventory['state']=='collected' and root not in inventory['missing_roots']
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    files={};directories={};gaps=[];truncated=[]
    for path,entry in entries.items():
        state=postgresql_state(entry)
        if state=='parsed' and not entry['postgresql']['truncated']:files[path]={'state':'regular','text':postgresql_text(entry['postgresql'])}
        elif state=='parsed':files[path]={'state':'unknown'};truncated.append(path)
        elif entry['kind']=='symlink':files[path]={'state':'unknown'}
        for item in entry.get('postgresql',{}).get('statements',()):
            if item['op']!='include' or item['directive']!='include_dir':continue
            target=item['value'] if item['value'].startswith('/') else posixpath.normpath(posixpath.join(posixpath.dirname(path),item['value']))
            if item.get('listing') is not None and target.startswith(root+'/') and not any(target==l or target.startswith(l+'/') for l in links):
                directories[target]=item['listing']
    class Observed(dict):
        def _absent(self,path):
            # PostgreSQL opens an absolute include unchanged and the kernel resolves '//', '.' and '..', so only an
            # exact canonical path can be proven absent; '..' is not resolved lexically past symlinked directories (#1721).
            return (complete and path.startswith(root+'/') and posixpath.normpath(path)==path and path not in entries and path not in directories
                    and not any(path.startswith(l+'/') for l in links) and not any(p.startswith(path+'/') for p in entries))
        def get(self,path,default=None):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            return {'state':'absent'} if self._absent(path) else default
    # An RPM-family postgresql.conf is read from the -D data directory itself (config_file defaults to
    # <data>/postgresql.conf), so that directory is the data directory unless data_directory overrides it.
    data_dir=posixpath.dirname(config) if persistence.POSTGRESQL_RPM_FILE.fullmatch(config) else None
    if data_dir:
        # A captured configuration cannot prove the service selected this cluster.
        gaps.append({'code':'rpm_unit_not_observed','path':config,'blocking':True})
    result=postgresql_commands.assess(Observed(files),config_file=config,data_dir=data_dir,directories=directories)
    # A truncated file is a gap only where this evaluation tried to read it (#1809 review): another cluster's
    # truncated file is never opened for this one. A full gap list may have dropped that attempt, so keep them all.
    attempted={g.get('path') for g in result['gaps'] if g['reason']=='file_unknown'}
    capped=any(g['reason']=='gap_limit_reached' for g in result['gaps'])
    gaps+=[{'code':'statements_truncated','path':path,'blocking':True} for path in truncated if capped or path in attempted]
    keep=('reason','path','state','limit','setting')
    gaps+=[{'code':g['reason'],'blocking':True,**{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in keep[1:] if k in g}} for g in result['gaps']]
    errors=[{k:e[k] for k in ('reason','file','line','path','state','setting') if k in e} for e in result['errors']]
    redacted=any(i['op']=='set' and i['redacted'] for e in entries.values() for i in e.get('postgresql',{}).get('statements',()))
    return {'config_file':config,'data_directory':result['data_directory'],'auto_conf':result['auto_conf'],'server_starts':result['server_starts'],
            'start_blocker':result.get('start_blocker'),'errors':errors[:50],'files':result['files_read'],
            'commands':[{k:c[k] for k in ('setting','command','file','line','when','conditions','active','inactive_reason','placeholder_error','invocation')} for c in result['commands']],
            'libraries':[{k:c.get(k) for k in ('setting','library','raw_value','file','line','when','active','inactive_reason')} for c in result['libraries']],
            'dynamic_library_path':result.get('dynamic_library_path'),'redacted':redacted,'run_as':'postgres server account',
            'complete':False,'gaps':gaps[:100],'not_modelled':result['not_modelled'],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def postgresql_text_search(entry):
    return ' '.join(i.get('value') or '' for i in entry.get('postgresql',{}).get('statements',()))


def dhcpd_state(entry):
    """Whether dhcpd tokens were reported, refused or not reported (older agent) for /etc/dhcp/dhcpd.conf
    or /etc/ltsp/dhcpd.conf."""
    if 'dhcpd' in entry:return 'parsed' if entry['dhcpd']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path'] in persistence.DHCPD_CONFS else None


def _dhcpd_quote(value):
    out=[]
    for c in value:
        if c in '"\\':out.append('\\'+c)
        elif ord(c)<0x20 or c=='\x7f':out.append('\\%03o'%ord(c))
        else:out.append(c)
    return '"'+''.join(out)+'"'


def dhcpd_text(report):
    """Rebuild text app/dhcpd_execute tokenizes identically: every token on its own line number, a dropped value as x."""
    lines={}
    for line,kind,value in report['tokens']:
        text=_dhcpd_quote(value) if kind=='string' else 'x' if kind=='dropped' else value
        lines.setdefault(line,[]).append(text)
    return '\n'.join(' '.join(lines.get(n,())) for n in range(1,max(lines,default=0)+1))+'\n'


def syslog_ng_options_state(entry):
    """Whether a syslog-ng option file was reduced, refused or not reported (older agent)."""
    if 'syslog_ng_options' in entry:return 'reduced' if entry['syslog_ng_options']['error'] is None else entry['syslog_ng_options']['error']
    return 'not_reported' if entry['kind']=='regular' and entry['path'] in persistence.SYSLOG_NG_OPTION_FILES else None


def syslog_ng_service_view(inventory):
    """Evaluate app/syslog_ng_service over the agents' reduced option files (#1570 increment 4): syslog-ng's
    account, the configuration file it loads and whether it starts. An option file that is unreported (older
    agent), symlinked or outside the collected scope stays a blocking gap. Never a safety verdict and never
    authorizes a response."""
    entries={e['path']:e for e in inventory['entries']}
    reports={};files=[];dropped=0
    for path in persistence.SYSLOG_NG_OPTION_FILES:
        entry=entries.get(path)
        if entry is None:
            state='absent' if _lvm_absent(inventory,path) else 'not_observed'
            if state=='absent':reports[path]=None
        elif entry['kind']!='regular':state='not_followed'
        else:
            state=syslog_ng_options_state(entry)
            if state!='not_reported':
                report=entry['syslog_ng_options'];reports[path]=report;dropped+=report['dropped']
        files.append({'path':path,'state':state})
    context=inventory.get('syslog_context')
    unit=None
    if context is not None:
        from . import systemd_units
        version=systemd_specifier_gate.gate(inventory)['systemd_version']
        resolution=systemd_units.resolve(context['units'],context['roots'],systemd_version=version)
        result=syslog_ng_service.evaluate_unit(resolution,reports)
        unit={key:result['unit'][key] for key in ('state','fragment','dropins')}
    else:
        result=syslog_ng_service.evaluate_reduced(reports)
    states={f['path']:f['state'] for f in files}
    detail={'not_reported':'This agent version does not reduce the syslog-ng option files. Update the agent and collect a new integrity inspection.',
            'not_followed':'The option file is not a regular file, so it is not read.',
            'not_observed':'The option file is outside this inspection, or could not be collected.'}
    gaps=[]
    for gap in result['gaps']:
        gap={k:str(v)[:300] for k,v in gap.items()}
        if gap['kind']=='file_not_observed' and states.get(gap.get('path')) in detail:
            gap.update(kind=states[gap['path']],detail=detail[states[gap['path']]])
        gaps.append({**gap,'blocking':True})
    def text(value):return value[:300] if isinstance(value,str) else value
    # An unresolved command line (an unobserved file, an unmodelled option form) may still set --user or
    # --cfgfile, so the package defaults the contract assumes are not shown as the account or configuration.
    if result['status']=='unresolved':result={**result,'account':{'user':None,'group':None,'source':None},'cfgfile':None}
    return {**({'unit':unit} if unit else {}),'status':result['status'],'complete':result['complete'],'files':files,'opts':text(result['opts']),'opts_source':result['opts_source'],
            'argv':[a[:300] for a in result['argv'][:64]] if result['argv'] is not None else None,
            'account':{k:text(v) for k,v in result['account'].items()},'cfgfile':text(result['cfgfile']),
            'exit_reason':result['exit_reason'],'reject_reason':text(result['reject_reason']),'caps':text(result['caps']),
            'chroot':text(result['chroot']),'module_path':text(result['module_path']),'dropped':dropped,
            'gaps':gaps[:64],'limitations':result['limitations'],'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version'],'source_versions':result['source_versions']}


SYSLOG_NG_ROOT='/etc/syslog-ng'
_SYSLOG_NG_FILE_GAPS={
    'not_reported':'This agent version does not reduce /etc/syslog-ng configuration files. Update the agent and collect a new integrity inspection.',
    'over_limit':'The file is over 256 KiB, or its reduction is over 64 KiB, so the agent did not report it.',
    'binary':'The file holds NUL bytes, so the agent did not report it.',
    'not_utf8':'The file is not UTF-8, so the agent did not report it.',
    'not_followed':'The file is a symbolic link; agents do not follow it, so its content is not observed.'}
_SYSLOG_NG_COMMAND_KEYS=('kind','context','object','driver','command','argv','path','line','when','status','hook','used_at','unresolved_backticks','complete','runs_as')


def syslog_ng_config_state(entry):
    """Whether an /etc/syslog-ng file was reduced, refused or not reported (older agent)."""
    if 'syslog_ng' in entry:return 'reduced' if entry['syslog_ng']['error'] is None else entry['syslog_ng']['error']
    return 'not_reported' if entry['kind']=='regular' and entry['path'].startswith(SYSLOG_NG_ROOT+'/') else None


def syslog_ng_view(inventory):
    """Evaluate app/syslog_ng_programs from /etc/syslog-ng/syslog-ng.conf over the agents' reduced files (#1570
    increment 6): which program() sources and destinations, hook-commands() and confgen commands syslog-ng runs,
    with the account from the service command line (increment 4). Directory listings, and so include globs,
    directory includes and the absence of an include target, are observed only when the stored inventory is a
    complete collection of /etc/syslog-ng and the directory is not behind a symbolic link. Refused, unreported
    and symlinked files and includes outside the two captured trees
    stay unobserved and leave a blocking gap. Never a safety verdict and never authorizes a response."""
    root=SYSLOG_NG_ROOT
    entries={e['path']:e for e in inventory['entries'] if e['path'].startswith(root+'/')}
    complete=inventory['state']=='collected' and root not in inventory['missing_roots'] and any(
        root==r or root.startswith(r.rstrip('/')+'/') for r in inventory['scope'])
    links={p for p,e in entries.items() if e['kind']=='symlink'}
    def behind_link(path):return any(path.startswith(link+'/') for link in links)
    files={};states={}
    for path,entry in entries.items():
        if behind_link(path):continue
        state='not_followed' if entry['kind']=='symlink' else syslog_ng_config_state(entry)
        if state=='reduced':files[path]=entry['syslog_ng']['text']
        elif state:states[path]=state
    # Inventories record files and symbolic links, not directories: a directory is observed through the paths
    # below it, and only in a complete collection.
    listings={}
    if complete:
        for path in entries:
            parts=path[len(root)+1:].split('/')
            for depth in range(len(parts)):
                directory='/'.join([root,*parts[:depth]])
                if behind_link(directory+'/'):break
                listings.setdefault(directory,set()).add(parts[depth])
    context=inventory.get('syslog_context')
    if context:
        files.update({p:data['text'] for p,data in context['library'].items()})
        listings.update({p:set(names) for p,names in context['listings'].items()})
    service=syslog_ng_service_view(inventory)
    config=syslog_ng_programs.DEFAULT_CONFIG
    gaps=[]
    for _ in range(syslog_ng_programs.MAX_FILES):
        result=syslog_ng_programs.resolve(files,listings,config=config)
        # An empty directory leaves no path in the inventory, so a missing include target may be one. Evaluate it
        # as an empty directory include and keep a blocking gap instead of reporting that syslog-ng refuses to start.
        assumed=[]
        for fatal in result['fatal']:
            match=re.fullmatch(r"@include (.*) does not exist",fatal['detail']) if fatal['code']=='include_not_found' else None
            pattern=match and match.group(1)
            # The contract records the include as repr(pattern); a detail cut at its length limit is left as found.
            try:pattern=ast.literal_eval(pattern) if pattern else None
            except (ValueError,SyntaxError):pattern=None
            if not isinstance(pattern,str) or not pattern:continue
            bases=[''] if pattern.startswith('/') else list(syslog_ng_programs.DEFAULT_INCLUDE_PATH)
            for base in bases:
                target=posixpath.normpath(posixpath.join(base,pattern)) if base else posixpath.normpath(pattern)
                if target.startswith(root+'/') and target not in listings and posixpath.dirname(target) in listings:
                    listings[target]=set();assumed.append((target,fatal))
        if not assumed:break
        for target,fatal in assumed:
            gaps.append({'code':'include_target_unrecorded','path':target,'blocking':True,
                         'detail':f'{str(fatal["path"])[:120]}:{fatal["line"]} includes {target[:120]}, which has no recorded file. It is evaluated as an empty directory; if it does not exist, syslog-ng refuses to start.'})
    for gap in result['gaps']:
        gap={k:(v[:300] if isinstance(v,str) else v) for k,v in gap.items()}
        if gap['code']=='file_not_observed' and states.get(gap['path']) in _SYSLOG_NG_FILE_GAPS:
            gap['detail']=_SYSLOG_NG_FILE_GAPS[states[gap['path']]]+(' '+gap['detail'] if gap['detail'] else '')
            gap['detail']=gap['detail'][:300];gap['state']=states[gap['path']]
        elif gap['code']=='file_not_observed' and gap['path'] and not gap['path'].startswith(root+'/'):
            gap['detail']=(('The referenced file was not captured. ' if context else 'Files outside /etc/syslog-ng are not collected. ')+gap['detail'])[:300]
        gaps.append(gap)
    if not complete:
        gaps.append({'code':'listing_not_observed','path':root,'blocking':True,
                     'detail':'This inspection is not a complete collection of /etc/syslog-ng, so include globs, included directories and missing include targets are not evaluated.'})
    status=service['status'];account=service['account']
    if status=='starts' and service['cfgfile']==config:
        runs_as={'user':account['user'],'group':account['group'],'source':account['source']}
    else:
        runs_as={'user':None,'group':None,'source':None}
        detail={'exits':'The service command line makes syslog-ng exit without starting, so these commands do not run.',
                'rejected':'syslog-ng refuses its service command line, so these commands do not run.'}.get(status)
        if detail is None and status=='starts':
            detail=f'The service command line loads {str(service["cfgfile"])[:200]}, not {config}, so the commands listed here are not the ones syslog-ng runs.'
        gaps.append({'code':'service_'+('alternate_config' if status=='starts' else status),'path':None,'blocking':True,
                     'detail':detail or 'The service command line is not determined, so the account and configuration file are not known.'})
    commands=[]
    for row in result['commands'][:200]:
        row={k:row[k] for k in _SYSLOG_NG_COMMAND_KEYS if k in row}
        row['command']=row['command'][:2000];row['argv']=[a[:2000] for a in row['argv']]
        if 'runs_as' in row:row['runs_as']=dict(runs_as)
        commands.append(row)
    if 'unit' in service:
        if status!='starts' or service['cfgfile']!=config:
            for row in commands+result['commands']:
                if row['status']=='runs':
                    row['status']='rejected' if status in ('rejected','exits','not_started') else 'unresolved'
                    row.pop('runs_as',None)
        gaps.extend({'code':g['kind'],'blocking':True,'detail':g.get('detail','')} for g in service['gaps'])
    return {**({'unit':service['unit'],'library_files':len(context['library'])} if 'unit' in service else {}),
            'config':config,'starts':result['starts'],'service_status':status,'runs_as':runs_as,
            'complete':result['complete'] and not any(g['blocking'] for g in gaps),
            'commands':commands,'running':sum(1 for c in commands if c['status']=='runs'),
            'fatal':[{k:(v[:300] if isinstance(v,str) else v) for k,v in f.items()} for f in result['fatal'][:20]],
            'files':result['files'][:100],'gaps':gaps[:64],'notes':[n[:300] for n in result['notes'][:20]],
            'bindings':result['bindings'],
            'not_observed':['Whether syslog-ng is installed, enabled and running.',*result['not_observed'][1:]],
            'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version'],'source_versions':result['source_versions'],
            'provenance':syslog_ng_provenance_view(inventory,result)}


SYSLOG_NG_PROVENANCE_GAPS=24
_SYSLOG_NG_ORIGIN_KEYS=('kind','context','object','driver','hook','status','path','line','file_provenance','file_basis')


def syslog_ng_provenance_view(inventory,resolution):
    """Package provenance of the syslog-ng files from agent dpkg-query evidence (#1570 increment 11).

    ``state`` is ``not_reported`` (older agent, or a host without a dpkg database), ``query_failed``,
    ``too_many_files`` or ``evaluated``. ``records`` come from app/syslog_ng_provenance: custom, modified,
    unverifiable or unknown, never ``verified_default``. ``commands`` gives the file and class behind each
    command in the resolution (and a confgen generator's use site), ``configuration_files`` and
    ``environment_files`` the class of every file read, and ``review`` what is not shown to match the
    package. Never a safety verdict and never authorizes a response."""
    data=inventory.get('syslog_ng_dpkg')
    base={'records':{},'commands':[],'configuration_files':[],'environment_files':[],'review':[],'complete':False,
          'gaps':[],'safety':'not_assessed','authorizes_response':False}
    if data is None:
        return {**base,'state':'not_reported','gaps':[{'code':'provenance_not_reported','detail':'The agent did not report package-database evidence for syslog-ng files (older agent or a host without dpkg).'}]}
    if data['error'] is not None:
        return {**base,'state':data['error'],'gaps':[{'code':data['error'],'detail':'dpkg-query evidence for syslog-ng files was not collected.'}]}
    sha={e['path']:e['sha256'] for e in inventory['entries'] if 'syslog_ng' in e or 'syslog_ng_options' in e}
    files=[{'path':f['path'],'sha256':sha[f['path']],'md5':f['md5']} for f in data['files']]
    result=syslog_ng_provenance.evaluate(files,data['search'],data['packages'])
    origins=syslog_ng_provenance.program_origins(resolution,result)
    def text(value):return value[:300] if isinstance(value,str) else value
    records={r['path']:{k:r.get(k) for k in ('provenance','basis','verification','syslog_ng_file')}|{'gaps':[{'code':g['code'],'detail':text(g['detail'])} for g in r['gaps'][:8]]}
             for r in result['records']}
    commands=[]
    for command in origins['commands'][:200]:
        row={k:text(command.get(k)) for k in _SYSLOG_NG_ORIGIN_KEYS}
        if 'used_at' in command:row['used_at']={k:text(command['used_at'].get(k)) for k in ('path','line','file_provenance','file_basis')}
        commands.append(row)
    gaps=[{'code':g['code'],'detail':text(g['detail']),**({'path':g['path']} if g.get('path') else {})} for g in result['gaps']+origins['gaps']]
    return {**base,'state':'evaluated','records':records,'commands':commands,
            'configuration_files':[{k:text(v) for k,v in f.items()} for f in origins['configuration_files'][:100]],
            'environment_files':origins['environment_files'],'review':[text(r) for r in origins['review'][:100]],
            'complete':result['complete'] and origins['complete'],'gaps':gaps[:SYSLOG_NG_PROVENANCE_GAPS]}


def ifplugd_defaults_state(entry):
    """Whether /etc/default/ifplugd was reduced, refused or not reported (older agent)."""
    if 'ifplugd_defaults' in entry:return 'reduced' if entry['ifplugd_defaults']['error'] is None else entry['ifplugd_defaults']['error']
    return 'not_reported' if entry['kind']=='regular' and entry['path']==persistence.IFPLUGD_DEFAULTS else None


def _ifplugd_gaps(gaps):
    return [{'code':g['code'],**{k:str(g[k])[:200] for k in ('line','interface','variable','reason','daemon','path','lines') if g.get(k) is not None}}
            for g in gaps[:ifplugd_init.MAX_GAPS]]


def ifplugd_evidence_view(inventory):
    from . import ifplugd_provenance as origin
    observation = inventory.get('ifplugd_status')
    if observation is None:
        return None
    data = inventory.get('ifplugd_dpkg')
    view = {**observation, 'state': 'not_reported', 'files': [], 'gaps': [],
            'safety': 'not_assessed', 'authorizes_response': False}
    if data is None:
        return view
    if data['error']:
        view['state'] = data['error']
        return view
    sha = {e['path']: e['sha256'] for e in inventory['entries'] if e['kind'] == 'regular'}
    if 'udev_sha256' in observation:
        sha[origin.UDEV] = observation['udev_sha256']
    files = [{**f, 'sha256': sha[f['path']]} for f in data['files']]
    result = origin.evaluate(files, data['search'], data['packages'])
    view['state'] = 'evaluated' if result['complete'] else 'incomplete'
    view['gaps'] = [g['code'] for g in result['gaps'][:8]]
    for record in result['records']:
        view['files'].append({k: record.get(k) for k in ('path', 'provenance', 'basis', 'verification')} |
                             {'gaps': [g['code'] for g in record['gaps'][:8]]})
    return view


def ifplugd_host_state(host):
    """Whether the agent observed /sys/class/net for ifplugd (#1377 increment 6), withheld it, or is older."""
    if host is None:return 'not_reported'
    return 'observed' if host['interfaces'] is not None else host['interfaces_error']


def _ifplugd_action(interface, args, files):
    """Summarize one configured start. Never expand the shared action.d list per interface."""
    from . import ifplugd_actions as actions
    try:
        words, gaps = actions.daemon_words(interface, args)
        if gaps:
            return {'state': 'unresolved', 'reason': gaps[0]['code']}
        run = actions.parse_options(words)['run']
        targets = {}
        entry = files.get(run)
        if entry and entry['kind'] == 'regular' and run.startswith('/'):
            targets[run] = {'state': 'present', 'kind': 'regular',
                            'executable': bool(entry['mode'] & 0o111), 'sha256': entry['sha256']}
        result = actions.resolve({'interface': interface, 'args': {'state': 'known', 'value': args},
                                  'run_targets': targets})
    except actions.Invalid:
        return {'state': 'unresolved', 'reason': 'evaluation_refused'}
    daemon = result['daemon']
    if not daemon['starts']:
        return {'state': 'no_start', 'reason': daemon['exit_reason']}
    return {'state': daemon.get('run_state', 'unobserved'), 'run': daemon['run'],
            'interface': daemon['interface'], 'extra_arg': daemon['extra_arg'],
            'failed_action_stops_daemon': daemon['failed_action_stops_daemon'],
            'daemonizes': daemon['daemonizes']}


def ifplugd_defaults_view(entry,host=None,entries=()):
    """Evaluate app/ifplugd_init (boot starts) and app/ifplugd_hotplug (udev starts) over the reduced
    /etc/default/ifplugd (#1377 increment 5) and, from agents that report it, the read-only /sys/class/net
    listing and /usr/sbin/ifplugd [ -x ] result (#1377 increment 6). Without them, interface selection and the
    udev agent's daemon check stay blocking gaps. Never a safety verdict and never a response authorization."""
    text=entry['ifplugd_defaults']['text']
    config={'state':'regular','text':text}
    interfaces=host['interfaces'] if host is not None else None
    daemon_executable=host['daemon_executable'] if host is not None else None
    boot=ifplugd_init.resolve({'config':config,'interfaces':interfaces})
    hotplug=ifplugd_hotplug.resolve({'config':config,'daemon_executable':daemon_executable,
                                     'interfaces':None if interfaces is None else [i['name'] for i in interfaces]})
    files={item['path']:item for item in entries}
    for source, key in ((boot, 'starts'), (hotplug, 'hotplug')):
        for start in source[key][:64]:
            if not source['complete']:
                start['action']={'state':'unresolved','reason':'start_incomplete'}
                continue
            args=start if key=='starts' else start['add']
            start['action']=_ifplugd_action(start['interface'],args['args'],files)
    variables,_=ifplugd_init.parse_config(text)
    shown={k:v[:300] for k,v in sorted(variables.items()) if k in persistence.IFPLUGD_VALUE_NAMES or k.startswith('ARGS_')}
    return {
        'variables':dict(list(shown.items())[:64]),
        'boot':{'interfaces_mode':boot['interfaces_mode'],'starts_total':len(boot['starts']),'starts':boot['starts'][:64],'skipped':boot['skipped'][:64],
                'complete':boot['complete'],'gaps':_ifplugd_gaps(boot['gaps']),'not_modelled':boot['not_modelled'],
                'contract_version':boot['contract_version']},
        'hotplug':{'starts_total':len(hotplug['hotplug']),'hotplug':hotplug['hotplug'][:64],'skipped':hotplug['skipped'][:64],'complete':hotplug['complete'],
                   'gaps':_ifplugd_gaps(hotplug['gaps']),'not_modelled':hotplug['not_modelled'],
                   'contract_version':hotplug['contract_version']},
        'config_sourced_as_root':True,
        'interfaces_state':ifplugd_host_state(host),
        'interfaces_observed':interfaces is not None,
        'interfaces':[{k:i[k] for k in ('name','device','type_state')} for i in (interfaces or [])[:64]],
        'interfaces_total':None if interfaces is None else len(interfaces),
        'daemon_executable':daemon_executable,
        'origin':'not_assessed',
        'authorizes_response':False,
    }


def dhcpd_defaults_state(entry):
    """Whether /etc/default/isc-dhcp-server was reduced, refused or not reported (older agent)."""
    if 'dhcpd_defaults' in entry:return 'parsed' if entry['dhcpd_defaults']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path']==persistence.DHCPD_DEFAULTS else None


def dhcpd_defaults_text(report):
    """Rebuild defaults text app/dhcpd_command_line parses identically: interface values quoted, any other value x."""
    lines=[]
    for name in report['names']:
        value=report['interfaces'].get(name)
        lines.append(f'{name}="{value}"' if value is not None else f'{name}=x')
    return '\n'.join(lines)+'\n'


def dhcpd_command_line_view(inventory):
    """Evaluate app/dhcpd_command_line over the reported defaults file, or say why it cannot be."""
    entries=(inventory or {}).get('entries',())
    entry=next((e for e in entries if e['path']==persistence.DHCPD_DEFAULTS),None)
    observation=None;ltsp=None;source='not_reported'
    if entry is not None and entry['kind']=='regular' and 'dhcpd_defaults' in entry:
        report=entry['dhcpd_defaults']
        # An unparsed report keeps no text; a NUL byte makes the contract report it unparsed, as the agent did.
        observation={'state':'regular','text':dhcpd_defaults_text(report) if report['parsed'] else '\x00'}
        ltsp={'state':report['ltsp']['4']}
        source='reported'
    elif entry is not None and entry['kind']!='regular':source='not_followed'
    result=dhcpd_command_line.assess_command_line(observation,ltsp_config=ltsp,family=4)
    keep=('unit','unit_starts','reads_config','serves_packets','stop_reason','stop_detail','argv','config_path',
          'config_test','interfaces','chroot','variables','ignored_variables','complete','not_modelled')
    view={k:result[k] for k in keep}
    view['gaps']=[{'code':g['code'],'line':None,'detail':g['detail'],'blocking':g['blocking']} for g in result['gaps']]
    view.update(source=source,contract_version=result['contract_version'],origin='not_assessed',authorizes_response=False)
    return view


# Agent include states (app/persistence.DHCPD_INCLUDE_STATES) as app/dhcpd_execute file states.
DHCPD_INCLUDE_STATES={'absent':'missing','not_regular':'not_regular','unknown':'unknown'}


def dhcpd_view(entry,inventory=None):
    """Evaluate app/dhcpd_execute over the reported tokens, with the dhcpd command line the packaged unit builds
    from the reported /etc/default/isc-dhcp-server (app/dhcpd_command_line). When that file was not reduced, the
    contract assumes the packaged unit. The included files agents reported (#1593 increment 8) are evaluated with
    it; other include targets stay contract gaps. Never a safety verdict."""
    report=entry['dhcpd'];path=entry['path']
    command=dhcpd_command_line_view(inventory)
    argv=command['argv']
    files=[{'path':path,'state':'regular','text':dhcpd_text(report)}]
    reported=[(path,report)];includes=[]
    for item in entry.get('dhcpd_includes') or ():
        state=item['state'];included=item['dhcpd']
        if state=='regular' and included['parsed']:
            files.append({'path':item['path'],'state':'regular','text':dhcpd_text(included)});reported.append((item['path'],included))
        elif state=='regular':
            # Over 256 KiB, not UTF-8 or NUL bytes: the agent kept nothing, so the contract cannot read it.
            files.append({'path':item['path'],'state':'unknown'});state='unparsed'
        else:files.append({'path':item['path'],'state':DHCPD_INCLUDE_STATES[state]})
        includes.append({'path':item['path'],'state':state})
    result=dhcpd_execute.assess_config(files,config_path=path,argv=argv)
    gaps=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in ('code','file','line','detail','blocking')} for g in result['gaps']]
    followed=set(result.get('included_files',()))
    for name,item in reported:
        if name!=path and name not in followed:continue
        gaps+=[{'code':g['code'],'file':name,'line':g['line'],'detail':'','blocking':True} for g in item['lex_gaps']]
        if item['truncated']:gaps.append({'code':'tokens_truncated','file':name,'line':None,'detail':'The agent token or value limit was reached.','blocking':True})
    for item in includes:item['followed']=item['path'] in followed
    if command['source']=='reported':gaps+=command['gaps']
    reads_this_file=None;evaluated_config=None
    if command['reads_config'] is False:reads_this_file=False
    elif command['config_path'] is not None:
        reads_this_file=command['config_path']==path
        if not reads_this_file:
            gaps.append({'code':'config_path_differs','line':None,'detail':command['config_path'],'blocking':True})
            # The file dhcpd reads has its own evaluated view when the agent reduced it (#1593 increment 6).
            other=next((e for e in (inventory or {}).get('entries',()) if e['path']==command['config_path']),None)
            if other is not None and other['path'] in persistence.DHCPD_CONFS and other['kind']=='regular' and dhcpd_state(other)=='parsed':
                evaluated_config=other['path']
    keep=('program','path_search','truncated_at_nul','argv_literal','arguments','events','scope','conditions','run_as','runs_as_root_at_startup',
          'replaced_in_same_scope','replaced_events','may_be_replaced_by','file','line','runs_only_if_config_accepted')
    programs=[{k:p.get(k,False) if k=='runs_only_if_config_accepted' else p[k] for k in keep} for p in result['programs'][:200]]
    user=result['process_user']
    if argv is not None:user={'user':user['user'],'group':user['group'],'source':'packaged_unit_and_defaults','runs_only_if_accounts_exist':True}
    return {'programs':programs,'root_programs':sum(1 for p in result['programs'] if 'root' in p['run_as']),
            'process_user':user,'rejected_by_parser':result['rejected_by_parser'],
            'config_errors':result['config_errors'][:50],'gaps':gaps[:100],'not_modelled':result['not_modelled'],
            'redacted':report['redacted'],'config_path':path,'complete':False,
            'command_line':command,'reads_this_file':reads_this_file,'evaluated_config':evaluated_config,
            'includes':includes,'included_files':list(dict.fromkeys(result.get('included_files',())))[:32],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def dhcpd_text_search(entry):
    return ' '.join(value for _,kind,value in entry.get('dhcpd',{}).get('tokens',()) if kind=='string')


def samba_state(entry):
    """Whether Samba logical lines were reported, refused (NUL or invalid UTF-8) or not reported (older agent)."""
    if 'samba' in entry:return 'parsed' if entry['samba']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and entry['path'].startswith(persistence.SAMBA_DIR+'/') else None


def samba_lines(report):
    """Logical lines for app/samba_commands from the agent's reduced file; the contract reads them as it reads its own."""
    if not report['parsed']:return samba_commands.LogicalLines([],report['error'])
    out=[]
    for item in report['lines']:
        if item['op']=='section':out.append((item['line'],'['+item['name']+']'))
        elif item['op']=='set':out.append((item['line'],item['name']+'='+item['value']))
        else:out.append((item['line'],'[' if item['reason']=='section_without_bracket' else '='))
    return samba_commands.LogicalLines(out)


class _SambaObserved:
    """Include targets seen by this inventory: reported files, absent paths from a complete collection, nothing else."""
    def __init__(self,files,absent):
        self.files=files;self.absent=absent
    def __contains__(self,path):
        return path in self.files or self.absent(path)
    def __getitem__(self,path):
        return self.files[path] if path in self.files else None


def samba_view(inventory):
    """Evaluate app/samba_commands for /etc/samba/smb.conf over the agents' reduced files. Unreported, truncated
    and symlinked files and includes outside /etc/samba stay unobserved. A force user resolves only to the uid
    a format 3 agent looked up for that exact value (#1580 increment 7); any other force user stays a blocking
    gap. Never a safety verdict and never authorizes a response."""
    root=persistence.SAMBA_DIR;config=samba_commands.DEFAULT_CONFIG_PATH
    entries={e['path']:e for e in inventory['entries'] if e['path'].startswith(root+'/')}
    complete=inventory['state']=='collected' and root not in inventory['missing_roots']
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    files={};gaps=[];uids={};older=False
    for path,entry in entries.items():
        state=samba_state(entry)
        if state in ('parsed','unparsed') and not entry['samba']['truncated']:files[path]=samba_lines(entry['samba'])
        elif state=='parsed':gaps.append({'code':'lines_truncated','path':path,'blocking':True})
        elif state=='not_reported':gaps.append({'code':'not_reported_by_agent','path':path,'blocking':True})
        elif entry['kind']=='symlink':gaps.append({'code':'symlink_not_followed','path':path,'blocking':True})
        if state=='parsed' and entry['samba'].get('format') not in persistence.SAMBA_PRINTING_FORMATS:
            gaps.append({'code':'printing_not_reported','path':path,'blocking':True,
                         'detail':'this agent version drops printing, printable and print ok lines, so print commands are not evaluated'})
        if state=='parsed':
            if entry['samba'].get('format')==persistence.SAMBA_FORMAT:
                # Bound to this file and this exact value: a lookup reported by another file never resolves it.
                for name,uid in entry['samba']['accounts'].items():uids[(path,name)]=uid
            else:older=True
    def absent(path):
        # smbd opens the include value literally, so //, /./, x/.. and a trailing / reach files recorded under another
        # spelling (or leave /etc/samba). Only an already-canonical path can be proven absent; '..' is never resolved
        # lexically because a symlinked directory makes that unsafe. Any other uncaptured include stays unobserved.
        return (complete and posixpath.normpath(path)==path and not path.startswith('//') and path.startswith(root+'/')
                and path not in entries and not any(path.startswith(l+'/') for l in links)
                and not any(p.startswith(path+'/') for p in entries))
    observed=_SambaObserved(files,absent)
    main=files.get(config)
    if main is None and absent(config):result=None
    else:result=samba_commands.analyze(main,observed,config_path=config,force_user_uids=uids)
    if result is None:
        return {'config_file':config,'state':'absent','commands':[],'shares':[],'loads':None,'reject_reason':None,'notes':[],
                'configured_not_evaluated':[],'redacted':False,'complete':False,'gaps':[{'code':'config_absent','path':config,'blocking':True}],
                'origin':'not_assessed','authorizes_response':False,'schema':samba_commands.SCHEMA}
    gaps+=[{'code':g['code'],'detail':g['detail'][:300],'blocking':True} for g in result['gaps']]
    if older:gaps.append({'code':'passwd_not_collected','detail':'this agent version does not look up force user accounts, so accounts other than root are not resolved to a uid','blocking':False})
    gaps.append({'code':'service_options_not_evaluated','detail':'smbd -s/--configfile options in the service unit or /etc/sysconfig/samba are not evaluated','blocking':False})
    redacted=any(i['op']=='set' and i['redacted'] for e in entries.values() for i in e.get('samba',{}).get('lines',()))
    keep=('parameter','share','template','command','account','trigger','file','line','implicit_share','copied_from','forced_user','root_for_admin_users',
          'share_available','refuses_connection_on_failure','primary_group','client_supplied_program','printing','value_source','also_account',
          'macros','macros_truncated','client_chosen_text','invocation','runs_as_written')
    return {'config_file':config,'state':'evaluated','loads':result['loads'],'reject_reason':(result['reject_reason'] or '')[:300] or None,
            'commands':[{k:c.get(k) for k in keep} for c in result['commands'][:512]],'root_commands':len(result['root_commands']),
            'client_text_root_commands':len(result['client_text_root_commands']),
            'shares':result['shares'][:256],'notes':[n[:300] for n in result['notes']],'configured_not_evaluated':result['configured_not_evaluated'],
            'redacted':redacted,'complete':result['complete'] and not any(g['blocking'] for g in gaps),'gaps':gaps[:100],
            'origin':'not_assessed','authorizes_response':False,'schema':result['schema']}


FAIL2BAN_JAIL_CONF=persistence.FAIL2BAN_DIR+'/jail.conf'


def fail2ban_state(entry):
    """Whether a jail-family file was reduced, refused by the parser or not reported (older agent)."""
    if 'fail2ban' in entry:return 'parsed' if entry['fail2ban']['parsed'] else entry['fail2ban']['error']
    return 'not_reported' if entry['kind']=='regular' and persistence.fail2ban_reads(entry['path']) else None


def fail2ban_text(report):
    """Re-serialize the agent's reduction as text the contract's parser reads into the same sections and values.
    A withheld secret value becomes the literal REDACTED, and the view reports a blocking gap for it."""
    out=[]
    for name,keys in report['sections']:
        out.append('['+name+']')
        out+=[k+' = '+('REDACTED' if v is None else v.replace('\n','\n\t')) for k,v in keys]
    return '\n'.join(out)+'\n'


def alternate_fail2ban_view(inventory):
    group = inventory['fail2ban_alternate']
    root = group['root']
    projected = {k: inventory[k] for k in ('scope','gaps','skipped','missing_roots')}
    projected['entries'] = []
    for entry in inventory['entries']:
        if not entry['path'].startswith(root+'/'):
            continue
        row = dict(entry)
        if entry['path'] in group['jails']:
            row['fail2ban'] = group['jails'][entry['path']]
        projected['entries'].append(row)
    projected.update(fail2ban_actions=group['actions'], fail2ban_support=group['support'])
    return fail2ban_view(projected, root=root)


def fail2ban_view(inventory,package_evidence=None, *, root=persistence.FAIL2BAN_DIR):
    """Evaluate app/fail2ban_jails over the agents' jail-family reductions (#1263 increment 3). Filter and action
    files only need to exist; any file whose text the contract needs but the agent did not reduce (an older agent,
    a symlink, a parser refusal or a file outside the jail family) is a blocking gap. A directory listing counts as
    observed only when the walk recorded no gap in or above it. Never a safety verdict and never authorizes a response."""
    entries={e['path']:e for e in inventory['entries'] if e['path']==root or e['path'].startswith(root+'/')}
    gaps=inventory.get('gaps',[])
    walk_gaps=len(gaps)!=inventory.get('skipped',0) or any(not g.startswith('/') or g.startswith(root+'/') or g.startswith(root+':') or g.startswith('/etc:') for g in gaps)
    missing=root in inventory['missing_roots']
    files={};uncaptured={};redacted=[];withheld=0;view_gaps=[]
    for path,entry in entries.items():
        action=inventory.get('fail2ban_actions',{}).get(path) or inventory.get('fail2ban_support',{}).get(path)
        if action is not None:
            if action['parsed']:files[path]=fail2ban_text(action)
            else:uncaptured[path]=action['error']
            continue
        if 'fail2ban_support' in inventory and (path in (root+'/fail2ban.conf', root+'/fail2ban.local')
                or path.startswith(root+'/fail2ban.d/')):
            uncaptured[path]='not_reported_by_agent'
            continue
        state=fail2ban_state(entry)
        if root!=persistence.FAIL2BAN_DIR and state is None and entry['kind']=='regular':
            state='not_reported'
        if state=='parsed':
            files[path]=fail2ban_text(entry['fail2ban']);withheld+=entry['fail2ban']['withheld']
            redacted+=[{'path':path,'section':n,'key':k} for n,keys in entry['fail2ban']['sections'] for k,v in keys if v is None]
        elif entry['kind']=='symlink':uncaptured[path]='symlink_not_followed'
        elif state=='not_reported':uncaptured[path]='not_reported_by_agent'
        elif state is not None:uncaptured[path]=state
        else:uncaptured[path]='file_not_observed'
    # A complete walk observed every directory below the root, including absent filter.d/<name>.d override
    # directories; the contract still stops at a symlink, which the agent records without following.
    complete=missing or (root in inventory['scope'] and not walk_gaps)
    result=fail2ban_jails.assess(files,[],uncaptured,[root] if complete else [],
                                  resolve_actions='fail2ban_actions' in inventory and not redacted,
                                  resolve_filters='fail2ban_support' in inventory,basedir=root)
    server=None
    if 'fail2ban_support' in inventory:
        server=fail2ban_jails.server_settings(files,uncaptured,[root] if complete else [],basedir=root)
        if server['state']=='unavailable':
            view_gaps.append({'code':server['reason'],'detail':'fail2ban.conf','blocking':True})
    from .startup_packages import jail_review
    review = jail_review(result, package_evidence)
    if review and redacted:review['complete']=False
    if redacted:view_gaps.append({'code':'value_redacted','blocking':True,'detail':', '.join(sorted({r['key'] for r in redacted}))[:300]})
    gaps_out=[{'code':g['code'],'detail':str(g.get('detail',''))[:300],'blocking':g['blocking']} for g in result['gaps']]+view_gaps
    process=inventory.get('fail2ban_host',{}).get('process')
    if process in ('alternate','mixed'):
        gaps_out.insert(0,{'code':'alternate_root','blocking':True,'detail':'The default tree cannot describe a server started with an alternate configuration directory.'})
    if process is None and root==persistence.FAIL2BAN_DIR:gaps_out.append({'code':'server_not_observed','blocking':False,'detail':'whether fail2ban is installed and fail2ban-server runs, an alternate -c directory and the log files jails watch are not observed'})
    jails=[{'jail':j['jail'],'enabled':j['enabled'],'status':j['status'],'config_error':j['config_error'],
            'filter':None if j['filter'] is None else {k:v for k,v in j['filter'].items() if k!='options'},
            'actions':[{k:a.get(k) for k in ('kind','name','actname','options','files','path','runs_as','resolution')} for a in j['actions'][:64]]}
           for j in result['jails'][:512]]
    return {'state':'absent' if missing else 'evaluated','contract_version':result['contract_version'],'source_versions':result['source_versions'],
            'loaded_files':result['loaded_files'],'reader_ok':result['reader_ok'],'jails':jails,
            'enabled_jails':sum(j['enabled'] for j in jails),'starting_jails':sum(j['status']=='starts' for j in jails),
            **({'provenance': review} if review else {}),
            **({'server': server} if server else {}),
            **({'process': process} if process else {}),
            **({'alternate_root':root} if root!=persistence.FAIL2BAN_DIR else {}),
            'withheld_keys':withheld,'redacted':redacted[:64],
            'complete':result['complete'] and not any(g['blocking'] for g in gaps_out),'gaps':gaps_out[:100],
            'origin':'not_assessed','authorizes_response':False}


def fail2ban_text_search(entry):
    return ' '.join(n+' '+' '.join(k+' '+(v or '') for k,v in keys) for n,keys in entry.get('fail2ban',{}).get('sections',()))


CUPS_PRINTERS='/etc/cups/printers.conf'
CUPS_FILES_CONF='/etc/cups/cups-files.conf'


def cups_state(entry):
    """Whether a reduced CUPS file was parsed, refused (NUL or invalid UTF-8), not reported (older agent) or a symlink."""
    if entry['path'] not in persistence.CUPS_FILES:return None
    if 'cups' in entry:return 'parsed' if entry['cups']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' else 'not_followed'


def cups_text(report,path):
    """Rebuild text app/cups_backends reads identically: each kept row, and a placeholder for each over-long line, at its line number."""
    numbers=[i['line'] for i in report['lines']]+report['long_lines']
    lines=['']*(max(numbers) if numbers else 0)
    for item in report['lines']:lines[item['line']-1]=persistence.cups_line(item)
    for number in report['long_lines']:lines[number-1]='x'*persistence.CUPS_BUFFERS[persistence.CUPS_FILES[path]]
    return ''.join(line+'\n' for line in lines)


def _cups_accounts(table):
    return ''.join(f'{name}:x:{number}:\n' for name,number in table.items())


def cups_view(inventory):
    """Evaluate app/cups_backends over the agents' reduced printers.conf and cups-files.conf. Use the observed real
    UID when available, otherwise state the packaged root assumption. Never a safety verdict and never authorizes a response."""
    entries={e['path']:e for e in inventory['entries'] if e['path'] in persistence.CUPS_FILES}
    complete=inventory['state']=='collected' and '/etc/cups' not in inventory['missing_roots']
    texts={};gaps=[];meta={};passwd={};groups={};credentials=set();inexact=set();schemes=set()
    for path in (CUPS_PRINTERS,CUPS_FILES_CONF):
        entry=entries.get(path);state=cups_state(entry) if entry else None
        if entry is None:
            if path==CUPS_FILES_CONF or not complete:gaps.append({'code':'file_absent' if complete else 'file_unobserved','path':path,'blocking':True})
            continue
        if state!='parsed':
            gaps.append({'code':{'unparsed':'file_undecodable','not_reported':'not_reported_by_agent','not_followed':'symlink_not_followed'}[state],
                         'path':path,'blocking':True})
            continue
        report=entry['cups']
        if report['truncated']:gaps.append({'code':'rows_truncated','path':path,'blocking':True})
        texts[path]=cups_text(report,path);meta.update(report['observed'])
        passwd.update(report['accounts']['passwd']);groups.update(report['accounts']['group'])
        if path==CUPS_PRINTERS:
            credentials.update(report['credentials_removed']);inexact.update(report['inexact'])
            schemes.update(i['line'] for i in report['lines'] if i['line'] in inexact and i['value'] is not None)
    # A withheld DeviceURI that still names its backend scheme keeps its queue's backend row (program, file check
    # and run-as account all follow from the scheme alone); only argv[0] stays unknown, which is not blocking.
    gaps+=[{'code':'device_uri_withheld','path':CUPS_PRINTERS,'line':line,'blocking':False} if line in schemes else
           {'code':'agent_value_inexact','path':CUPS_PRINTERS,'line':line,'blocking':True} for line in sorted(inexact)[:64]]
    if CUPS_PRINTERS not in texts:
        return {'state':'unevaluated','backends':[],'root_backends':[],'server_bin':None,'user':None,'group':None,'complete':False,
                'gaps':gaps[:100],'notes':[],'origin':'not_assessed','authorizes_response':False,'contract_version':cups_backends.CONTRACT_VERSION}
    host=inventory.get('cups_host',{})
    uid=host.get('uid')
    classes=next((e.get('cups_classes') for e in inventory['entries'] if e['path']=='/etc/cups/classes.conf'),None)
    if host and uid is None:gaps.append({'code':'scheduler_identity_unconfirmed','blocking':True})
    result=cups_backends.evaluate(printers_conf=texts[CUPS_PRINTERS],cups_files_conf=texts.get(CUPS_FILES_CONF),file_meta=meta,
                                  passwd_text=_cups_accounts(passwd),group_text=_cups_accounts(groups),cupsd_uid=uid if uid is not None else 0)
    gaps+=[{k:(v[:300] if isinstance(v,str) else v) for k,v in g.items()} for g in result['gaps']]
    # A queue whose DeviceURI the agent withheld entirely gets no backend row: the contract would otherwise fall
    # back to the section's default file:///dev/null URI and show a backend cupsd does not run. The line's
    # agent_value_inexact gap already makes the view incomplete. A queue whose withheld DeviceURI kept its scheme
    # is shown with its backend and argv[0] withheld.
    starts=sorted(r['line'] for r in result['backends'])
    withheld={max((s for s in starts if s<line),default=None) for line in inexact-schemes}
    shown=[row for row in result['backends'] if row['line'] not in withheld]
    def public(row):
        hidden=row['device_uri_line'] in schemes
        return {k:(v[:1024] if isinstance(v,str) else v) for k,v in row.items()}|{
            'uri_has_credentials':row['device_uri_line'] in credentials,'argv0':None if hidden else row['argv0'][:1024],'argv0_withheld':hidden}
    backends=[public(row) for row in shown[:256]]
    if len(shown)>256:gaps.append({'code':'queues_not_shown','count':len(shown)-256,'blocking':True})
    blocking=any(g['blocking'] for g in gaps)
    return {'state':'evaluated','backends':backends,'root_backends':[r['printer'][:300] for r in backends if r['runs_as_root']],
            'server_bin':result['server_bin'],'user':result['user'],'group':result['group'],'complete':result['complete'] and not blocking,
            'scheduler':{'state':host.get('state','unknown'),'uid':uid},'classes':classes,
            'gaps':gaps[:100],'notes':([{'code':'cupsd_uid_assumed_root','blocking':False}] if uid is None else [])+result['notes'][:64],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def cups_text_search(entry):
    return ' '.join(i['value'] or '' for i in entry.get('cups',{}).get('lines',()))


def samba_text_search(entry):
    return ' '.join(i.get('value') or i.get('name') or '' for i in entry.get('samba',{}).get('lines',()))


def pam_namespace_state(entry):
    """Whether namespace.conf/namespace.d lines were reported, refused (NUL or invalid UTF-8) or not reported (older agent)."""
    if 'pam_namespace' in entry:return 'parsed' if entry['pam_namespace']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.pam_namespace_reads(entry['path']) else None


def pam_namespace_text(report):
    """Rebuild text app/pam_namespace_init reads identically: each reported line at its own line number."""
    items=report['lines']
    if not items:return ''
    lines=['']*items[-1]['line']
    for item in items:lines[item['line']-1]=item['text']
    return '\n'.join(lines)+'\n'


_PAM_NAMESPACE_HOLDERS=('pam_namespace','pam_namespace_d','pam_namespace_init')
_PAM_NAMESPACE_KEPT=('path','line','polydir','instance_prefix','method','flags','iscript','script','script_state','effect',
                     'expansions','applies_to','create_accounts','error','fields')


def _pam_namespace_bounded(value):
    if isinstance(value,str):return value[:300]
    if isinstance(value,list):return [_pam_namespace_bounded(v) for v in value[:64]]
    if isinstance(value,dict):return {k:_pam_namespace_bounded(v) for k,v in value.items()}
    return value


# Linux-PAM builds whose pam_namespace was run natively (#1564): a ctypes pam_open_session driver inside
# unshare -m with logging init scripts, replayed by tests/test_pam_namespace_init.py. Ubuntu 24.04's
# 1.5.3-5ubuntu5.7 syncs pam_namespace to Linux-PAM 1.7 (CVE-2025-6020 fixes), so the upstream version alone
# does not decide the model. Every other build, a missing package and older agents stay version_unverified.
PAM_NAMESPACE_VERIFIED_BUILDS={('libpam-modules','1.5.3-5ubuntu5.7'):'1.7'}


def pam_namespace_release(inventory):
    """The agent's Linux-PAM package report and the contract model it verifies, if any."""
    report=inventory.get('linux_pam_release')
    if report is None:return {'state':'not_reported'},None
    model=PAM_NAMESPACE_VERIFIED_BUILDS.get((report['package'],report['version'])) if report['state']=='observed' else None
    return dict(report),model


def pam_namespace_view(inventory):
    """Evaluate app/pam_namespace_init over the agents' reduced namespace.conf and namespace.d drop-ins, with
    init-script states from the recorded modes. Unreported, refused, truncated and symlinked files stay
    unobserved, and the service join is optional on older inventories.
    Never a safety verdict and never authorizes a response."""
    conf,root,init=persistence.PAM_NAMESPACE_CONF,persistence.PAM_NAMESPACE_D,persistence.PAM_NAMESPACE_INIT
    entries={e['path']:e for e in inventory['entries']}
    missing=set(inventory['missing_roots']);gaps=[]
    # The agent records a gap as '<path>: <reason>' and stops listing at 50, so a directory listing is
    # complete only when no recorded gap can concern it and no gap went unrecorded.
    listed=root not in missing and (inventory['state']=='collected' or (inventory['skipped']<=len(inventory['gaps'])
           and not any(g.startswith(('Inventory:',root+':',root+'/')) for g in inventory['gaps'])))

    def observed(path):
        entry=entries.get(path)
        if entry is None:
            if path in missing:return {'state':'absent'}
            gaps.append({'code':'file_not_recorded','path':path,'blocking':True});return {'state':'unknown'}
        if entry['kind']=='symlink':
            gaps.append({'code':'symlink_not_followed','path':path,'blocking':True});return {'state':'unknown'}
        state=pam_namespace_state(entry)
        if state=='not_reported':
            gaps.append({'code':'not_reported_by_agent','path':path,'blocking':True});return {'state':'unknown'}
        report=entry['pam_namespace']
        if state=='unparsed':
            gaps.append({'code':report['error'],'path':path,'blocking':True});return {'state':'unknown'}
        if report['truncated']:gaps.append({'code':'line_limit_reached','path':path,'limit':persistence.PAM_NAMESPACE_LINES,'blocking':True})
        if report['withheld']:gaps.append({'code':'lines_withheld','path':path,'lines':report['withheld'][:64],'limit':persistence.PAM_NAMESPACE_TEXT,'blocking':True})
        text=pam_namespace_text(report)
        # A 1 MiB file without a final newline rebuilds one character over the contract's input limit (#1758 review).
        if len(text)>pam_namespace_init.MAX_TEXT:
            gaps.append({'code':'text_limit_reached','path':path,'limit':pam_namespace_init.MAX_TEXT,'blocking':True});return {'state':'unknown'}
        return {'state':'regular','text':text}

    listing={'state':'absent'} if root in missing else {'state':'unknown'}
    if listed:
        children={}
        for path in sorted(entries):
            if not path.startswith(root+'/'):continue
            name,_,rest=path[len(root)+1:].partition('/')
            if rest:
                # glob() also returns a directory named *.conf; pam_namespace's reading of it is not modelled.
                if name.endswith('.conf') and not name.startswith('.'):children.setdefault(name,{'state':'not_regular'})
            elif name.endswith('.conf') and not name.startswith('.'):children[name]=observed(path)
            else:children[name]={'state':'unknown'}
        listing={'state':'listed','entries':children}

    def script_state(path):
        entry=entries.get(path)
        if entry is not None:
            if entry['kind']=='regular':return 'executable' if entry['mode']&0o111 else 'not_executable'
            return 'unknown'
        if posixpath.normpath(path)!=path:return 'unknown'
        if path==init and init in missing:return 'absent'
        if path.startswith(root+'/') and (root in missing or (listed and '/' not in path[len(root)+1:])):return 'absent'
        return 'unknown'

    release,model=pam_namespace_release(inventory)
    observation={'model':model,'namespace_conf':observed(conf),'namespace_d':listing}
    first=pam_namespace_init.resolve(observation)
    scripts={d['script']:script_state(d['script']) for d in first['directories']}
    for path,state in scripts.items():
        if state=='unknown' and entries.get(path,{}).get('kind')=='symlink':gaps.append({'code':'script_symlink_not_followed','path':path,'blocking':True})
    result=pam_namespace_init.resolve({**observation,'scripts':scripts})
    gaps+=[{**_pam_namespace_bounded(g),'blocking':True} for g in result['gaps']]
    service_view=None
    if 'pam_stack' in inventory:
        from . import pam_inventory
        service_view=pam_inventory.services(inventory,release)
        for code in service_view['gaps']:
            gaps.append({'code':code,'blocking':True,'detail':'PAM service selection is incomplete.'})
        outcomes={}
        for call in service_view['calls']:
            flags=tuple(flag for flag in ('ignore_config_error','unmnt_only') if flag in call['args'])
            if flags not in outcomes:
                resolved=pam_namespace_init.resolve({**observation,'scripts':scripts,'module_args':list(flags)})
                outcomes[flags]={k:resolved[k] for k in ('config_outcome','unmount_only','reachable_commands')}
            call.update(outcomes[flags])
    else:gaps.append({'code':'pam_stack_not_joined','detail':'which PAM services load pam_namespace.so, and whether they pass ignore_config_error or unmnt_only, are not evaluated','blocking':False})
    return {'services':service_view,'config_outcome':result['config_outcome'],'config_fatal':result['config_fatal'],'session_stops_at':result['session_stops_at'],
            'commands':[_pam_namespace_bounded(c) for c in result['commands'][:128]],'reachable_commands':result['reachable_commands'],
            'directories':[_pam_namespace_bounded({k:d.get(k) for k in _PAM_NAMESPACE_KEPT}) for d in result['directories'][:128]],
            'invalid_lines':[_pam_namespace_bounded({k:d.get(k) for k in ('path','line','error','fields')}) for d in result['invalid_lines'][:128]],
            'sources':result['sources'][:64],'model':result['model'],'model_verified':model is not None,'linux_pam_release':release,
            'complete':not any(g['blocking'] for g in gaps),'gaps':gaps[:100],'not_modelled':result['not_modelled'],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def pam_namespace_page_view(inventory):
    """pam_namespace_view for the Startup Files page: a contract refusal gives a fixed incomplete view
    instead of failing the whole page for the server."""
    try:return pam_namespace_view(inventory)
    except pam_namespace_init.Invalid:
        return {'config_outcome':None,'config_fatal':False,'session_stops_at':None,'commands':[],'reachable_commands':0,'directories':[],
                'invalid_lines':[],'sources':[],'model':None,'model_verified':False,'linux_pam_release':pam_namespace_release(inventory)[0],'complete':False,
                'gaps':[{'code':'evaluation_refused','blocking':True}],'not_modelled':list(pam_namespace_init.NOT_MODELLED),'origin':'not_assessed','authorizes_response':False,
                'contract_version':pam_namespace_init.CONTRACT_VERSION}


def pam_namespace_text_search(entry):
    return ' '.join(i['text'] for i in entry.get('pam_namespace',{}).get('lines',()))


def ifplugd_actions_view(inventory):
    """Evaluate app/ifplugd_actions for the default -r program, /etc/ifplugd/ifplugd.action, from the stored
    Startup Files metadata (#1377 increment 8): the run target's kind, mode and SHA-256 and the recorded
    /etc/ifplugd/action.d entries. Executability is any execute bit, as access(X_OK) is for root. Symlinks are not
    followed, and a listing is used only when no recorded gap can concern it. An empty action.d cannot be told
    from a missing one, so it stays unobserved. Per-interface choices are shown with the defaults file. This result
    covers the default run program with <interface> standing for each started interface. Never a safety verdict
    and never authorizes a response."""
    from . import ifplugd_actions
    run,root=ifplugd_actions.DEFAULT_RUN,ifplugd_actions.ACTION_D
    entries={e['path']:e for e in inventory['entries']}
    missing=set(inventory['missing_roots']);gaps=[]

    def covers(scope,path):return path==scope or path.startswith(scope.rstrip('/')+'/')

    def concerns(gap,path):
        if gap.startswith('Inventory:'):return True
        where=gap.partition(': ')[0]
        return covers(where,path) or covers(path,where)

    def in_scope(path):return any(covers(s,path) for s in inventory['scope'])

    def absent(path):return any(covers(m,path) for m in missing)

    def listed(path):
        # The agent records a gap as '<path>: <reason>' and stops listing at 50, so a directory listing is
        # complete only when no recorded gap can concern it and no gap went unrecorded.
        return in_scope(path) and not absent(path) and (inventory['state']=='collected' or (
            inventory['skipped']<=len(inventory['gaps']) and not any(concerns(g,path) for g in inventory['gaps'])))

    def target(path):
        entry=entries.get(path)
        if entry is None:
            if absent(path):return {'state':'absent'}
            if any(p.startswith(path+'/') for p in entries):return {'state':'present','kind':'directory'}
            # Absent and an empty directory both make the exec fail, so a complete listing settles it.
            if listed(posixpath.dirname(path)):return {'state':'absent'}
            gaps.append({'code':'file_not_recorded','path':path,'blocking':True});return {'state':'unknown'}
        if entry['kind']=='symlink':
            gaps.append({'code':'symlink_not_followed','path':path,'blocking':True});return {'state':'unknown'}
        return {'state':'present','kind':'regular','executable':bool(entry['mode']&0o111),'sha256':entry['sha256']}

    children={}
    for path in sorted(entries):
        if not path.startswith(root+'/'):continue
        name,_,rest=path[len(root)+1:].partition('/')
        if rest:children[name]={'name':name,'kind':'directory'}
        elif entries[path]['kind']=='symlink':
            children[name]={'name':name,'kind':'unknown'}
            gaps.append({'code':'symlink_not_followed','path':path,'blocking':True})
        else:children[name]={'name':name,'kind':'regular','executable':bool(entries[path]['mode']&0o111),'sha256':entries[path]['sha256']}
    if root in entries and entries[root]['kind']=='symlink':
        listing={'state':'unknown'};gaps.append({'code':'symlink_not_followed','path':root,'blocking':True})
    elif absent(root):listing={'state':'absent'}
    elif not listed(root):listing={'state':'unknown'};gaps.append({'code':'listing_unobserved','path':root,'blocking':True})
    elif not children:listing={'state':'unknown'};gaps.append({'code':'empty_or_absent','path':root,'blocking':True})
    else:listing={'state':'listed','entries':list(children.values())}
    try:
        result=ifplugd_actions.resolve({'interface':'<interface>','args':{'state':'known','value':''},
                                        'run_targets':{run:target(run)},'action_d':listing})
    except ifplugd_actions.Invalid:
        result=None;gaps.append({'code':'evaluation_refused','blocking':True})

    def bounded(value):
        if isinstance(value,str):return value[:300]
        if isinstance(value,list):return [bounded(v) for v in value[:128]]
        if isinstance(value,dict):return {k:bounded(v) for k,v in value.items()}
        return value
    events={}
    if result is not None:
        gaps+=[{**bounded(g),'blocking':True} for g in result['gaps']]
        events={event:bounded(item) for event,item in result['events'].items()}
    gaps.append({'code':'daemon_args_not_joined','detail':'ARGS can name another -r program, add an -x argument or set -I; '
                 'this evaluation covers the default run program only','blocking':False})
    daemon=result['daemon'] if result is not None else None
    return {'run':run,'run_state':daemon.get('run_state') if daemon else None,'events':events,
            'interface_placeholder':'<interface>','complete':not any(g['blocking'] for g in gaps),'gaps':gaps[:100],
            'unobserved':result['unobserved'] if result is not None else [],
            'origin':'not_assessed','authorizes_response':False,'contract_version':ifplugd_actions.CONTRACT_VERSION}


def dkms_state(entry):
    """Whether a file dkms sources from /etc/dkms was reported, refused (NUL or invalid UTF-8) or not reported (older agent)."""
    if 'dkms' in entry:return 'parsed' if entry['dkms']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.dkms_reads(entry['path']) else None


_DKMS_WITHHELD='!withheld-by-agent'


def dkms_text(report):
    """Rebuild text app/dkms_hooks.parse_assignments reads identically: each reported line at its own number.
    A withheld line becomes a line that is never a literal assignment, so its file stays not understood."""
    numbers=[i['line'] for i in report['lines']]+report['withheld']
    if not numbers:return ''
    lines=['']*max(numbers)
    for item in report['lines']:lines[item['line']-1]=item['text']
    for number in report['withheld']:lines[number-1]=_DKMS_WITHHELD
    return '\n'.join(lines)+'\n'


def _dkms_bounded(value):
    if isinstance(value,str):return value[:300]
    if isinstance(value,list):return [_dkms_bounded(v) for v in value[:64]]
    if isinstance(value,dict):return {k:_dkms_bounded(v) for k,v in value.items()}
    return value


_DKMS_HOOKS={name:(where,when) for name,where,when in dkms_hooks.HOOKS}
_DKMS_COMMANDS=('MAKE','MAKE_MATCH','CLEAN')


def _dkms_modules(inventory,entries,paths,observed,unparsed,listed,gaps,tree=dkms_hooks.DEFAULT_DKMS_TREE):
    """Evaluate each captured /usr/src/<module>-<version>/dkms.conf (#1524 increment 4) as the head of that module's
    sourced-as-root chain: dkms.conf, then its /etc/dkms overrides. A module is identified only when the file's own
    literal PACKAGE_NAME and PACKAGE_VERSION name its directory. Registration in the dkms tree and hook executable
    bits are not observed, so no hook is reported as running or skipped."""
    root,src=persistence.DKMS_DIR,persistence.DKMS_SOURCE_ROOT
    # A saved custom path that equals, contains or is inside /usr/src replaces the built-in listing (the agent
    # walks it instead), so module files it captured are evaluated, but only within that custom coverage.
    custom=[p for p in inventory['scope'] if p!=src and (p.startswith(src+'/') or src.startswith(p+'/'))]
    if src not in inventory['scope'] and not custom:
        gaps.append({'code':'module_dkms_conf_not_collected','detail':'this agent version does not capture module dkms.conf files, so which overrides a module sources and which hooks run are not resolved','blocking':True})
        return []
    if src not in inventory['scope']:
        gaps.append({'code':'module_scope_custom','paths':custom[:16],'blocking':True,
                     'detail':'a saved custom path inside /usr/src replaces the built-in listing, so only module dkms.conf files within it are observed'})
    missing=set(inventory['missing_roots'])
    if src in inventory['scope'] and src not in missing and inventory['state']!='collected' and (inventory['skipped']>len(inventory['gaps'])
            or any(g.startswith(('Inventory:',src+':',src+'/')) for g in inventory['gaps'])):
        gaps.append({'code':'source_listing_incomplete','path':src,'blocking':True})
    names=None
    if root in missing:names={}
    elif listed:names={p[len(root)+1:]:{} for p in entries if p.startswith(root+'/') and '/' not in p[len(root)+1:]}
    rows=[];wanted=[];local=dict(paths)
    if names is not None:
        local[root]={'state':'directory','entries':names}
        # The override observations already recorded their gaps in the override table.
        before=len(gaps)
        for child in names:
            if child.endswith('.conf'):local[f'{root}/{child}']=observed(f'{root}/{child}')
        del gaps[before:]
    for path in sorted(p for p in entries if persistence.dkms_module_conf(p)):
        directory=path[len(src)+1:-len('/dkms.conf')]
        obs=observed(path);row={'path':path,'directory':directory,'state':obs['state']}
        rows.append(row)
        if obs['state']!='file':continue
        if len(obs['text'].encode('utf-8','surrogateescape'))>dkms_hooks.MAX_BYTES:
            gaps.append({'code':'too_large','path':path,'limit':dkms_hooks.MAX_BYTES,'blocking':True});row['state']='unreadable';continue
        parsed=dkms_hooks.parse_assignments(obs['text'])
        identity={a['name']:dkms_hooks.echo_back(a['value']) for a in parsed['assignments']
                  if a['name'] in ('PACKAGE_NAME','PACKAGE_VERSION') and a['index']==0}
        name,version=(identity.get(k,{}).get('value') if identity.get(k,{}).get('state')=='known' else None
                      for k in ('PACKAGE_NAME','PACKAGE_VERSION'))
        # dkms looks overrides up by the -m/-v pair that names this directory; the file's literal PACKAGE_NAME and
        # PACKAGE_VERSION only decide where the name ends and the version starts.
        if not name or not version or f'{name}-{version}'!=directory:
            row['identity']='unresolved'
            gaps.append({'code':'module_identity_unresolved','path':path,'blocking':True,
                         'detail':'dkms.conf does not set literal PACKAGE_NAME and PACKAGE_VERSION that name its directory'})
            row.update(only_literal_assignments=parsed['understood'],unparsed_lines=unparsed(path,parsed['unparsed']))
            continue
        row.update(identity='resolved',module=name,version=version);local[path]=obs
        wanted.append((row,{'module':name,'version':version,'conf':path}))
    if wanted:
        modules=[m for _,m in wanted]
        result=dkms_hooks.assess(paths=local,modules=modules)
        executables=_dkms_hook_executables(result,entries)
        if executables:result=dkms_hooks.assess(paths=local,modules=modules,executables=executables)
        seen={(g['code'],g.get('path')) for g in gaps}
        for (row,_),item in zip(wanted,result['modules']):
            row.update(sourced_files=[{**f,'unparsed_lines':unparsed(f['path'],f['unparsed_lines'])} for f in item['sourced_files']],
                       hooks=item['hooks'],make=item['make'],
                       complete=all(f['only_literal_assignments'] for f in item['sourced_files']) and
                       not any(g['code'] in dkms_hooks.BLOCKING or g['code']=='kernel_override_unresolved' for g in item['gaps']))
            for g in item['gaps']:
                if (g['code'],g.get('path')) in seen:continue
                seen.add((g['code'],g.get('path')))
                gaps.append({**g,'blocking':g['code'] in dkms_hooks.BLOCKING or g['code']=='kernel_override_unresolved'})
    if rows:_dkms_registration(inventory,rows,tree,gaps)
    hooks=[h for r in rows for h in r.get('hooks',())]
    if any(h['state'] in ('runs','skipped_not_executable') for h in hooks):
        gaps.append({'code':'hook_bits_from_source_tree','blocking':False,
                     'detail':'hook executable bits are read from /usr/src/<module>-<version>, assuming the dkms tree source link points there (dkms add) and build is its cp -a copy; patches or make that later create or change a build hook are not observed'})
    if any(h['state']=='unknown' and h.get('reason')=='executable_bit_not_observed' for h in hooks):
        reported=any('hook_programs' in (entries[r['path']].get('dkms') or {}) for r in rows)
        gaps.append({'code':'hook_executable_bits_not_observed','blocking':True,
                     'detail':('dkms runs a hook program only when it is executable; some hook programs are not regular files directly in the source tree, are set by an /etc/dkms override, use a value the agent does not resolve, or sit under a non-default source_tree, so those hooks are not reported as running or skipped'
                               if reported else
                               'dkms runs a hook program only when it is executable; this agent version does not collect the bits, so no hook is reported as running or skipped')})
    return rows


def _dkms_registration(inventory,rows,tree,gaps):
    """Mark each captured module dkms.conf as added to the dkms tree or not (#1524 increment 6), from the agent's
    lstat/readlink listing of /var/lib/dkms. dkms 3.0.11 treats <module>/<version> as added when its source is a
    symlink or directory (is_module_added); add_module links source to $source_tree/<module>-<version>, so only a
    link naming exactly this /usr/src directory means dkms sources this file for that registration. Built means a
    <kernel>/<arch>/module directory exists (the .ko files are not checked); installed means the
    kernel-<kernel>-<arch> link is dkms_install's <version>/<kernel>/<arch>. Registrations whose source is
    anywhere else are listed as a blocking gap, because their dkms.conf is not observed."""
    report=inventory.get('dkms_tree')
    def unobserved(detail):
        gaps.append({'code':'module_registration_not_observed','blocking':True,'detail':detail})
        for row in rows:row['registration']={'state':'unknown'}
    if report is None:
        return unobserved('this agent version does not list the dkms tree, so which of these modules dkms has added, built or installed, and for which kernels, is not known; a module added from another source tree is not listed')
    if tree!=dkms_hooks.DEFAULT_DKMS_TREE:
        return unobserved(f'framework dkms_tree is {tree or "not resolved"}; agents list only {persistence.DKMS_TREE}, so registrations are not known')
    if report['state']=='unreadable':
        return unobserved(f'{persistence.DKMS_TREE} could not be listed safely (inaccessible, symlinked or changed during the listing)')
    # /usr/src left unwalked (#2268) or a whole-inventory gap means the tree listing may have been cut short.
    if src_unwalked(inventory):
        return unobserved('the inventory stopped before the dkms tree listing finished, so registrations are not known')
    if report['truncated'] or report['skipped']:
        gaps.append({'code':'dkms_tree_listing_incomplete','path':persistence.DKMS_TREE,'blocking':True,
                     'detail':f'the listing reached its limit of {persistence.DKMS_TREE_LIMIT} registrations or {persistence.DKMS_TREE_KERNELS} kernels each, or skipped {report["skipped"]} name(s) outside the reported patterns, so a registration may be missing'})
    by_conf={}
    outside=[]
    for item in report['modules']:
        if item['source'] not in ('link','directory'):continue
        target=(item['target'] or '').rstrip('/')
        conf=f'{target}/dkms.conf' if item['source']=='link' and item['target'] else None
        expected=f"{persistence.DKMS_SOURCE_ROOT}/{item['module']}-{item['version']}"
        if conf and target==expected:by_conf[conf]=item
        else:outside.append(item)
    for row in rows:
        if row.get('identity')!='resolved':row['registration']={'state':'unknown'};continue
        item=by_conf.pop(row['path'],None)
        if item is None:row['registration']={'state':'not_added'};continue
        row['registration']={'state':'added','kernels':[{'kernel':k['kernel'],'arch':k['arch'],
            'state':('installed' if k['installed'] else 'built') if k['built'] else 'not_built',
            'install_link':{True:'this_version',False:'not_this_version',None:'unresolved'}[k['installed']]} for k in item['kernels']]}
    # A link to a /usr/src directory whose dkms.conf was not captured is also unobserved.
    outside+=by_conf.values()
    if outside:
        outside.sort(key=lambda i:(i['module'],i['version']))
        gaps.append({'code':'modules_registered_outside_source_tree','blocking':True,
                     'modules':[{'module':i['module'],'version':i['version'],'source':i['source'],'target':i['target']} for i in outside[:16]],
                     'detail':'dkms has these modules added from a source that is not a captured /usr/src/<module>-<version>, so the dkms.conf it sources for them, and their hooks, are not observed'})
    if any(k['built'] for i in report['modules'] for k in i['kernels']):
        gaps.append({'code':'built_state_from_module_directory','blocking':False,
                     'detail':'built means the dkms tree holds <kernel>/<arch>/module; whether each declared module file is there, which dkms status also checks, is not observed'})


def src_unwalked(inventory):
    return persistence.DKMS_SOURCE_ROOT in (inventory.get('unwalked_roots') or ()) or any(
        g.startswith(('Inventory:',persistence.DKMS_TREE+':')) for g in inventory['gaps'])


def _dkms_hook_executables(result,entries):
    """Map each resolved hook program to the -x result the agent observed in /usr/src/<module>-<version> (#1524
    increment 5). dkms links $dkms_tree/<module>/<version>/source to $source_tree/<module>-<version> and copies it
    with cp -a to build, so a regular file's execute bits carry over. An absent source hook fails -x; an absent
    build hook stays unknown because patches or make can create it. Symlinks, directories and anything else stay
    unknown, and nothing is mapped unless source_tree is the default /usr/src."""
    if (result['framework'].get('source_tree') or '').rstrip('/')!=persistence.DKMS_SOURCE_ROOT:return {}
    executables={}
    for item in result['modules']:
        conf=f"{persistence.DKMS_SOURCE_ROOT}/{item['module']}-{item['version']}/dkms.conf"
        report=(entries.get(conf) or {}).get('dkms') or {}
        bits={b['path']:b for b in report.get('hook_programs') or ()}
        for hook in item['hooks']:
            if hook.get('reason')!='executable_bit_not_observed':continue
            # The value names a program inside the directory even when it starts with '/' (build//x).
            relative=hook['program'][len(hook['directory'])+1:].lstrip('/')
            # Only a value the dkms.conf itself sets was resolved by the agent; an override's value is not.
            if hook['source']['path']!=conf:continue
            seen=bits.get(relative)
            if seen is None:continue
            if seen['kind']=='regular':executables[hook['program']]=seen['executable']
            elif seen['kind']=='absent' and hook['directory_kind']=='source':executables[hook['program']]=False
    return executables


GDM_CONFDIRS={'/etc/gdm3':'debian','/etc/gdm':'rpm'}


def _gdm_file(entry,gaps):
    """One stored row as the stat() observation gdm_scripts takes. A symlink is recorded, not followed,
    so what stat() reports through it is unknown."""
    if entry['kind']=='regular':
        return {'state':'present','kind':'regular','executable':bool(entry['mode']&0o111),'sha256':entry['sha256']}
    gaps.append({'code':'symlink_not_followed','path':entry['path']})
    return {'state':'unknown'}


def gdm_display(inventory, confdir, entries):
    """Resolve reduced settings independently of script selection and file coverage."""
    from . import gdm_config
    def source(settings):
        if settings is None:
            return {'state':'unknown'}
        lines=[]
        for name, value in settings.items():
            group,key=name.split('/')
            lines.extend(['['+group+']',key+'='+value])
        return {'state':'present','text':'\n'.join(lines)}
    candidates=[confdir+'/custom.conf']
    if confdir=='/etc/gdm3':
        candidates.append(confdir+'/daemon.conf')
    present=[p for p in candidates if p in entries]
    custom=entries[present[0]].get('gdm_settings') if len(present)==1 else None
    if not present and inventory['state']=='collected':
        custom={}
    result=gdm_config.evaluate({'runtime_conf':source(inventory['gdm_host']['runtime']),
                                'custom_conf':source(custom)})
    return {'settings':result['settings'],'server':result['display_server'],
            'init':result['init']['runs'],'xdmcp':result['xdmcp_displays'],
            'phases':result['phases'],'complete':result['complete'],
            'ambiguous':len(present)>1,'gaps':result['gaps']}


def gdm_view(inventory,confdir):
    """Evaluate app/gdm_scripts over the stored metadata of one GDM configuration directory (#1405 increment 3).

    The agent records regular files (mode and SHA-256) and symlinks (target, not followed), but no
    directories. A phase directory is present when a row lies beneath it, and its listing is the set of
    names directly beneath it; a name with rows below it is a directory. An unreported path is absent only
    when the walk collected the whole scope with no gap; an empty directory looks the same and, like an
    absent path, never runs. Nothing is read, sourced or run. Never a safety verdict and never authorizes
    a response."""
    if confdir not in GDM_CONFDIRS or confdir not in inventory['scope']:return None
    prefix=confdir+'/';collected=inventory['state']=='collected';missing=confdir in inventory['missing_roots']
    entries={e['path']:e for e in inventory['entries'] if e['path'].startswith(prefix)}
    gaps=[] if collected else [{'code':'inventory_incomplete'}]
    paths={};listings={}
    for phase in gdm_scripts.PHASES:
        directory=prefix+phase;below=sorted(p for p in entries if p.startswith(directory+'/'))
        if directory in entries:paths[directory]=_gdm_file(entries[directory],gaps)
        elif below:
            paths[directory]={'state':'present','kind':'directory'}
            names=sorted({p[len(directory)+1:].split('/',1)[0] for p in below});listings[directory]=names
            for name in names:
                child=directory+'/'+name
                paths[child]=_gdm_file(entries[child],gaps) if child in entries else {'state':'present','kind':'directory'}
        elif collected or missing:paths[directory]={'state':'absent'}
    result=gdm_scripts.evaluate({'confdir':confdir,'paths':paths,'listings':listings})
    result['gaps']=gaps+result['gaps'];result['complete']=not result['gaps']
    if 'gdm_host' in inventory:
        result['display']=gdm_display(inventory,confdir,entries)
    result.update(family=GDM_CONFDIRS[confdir],directory_present=not missing,
                  origin='not_assessed',authorizes_response=False)
    return result


def dkms_view(inventory):
    """Evaluate app/dkms_hooks over the agents' reduced /etc/dkms files: the framework chain dkms sources as root
    (and the dkms_tree it sets), and each per-module override's hook, MAKE and CLEAN assignments, plus each captured
    module dkms.conf with its hook bits and dkms tree registration where newer agents report them. Never a safety verdict and never authorizes a response."""
    root,framework,dropins=persistence.DKMS_DIR,persistence.DKMS_FRAMEWORK,persistence.DKMS_FRAMEWORK_D
    entries={e['path']:e for e in inventory['entries']}
    missing=set(inventory['missing_roots']);gaps=[]
    # As for pam_namespace: a listing is complete only when no recorded gap can concern it and none went unrecorded.
    listed=root not in missing and (inventory['state']=='collected' or (inventory['skipped']<=len(inventory['gaps'])
           and not any(g.startswith(('Inventory:',root+':',root+'/')) for g in inventory['gaps'])))
    withheld={}

    def observed(path):
        entry=entries.get(path)
        if entry is None:
            if root in missing or listed:return {'state':'absent'}
            return None
        if entry['kind']=='symlink':
            gaps.append({'code':'symlink_not_followed','path':path,'blocking':True});return {'state':'unreadable'}
        state=dkms_state(entry)
        if state=='not_reported':
            gaps.append({'code':'not_reported_by_agent','path':path,'blocking':True});return {'state':'unreadable'}
        report=entry['dkms']
        if state=='unparsed':
            gaps.append({'code':report['error'],'path':path,'blocking':True});return {'state':'unreadable'}
        if report['truncated']:
            gaps.append({'code':'line_limit_reached','path':path,'limit':persistence.DKMS_LINES,'blocking':True});return {'state':'unreadable'}
        if report['withheld']:
            withheld[path]=set(report['withheld'])
            gaps.append({'code':'lines_withheld','path':path,'lines':report['withheld'][:64],'limit':persistence.DKMS_TEXT,'blocking':True})
        return {'state':'file','text':dkms_text(report)}

    def unparsed(path,items):
        return [{'line':u['line'],'withheld':True} if u['line'] in withheld.get(path,()) else {'line':u['line'],'text':u['text']} for u in items]

    paths={framework:observed(framework)}
    if root in missing:paths[dropins]={'state':'absent'}
    elif listed:
        children={}
        for path in sorted(entries):
            if not path.startswith(dropins+'/'):continue
            name,_,rest=path[len(dropins)+1:].partition('/')
            if not name.endswith('.conf') or name.startswith('.'):continue
            # A directory named *.conf matches dkms' glob; bash fails to source it.
            children[name]={'state':'other'} if rest else observed(path)
        paths[dropins]={'state':'directory','entries':children}
    result=dkms_hooks.assess(paths=paths)
    tree=result['framework']['dkms_tree']
    sourced=[{**f,'unparsed_lines':unparsed(f['path'],f['unparsed_lines'])} for f in result['framework']['sourced_files']]
    overrides=[];not_sourced=[]
    for path in sorted(entries):
        if not path.startswith(root+'/'):continue
        name,_,rest=path[len(root)+1:].partition('/')
        if rest or path==framework:continue
        if not name.endswith('.conf'):
            not_sourced.append({'path':path,'kind':entries[path]['kind']});continue
        obs=observed(path);item={'path':path,'name':name[:-len('.conf')],'state':obs['state']}
        if obs['state']=='file' and len(obs['text'].encode('utf-8','surrogateescape'))>dkms_hooks.MAX_BYTES:
            gaps.append({'code':'too_large','path':path,'limit':dkms_hooks.MAX_BYTES,'blocking':True});item['state']='unreadable'
        elif obs['state']=='file':
            parsed=dkms_hooks.parse_assignments(obs['text'])
            kept=[a for a in parsed['assignments'] if a['name'] in dkms_hooks.CONF_VARIABLES]
            last={(a['name'],a['index']):a['line'] for a in kept}
            assignments=[]
            for a in kept:
                if a['name'] not in _DKMS_HOOKS and a['name'] not in _DKMS_COMMANDS:continue
                value=dkms_hooks.echo_back(a['value'])
                # Shell code elsewhere in the file can change or unset any value before dkms keeps it.
                if not parsed['understood']:value={'state':'unknown','reason':'conf_not_understood','literal_value':a['value']}
                row={'name':a['name'],'index':a['index'],'line':a['line'],'effective':last[(a['name'],a['index'])]==a['line'],**value}
                if a['name'] in _DKMS_HOOKS:
                    where,when=_DKMS_HOOKS[a['name']];row.update(directory_kind=where,when=when,runs_as=dkms_hooks.RUNS_AS,shell=False)
                    if value['state']=='known' and value['value']:
                        first,*rest_argv=value['value'].split(' ')
                        row['program']=f'{tree or "<dkms_tree>"}/<module>/<version>/{where}/{first}';row['arguments']=rest_argv
                else:row.update(eval_as=dkms_hooks.RUNS_AS,shell=True)
                assignments.append(row)
            item.update(only_literal_assignments=parsed['understood'],unparsed_lines=unparsed(path,parsed['unparsed']),
                        kept_assignments=len(kept),assignments=assignments[:128])
        overrides.append(item)
    gaps+=[{**g,'blocking':g['code'] in dkms_hooks.BLOCKING} for g in result['gaps']]
    modules=_dkms_modules(inventory,entries,paths,observed,unparsed,listed,gaps,tree)
    gaps=[_dkms_bounded(g) for g in gaps]
    return {'framework':{'sourced_files':_dkms_bounded(sourced),'dkms_tree':tree,'dkms_tree_default':tree==dkms_hooks.DEFAULT_DKMS_TREE,
                         'sign_file':_dkms_bounded(result['framework']['sign_file'])},
            'overrides':_dkms_bounded(overrides[:128]),'override_count':len(overrides),'not_sourced':not_sourced[:64],
            'modules':_dkms_bounded(modules[:64]),'module_count':len(modules),
            'modules_collected':persistence.DKMS_SOURCE_ROOT in inventory['scope'] or bool(modules) or any(g['code']=='module_scope_custom' for g in gaps),
            'runs_as':dkms_hooks.RUNS_AS,'complete':not any(g['blocking'] for g in gaps),'gaps':gaps[:100],
            'unobserved':result['unobserved'],'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def dkms_text_search(entry):
    return ' '.join(i['text'] for i in entry.get('dkms',{}).get('lines',()))


def dovecot_text_search(entry):
    return ' '.join(i.get('pattern') or i.get('name') or i.get('value') or '' for i in entry.get('dovecot',{}).get('statements',()))


# strongSwan swanctl configuration files, the inventory roots their observations come from, and the
# strongswan.conf that decides whether charon loads the updown plugin (#1624).
SWANCTL_CONFIGS=(('/etc/swanctl/swanctl.conf','/etc/swanctl'),('/etc/strongswan/swanctl/swanctl.conf','/etc/strongswan'))
SWANCTL_CONFIG_PATHS=frozenset(path for path,_ in SWANCTL_CONFIGS)
SWANCTL_DIRS_ROOTS=frozenset(root for _,root in SWANCTL_CONFIGS)
STRONGSWAN_CONF={'/etc/swanctl/swanctl.conf':('/etc/strongswan.conf',('/etc/strongswan.conf','/etc/strongswan.d')),
                 '/etc/strongswan/swanctl/swanctl.conf':('/etc/strongswan/strongswan.conf',('/etc/strongswan',))}
_SWANCTL_ERROR_TEXT={'syntax':'=','unterminated_quote':'"','escape_sequence':'"\\q'}


def _swanctl_quote(value):
    return '"'+value.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n').replace('\r','\\r')+'"'


def swanctl_text(report):
    """Rebuild configuration text the contract reads identically: each statement on its own line number."""
    lines={}
    for item in report['statements']:
        op=item['op']
        if op=='include':text='include '+_swanctl_quote(item['pattern'])
        elif op=='close':text='}'
        elif op=='open':text=_swanctl_quote(item['name'])+' {'
        elif op=='set':text=_swanctl_quote(item['key'])+' = '+_swanctl_quote(item['value'] or '')
        else:text=_SWANCTL_ERROR_TEXT[item['code']]
        lines[item['line']]=lines[item['line']]+' '+text if item['line'] in lines else text
    return '\n'.join(lines.get(n,'') for n in range(1,max(lines,default=0)+1))+'\n'


_IPSEC_CONF_WORD=re.compile('[^ \t\r\n#="]+')


def _ipsec_conf_quote(value):
    # Inside starter quotes only a backslash and a double quote need escaping; a newline, tab or carriage
    # return stays literal here, and ipsec_conf_text escapes the newlines its line budget cannot absorb.
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def _ipsec_conf_join(segments):
    # starter joins words and strings with single spaces however they were separated, and only two bare
    # words need a space between them to stay apart.
    out='';bare=False
    for text in segments:
        word=not text.startswith('"')
        out+=(' ' if bare and word else '')+text;bare=word
    return out


def _ipsec_conf_value(value):
    """The shortest starter text whose words and strings, joined by single spaces, read back as value.
    Each space-separated part is a bare word or belongs to a quoted run of consecutive parts, so the
    original file's own tokens are always one candidate and the result is never longer than they were."""
    if not value:return ''
    parts=value.split(' ');inf=float('inf')
    # For parts[:i+1]: the cheapest cost ending with part i bare, or inside a quoted run, and how it got there.
    bare=[];quoted=[];bare_from=[];quoted_from=[]
    for i,part in enumerate(parts):
        escaped=len(part)+part.count('\\')+part.count('"')
        if i:
            after_bare,after_quote=bare[-1]+1,quoted[-1]
            bare.append(min(after_bare,after_quote)+len(part) if _IPSEC_CONF_WORD.fullmatch(part) else inf)
            bare_from.append(0 if after_bare<=after_quote else 1)
            previous=0 if bare[-2]<=quoted[-1] else 1
            opened,extended=min(bare[-2],quoted[-1])+2+escaped,quoted[-1]+1+escaped
            quoted.append(min(opened,extended));quoted_from.append('run' if extended<opened else previous)
        else:
            bare.append(len(part) if _IPSEC_CONF_WORD.fullmatch(part) else inf);bare_from.append(None)
            quoted.append(2+escaped);quoted_from.append(None)
    out=[];run=[];state=0 if bare[-1]<=quoted[-1] else 1
    for i in range(len(parts)-1,-1,-1):
        if state==0:out.append(parts[i]);state=bare_from[i];continue
        run.append(parts[i])
        if quoted_from[i]=='run':continue
        out.append(_ipsec_conf_quote(' '.join(reversed(run))));run=[];state=quoted_from[i]
    return _ipsec_conf_join(reversed(out))


def _ipsec_conf_arg(arg):
    return arg if _IPSEC_CONF_WORD.fullmatch(arg) else _ipsec_conf_quote(arg)


def ipsec_conf_text(report):
    """Rebuild legacy ipsec.conf text app/strongswan_ipsec_conf reads identically (#1624 increment 8):
    each statement starts on its original line, and a syntax error is reported at its original line.

    The text is never longer than the file the agent reduced unless a command was redacted: bare words
    stay bare, quotes and escapes are only added where the original needed them too, and a newline inside
    a value stays literal while the lines before the next statement can absorb it. A rebuilt text that
    still exceeds the contract's file-size limit, which only a redacted command or a report not reduced
    from a bounded file can cause, is returned as None so a caller reports a gap instead of an evaluation."""
    items=report['statements'];out=[];line=1
    for index,item in enumerate(items):
        out.append('\n'*(item['line']-line));line=item['line']
        op=item['op']
        if op=='set':text=' '+item['key']+'='+_ipsec_conf_value(item['value'])
        elif op=='error' and item['code']=='unterminated_quote':text='"'
        elif op=='error' and item['indented'] and item['at']>item['line']:
            # A quoted value spanning the same lines puts the stray '=' on the line starter reported.
            text=' x="'+'\n'*(item['at']-item['line'])+'"='
        elif op=='error':
            # An indented line without key= fails at its own line, as an unindented '=' does.
            text=' x' if item['indented'] else '='
        else:text=_ipsec_conf_join([op]+[_ipsec_conf_arg(a) for a in item['args']])
        # Newlines inside quotes advance starter's line count, so keep only as many literal as the
        # lines before the next statement allow and escape the rest.
        room=items[index+1]['line']-line-1 if index+1<len(items) else len(text)
        if text.count('\n')>room:
            pieces=text.split('\n')
            text='\n'.join(pieces[:room+1])+'\\n'.join(['']+pieces[room+1:])
        line+=text.count('\n')
        out.append(text)
    text=''.join(out)
    return None if len(text)>strongswan_ipsec_conf.MAX_TEXT else text


def strongswan_state(entry):
    """Whether swanctl statements were reported, refused or not reported (older agent) for this file."""
    if 'strongswan' in entry:return 'parsed' if entry['strongswan']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.swanctl_reads(entry['path']) else None


def ipsec_context(inventory):
    host = inventory.get('ipsec_host')
    if not host:
        return {}
    daemons = host['daemons']
    starter, pluto = 'starter' in daemons, 'pluto' in daemons
    implementation = 'mixed' if starter and pluto else 'starter' if starter else 'pluto' if pluto else 'unknown'
    return {'implementation':implementation, 'uid':host['uid'], 'limited':host['limited'],
            'addresses_observed':host['local'] is not None}


def strongswan_view(inventory,config_path):
    """Evaluate app/strongswan_updown over the reported statements. Unreported, unparsed, truncated,
    non-.conf and symlinked files stay unobserved; absent paths and include-directory listings are observed
    only when the stored inventory is a complete collection of their root. charon is assumed to run as root,
    as the packaged service does. Whether charon loads the updown plugin is evaluated from the reported
    strongswan.conf, or left not assessed for agents that do not report it. Never a safety verdict."""
    conf_path,conf_roots=STRONGSWAN_CONF[config_path]
    roots=tuple(dict.fromkeys((dict(SWANCTL_CONFIGS)[config_path],)+conf_roots))
    def root_of(path):return next((r for r in roots if path==r or path.startswith(r+'/')),None)
    entries={e['path']:e for e in inventory['entries'] if root_of(e['path'])}
    collected=inventory['state']=='collected'
    scope=set(inventory['scope']);missing=set(inventory['missing_roots'])
    # /etc/swanctl and /etc/strongswan predate this check: an earlier collection is complete unless the root is missing.
    def in_scope(root):return root in SWANCTL_DIRS_ROOTS or root in scope
    def complete(root):return collected and in_scope(root) and root not in missing
    def gone(root):return collected and in_scope(root) and root in missing
    files={};gaps=[]
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    def behind_link(path):return any(path==link or path.startswith(link+'/') for link in links)
    for path,entry in entries.items():
        state=strongswan_state(entry)
        if state=='parsed' and not entry['strongswan']['truncated']:files[path]=swanctl_text(entry['strongswan'])
        elif state=='parsed':gaps.append({'code':'statements_truncated','path':path,'blocking':True})
    def absent(path):
        root=root_of(path)
        if root is None:return False
        # A missing root does not exist, nor does anything under it.
        if gone(root):return True
        # A complete collection records every existing path under the root, so an unrecorded one does not exist.
        return complete(root) and path not in entries and not behind_link(path) and not any(p.startswith(path+'/') for p in entries)
    class Observed(dict):
        def __contains__(self,path):return dict.__contains__(self,path) or absent(path)
        def __getitem__(self,path):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            if absent(path):return None
            raise KeyError(path)
        # The contract tests strongswan.conf presence with get(): an absent path reads as None, an unobserved one as the default.
        def get(self,path,default=None):return self[path] if path in self else default
    directories={}
    for entry in entries.values():
        for item in entry.get('strongswan',{}).get('statements',()):
            if item['op']!='include' or not item['pattern']:continue
            pattern=item['pattern'] if item['pattern'].startswith('/') else posixpath.join(posixpath.dirname(entry['path']),item['pattern'])
            directory=posixpath.dirname(posixpath.normpath(pattern))
            root=root_of(directory)
            if root is None or behind_link(directory):continue
            if gone(root):directories[directory]=None;continue
            # Agents record files, not directories: a recorded path here is a file or symlink, never listed.
            if not complete(root) or directory in entries:continue
            directories[directory]=sorted({p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')})
    conf_entry=entries.get(conf_path)
    # An agent from before increment 5 does not report strongswan.conf: Debian-family scope lacks it, and the
    # RPM-family file is hashed without statements. The plugin question then stays not assessed.
    conf_reported=all(in_scope(r) for r in conf_roots) and not (conf_entry and strongswan_state(conf_entry)=='not_reported')
    host=ipsec_context(inventory)
    def evaluate():
        return strongswan_updown.evaluate(files=Observed(files),directories=directories,config_path=config_path,charon_uid=host.get('uid') or 0,
                                          strongswan_conf_path=conf_path if conf_reported else None)
    result=evaluate()
    # Agents redact load and load_modular values best-effort, so a redacted value is not the original text. A
    # decision reached from one is unreliable: that file becomes unobserved, leaving the plugin state unknown.
    redacted={(p,i['line']):i['key'] for p,e in entries.items() if p in files and persistence.strongswan_conf_reads(p)
              for i in e['strongswan']['statements'] if i['op']=='set' and i.get('redacted')}
    decision=result['updown_plugin']
    altered=sorted({(d['file'],d['line']) for d in (decision.get(k) for k in ('load_modular','plugin_load','load_list'))
                    if d and (d['file'],d['line']) in redacted}) if decision['state'] in ('loaded','not_loaded') else []
    if altered:
        for path,line in altered:
            files.pop(path,None)
            gaps.append({'code':'strongswan_conf_value_redacted','file':path,'line':line,'setting':redacted[(path,line)],'blocking':True,
                         'detail':'The agent redacted this value, so whether charon loads the updown plugin cannot be decided from it.'})
        result=evaluate()
    if host.get('uid') is None:gaps+=[{'code':'charon_uid_assumed','blocking':False,'detail':'charon is assumed to run as root, as the packaged strongswan service does; its account is not observed.'}]
    if not conf_reported:
        gaps.append({'code':'strongswan_conf_not_reported','blocking':False,'file':conf_path,
                     'detail':'This agent version does not report strongswan.conf, so whether charon loads the updown plugin is not assessed. Update the agent and collect a new integrity inspection.'})
    keep=('code','blocking','file','directory','line','pattern','limit','uid','setting')
    gaps+=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in keep if k in g} for g in result['gaps']]
    notes=[{k:(str(n[k])[:300] if isinstance(n[k],str) else n[k]) for k in ('code','file','connection','child','line','reason') if k in n} for n in result['notes']]
    plugin=result['updown_plugin']
    plugin={k:plugin[k] for k in ('state','reason','mode','config_path') if k in plugin}|{
        k:{f:result['updown_plugin'][k][f] for f in ('setting','value','file','line') if f in result['updown_plugin'][k]}
        for k in ('load_modular','plugin_load','load_list') if k in result['updown_plugin']}|(
        {'files':result['updown_plugin']['files'][:100]} if 'files' in result['updown_plugin'] else {})
    return {**({'host':host} if host else {}),'commands':[{k:r[k] for k in ('connection','child','command','argv','program','shell_metacharacters','uid','file','line','connection_discarded','runs','plugin_loaded')}
                        for r in result['commands'][:200]],
            'root_commands':[i for i in result['root_commands'] if i<200],'files':result['files'][:100],'config_path':config_path,
            'updown_plugin':plugin,
            'config_complete':result['complete'],'complete':False,'gaps':gaps[:100],'notes':notes[:100],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


# Legacy ipsec.conf (#1624 increment 9): each configuration file and the inventory roots its includes are observed from.
IPSEC_CONF_ROOTS={'/etc/ipsec.conf':('/etc/ipsec.conf','/etc/ipsec.d'),'/etc/strongswan/ipsec.conf':('/etc/strongswan',)}
# The strongswan.conf the starter-launched charon reads for each (#1624 increment 10): the same file as swanctl's daemon.
IPSEC_CONF_STRONGSWAN_CONF={'/etc/ipsec.conf':STRONGSWAN_CONF['/etc/swanctl/swanctl.conf'],
                            '/etc/strongswan/ipsec.conf':STRONGSWAN_CONF['/etc/strongswan/swanctl/swanctl.conf']}


def strongswan_conf_plugin(inventory,conf_path,conf_roots,daemon):
    """Whether ``daemon`` loads the updown plugin, from the reported strongswan.conf and its includes (#1624 increment 10).

    Observation follows strongswan_view: unreported, unparsed, truncated and symlinked files stay unobserved; absent
    paths and include listings are observed only from a complete collection of their root; a deciding value the agent
    redacted makes its file unobserved. Agents that do not report strongswan.conf leave the question not assessed."""
    def root_of(path):return next((r for r in conf_roots if path==r or path.startswith(r+'/')),None)
    entries={e['path']:e for e in inventory['entries'] if root_of(e['path'])}
    collected=inventory['state']=='collected'
    scope=set(inventory['scope']);missing=set(inventory['missing_roots'])
    def in_scope(root):return root in SWANCTL_DIRS_ROOTS or root in scope
    def complete(root):return collected and in_scope(root) and root not in missing
    def gone(root):return collected and in_scope(root) and root in missing
    conf_entry=entries.get(conf_path)
    if not all(in_scope(r) for r in conf_roots) or (conf_entry and strongswan_state(conf_entry)=='not_reported'):
        return {'updown_plugin':{'state':'not_assessed'},'notes':[],
                'gaps':[{'code':'strongswan_conf_not_reported','blocking':False,'file':conf_path,
                         'detail':'This agent version does not report strongswan.conf, so whether charon loads the updown plugin is not assessed. Update the agent and collect a new integrity inspection.'}]}
    files={};gaps=[]
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    def behind_link(path):return any(path==link or path.startswith(link+'/') for link in links)
    for path,entry in entries.items():
        if strongswan_state(entry)!='parsed' or behind_link(path):continue
        if entry['strongswan']['truncated']:gaps.append({'code':'statements_truncated','file':path,'blocking':True});continue
        files[path]=swanctl_text(entry['strongswan'])
    def absent(path):
        root=root_of(path)
        if root is None:return False
        if gone(root):return True
        return complete(root) and path not in entries and not behind_link(path) and not any(p.startswith(path+'/') for p in entries)
    class Observed(dict):
        def __contains__(self,path):return dict.__contains__(self,path) or absent(path)
        def __getitem__(self,path):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            if absent(path):return None
            raise KeyError(path)
        def get(self,path,default=None):return self[path] if path in self else default
    directories={}
    for entry in entries.values():
        for item in entry.get('strongswan',{}).get('statements',()):
            if item['op']!='include' or not item['pattern']:continue
            pattern=item['pattern'] if item['pattern'].startswith('/') else posixpath.join(posixpath.dirname(entry['path']),item['pattern'])
            directory=posixpath.dirname(posixpath.normpath(pattern))
            root=root_of(directory)
            if root is None or behind_link(directory):continue
            if gone(root):directories[directory]=None;continue
            if not complete(root) or directory in entries:continue
            directories[directory]=sorted({p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')})
    def decide():
        return strongswan_updown.updown_plugin_decision(files=Observed(files),directories=directories,strongswan_conf_path=conf_path,daemon=daemon)
    result=decide()
    redacted={(p,i['line']):i['key'] for p,e in entries.items() if p in files and persistence.strongswan_conf_reads(p)
              for i in e['strongswan']['statements'] if i['op']=='set' and i.get('redacted')}
    decision=result['updown_plugin']
    altered=sorted({(d['file'],d['line']) for d in (decision.get(k) for k in ('load_modular','plugin_load','load_list'))
                    if d and (d['file'],d['line']) in redacted}) if decision['state'] in ('loaded','not_loaded') else []
    if altered:
        for path,line in altered:
            files.pop(path,None)
            gaps.append({'code':'strongswan_conf_value_redacted','file':path,'line':line,'setting':redacted[(path,line)],'blocking':True,
                         'detail':'The agent redacted this value, so whether charon loads the updown plugin cannot be decided from it.'})
        result=decide()
    plugin=result['updown_plugin']
    plugin={k:plugin[k] for k in ('state','reason','mode','config_path') if k in plugin}|{
        k:{f:plugin[k][f] for f in ('setting','value','file','line') if f in plugin[k]}
        for k in ('load_modular','plugin_load','load_list') if k in plugin}|({'files':plugin['files'][:100]} if 'files' in plugin else {})
    keep=('code','blocking','file','directory','line','pattern','limit','setting')
    gaps+=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in keep if k in g} for g in result['gaps']]
    notes=[{k:(str(n[k])[:300] if isinstance(n[k],str) else n[k]) for k in ('code','file','line','reason') if k in n} for n in result['notes']]
    return {'updown_plugin':plugin,'gaps':gaps,'notes':notes}
IPSEC_CONF_LIMIT=200


def ipsec_conf_state(entry):
    """Whether legacy ipsec.conf statements were reported, refused or not reported (older agent) for this file."""
    if 'ipsec_conf' in entry:return 'parsed' if entry['ipsec_conf']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.ipsec_conf_reads(entry['path']) else None


def ipsec_conf_view(inventory,config_path):
    """Evaluate app/strongswan_ipsec_conf over the reduced legacy ipsec.conf statements (#1624 increment 9).

    Text is rebuilt with ipsec_conf_text. Unreported, unparsed, truncated, symlinked and over-limit rebuilt files
    stay unobserved, so an evaluation that reaches them has a blocking gap; absent paths and include-directory
    listings are observed only from a complete collection of their root. Whether the starter-launched charon loads
    the updown plugin is decided from the reported strongswan.conf under the charon namespace (increment 10); a
    plugin it does not load runs no command. Which daemon reads /etc/ipsec.conf (strongSwan starter or Libreswan),
    charon's account and the host's local addresses are not observed. Nothing is read from or run on the host. Never a safety verdict."""
    roots=IPSEC_CONF_ROOTS[config_path]
    def root_of(path):return next((r for r in roots if path==r or path.startswith(r+'/')),None)
    entries={e['path']:e for e in inventory['entries'] if root_of(e['path'])}
    collected=inventory['state']=='collected'
    scope=set(inventory['scope']);missing=set(inventory['missing_roots'])
    def complete(root):return collected and root in scope and root not in missing
    def gone(root):return collected and root in scope and root in missing
    files={};gaps=[]
    links=[p for p,e in entries.items() if e['kind']=='symlink']
    def behind_link(path):return any(path==link or path.startswith(link+'/') for link in links)
    for path,entry in entries.items():
        # A row at or below a recorded symlink contradicts that link, so its rebuilt text stays unobserved.
        if ipsec_conf_state(entry)!='parsed' or behind_link(path):continue
        if entry['ipsec_conf']['truncated']:
            gaps.append({'code':'statements_truncated','file':path,'blocking':True});continue
        text=ipsec_conf_text(entry['ipsec_conf'])
        if text is None:
            gaps.append({'code':'rebuilt_text_too_large','file':path,'blocking':True,
                         'detail':'The text rebuilt from the reported statements is over the 1 MiB contract limit, so this file is not evaluated.'})
            continue
        files[path]=text
    def absent(path):
        root=root_of(path)
        if root is None:return False
        if gone(root):return True
        return complete(root) and path not in entries and not behind_link(path) and not any(p.startswith(path+'/') for p in entries)
    class Observed(dict):
        def __contains__(self,path):return dict.__contains__(self,path) or absent(path)
        def __getitem__(self,path):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            if absent(path):return None
            raise KeyError(path)
        def get(self,path,default=None):return self[path] if path in self else default
    directories={}
    for entry in entries.values():
        for item in entry.get('ipsec_conf',{}).get('statements',()):
            if item['op']!='include':continue
            pattern=item['args'][0]
            pattern=pattern if pattern.startswith('/') else posixpath.join(posixpath.dirname(entry['path']),pattern)
            directory=posixpath.dirname(posixpath.normpath(pattern))
            root=root_of(directory)
            if root is None or behind_link(directory):continue
            if gone(root):directories[directory]=None;continue
            # Agents record files, not directories: a recorded path here is a file or symlink, never listed.
            if not complete(root) or directory in entries:continue
            directories[directory]=sorted({p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')})
    host=ipsec_context(inventory)
    result=strongswan_ipsec_conf.evaluate(files=Observed(files),directories=directories,config_path=config_path,
                                          charon_uid=host.get('uid') or 0,
                                          local_addresses=inventory.get('ipsec_host',{}).get('local'))
    # starter launches the charon daemon, which reads only the charon namespace of strongswan.conf (#1624 increment 10).
    conf=strongswan_conf_plugin(inventory,*IPSEC_CONF_STRONGSWAN_CONF[config_path],'charon')
    plugin=conf['updown_plugin'];loaded={'loaded':True,'not_loaded':False}.get(plugin['state'])
    if host.get('implementation') in ('pluto','mixed'):
        gaps.append({'code':'ipsec_implementation_conflict','blocking':True,
                     'detail':'Pluto was observed. These strongSwan rules cannot establish what Libreswan loads.'})
    elif config_path=='/etc/ipsec.conf' and (host.get('implementation')!='starter' or host.get('limited')):
        gaps.append({'code':'ipsec_implementation_not_observed','blocking':True,
                     'detail':'Libreswan reads /etc/ipsec.conf too. Which IPsec implementation, if any, reads this file is not observed; these rows apply only when strongSwan starter does.'})
    if host.get('uid') is None:gaps+=[{'code':'charon_uid_assumed','blocking':False,'detail':'charon is assumed to run as root, as the packaged strongswan service does; its account is not observed.'}]
    if not host.get('addresses_observed'):gaps+=[{'code':'local_addresses_not_observed','blocking':False,'detail':'Updated agents report only local matches for configured literal addresses. Missing observations leave specific addresses unresolved.'}]
    keep=('code','blocking','file','directory','line','pattern','limit','uid','connection','reason','value','depth','section')
    gaps+=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in keep if k in g} for g in result['gaps']]
    gaps+=conf['gaps']
    # The contract leaves the plugin question to its caller; drop its not-assessed note once this view assesses it.
    notes=[{k:(str(n[k])[:300] if isinstance(n[k],str) else n[k]) for k in ('code','file','connection','line','reason','setting','value','pattern') if k in n}
           for n in result['notes'] if not (n['code']=='updown_plugin_load_not_assessed' and plugin['state']!='not_assessed')]
    notes+=conf['notes']
    if plugin['state']=='not_loaded':notes.append({'code':'updown_plugin_not_loaded','reason':plugin['reason']})
    rejected=result['config_rejected']
    # A plugin charon does not load runs no command; an undecided plugin leaves the contract's answer standing.
    commands=[{k:r[k] for k in ('connection','auto','side','side_reason','command','argv','program','shell_metacharacters','source','uid','file','line','connection_ignored','ignored_reason')}|
              {'runs':r['runs'] and loaded is not False and host.get('implementation')!='pluto','plugin_loaded':loaded}|
              # Both ends' commands, so an unresolved local end still shows what charon would run for each.
              {'ends':{s:{k:r['ends'][s][k] for k in ('command','source','file','line','firewall','conflict')} for s in ('left','right')}}
              for r in result['commands']]
    return {**({'host':host} if host else {}),'commands':commands[:IPSEC_CONF_LIMIT],'updown_plugin':plugin,
            'root_commands':[i for i,c in enumerate(commands) if c['runs'] and c['uid']==0 and i<IPSEC_CONF_LIMIT],'omitted_commands':max(0,len(result['commands'])-IPSEC_CONF_LIMIT),
            'files':result['files'][:100],'config_path':config_path,
            'config_rejected':{k:(str(v)[:300] if isinstance(v,str) else v) for k,v in rejected.items() if k in ('code','file','line','connection','section')} if rejected else None,
            'config_complete':result['complete'] and not any(g['blocking'] for g in conf['gaps']),'complete':False,'gaps':gaps[:100],'notes':notes[:100],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version']}


def ipsec_conf_text_search(entry):
    return ' '.join(' '.join(i.get('args') or ())+' '+(i.get('value') or '') for i in entry.get('ipsec_conf',{}).get('statements',()))


def strongswan_text_search(entry):
    return ' '.join(i.get('pattern') or i.get('name') or i.get('value') or '' for i in entry.get('strongswan',{}).get('statements',()))


# runit service directories (#1628): the scan directory Debian's runit.service starts runsvdir with, and the roots whose
# metadata the view may read. Symlinks are resolved only through recorded inventory entries, never on the host.
RUNIT_SCAN_DIR='/etc/service'
RUNIT_ROOTS=persistence.RUNIT_DIRECTORY_ROOTS
RUNIT_MAX_HOPS=32
# Display limits: the view lists at most this many services, programs per service and gaps, and reports what it omits.
RUNIT_MAX_SERVICES=200
def cloud_init_view(inventory, packages=None):
    """Evaluate app/cloud_init_scripts over the agent's metadata-only listing (#1271 increment 3).

    The listing is validated by app/persistence.validate_cloud_init_scripts. Nothing is read from the host, a
    directory the agent did not reach stays unobserved, and the result is never a safety verdict."""
    result=cloud_init_scripts.assess(inventory['cloud_init_scripts'])
    if 'cloud_init_host' in inventory:
        result['host']={k:v for k,v in inventory['cloud_init_host'].items() if k!='rpm'}
        result['not_observed'] = [n for n in result['not_observed'] if not n.startswith(('Whether cloud-init is installed','Semaphore state'))]
        result['not_observed'].append('Actual service enablement, final stage execution and whether a specific script succeeded.')
    if packages:
        for script in result['scripts']:
            if script['type']=='file' and script['path'] in packages:
                script['package_origin']=packages[script['path']]
    return result


RUNIT_MAX_PROGRAMS=64
RUNIT_MAX_GAPS=100
# Boot enablement (#1628): the packaged unit that starts runsvdir, and the local systemd directory whose recorded links
# and fragments say whether it is enabled, masked or overridden. Only /etc/systemd/system is read, from metadata.
RUNIT_UNIT='runit.service'
RUNIT_UNIT_DIR='/etc/systemd/system'
RUNIT_UNIT_LINK=re.compile(r'/etc/systemd/system/([^/]+\.(?:wants|requires|upholds))/runit\.service')
RUNIT_UNIT_DROPIN=re.compile(r'/etc/systemd/system/runit\.service\.d/[^/]+\.conf')
RUNIT_MAX_BOOT_PATHS=16
RUNIT_BOOT_NOT_EVALUATED=('Individual links and masks under /run/systemd/system, /usr/lib/systemd/system and /lib/systemd/system, '
                          'presets, the default target, past unit starts, and the kernel command line for PID 1 are not evaluated. '
                          'A link is evidence of configuration, not that runsvdir runs.')


def runit_boot(inventory):
    """Recorded boot-enablement evidence for runit.service under /etc/systemd/system. Never a claim that runsvdir runs.

    state: 'masked' (runit.service links to /dev/null), 'linked' (a .wants/.requires/.upholds entry names it),
    'no_link_observed' (the directory was walked completely, or reported missing, with neither), or 'not_observed'."""
    entries=[e for e in inventory['entries'] if within(e['path'],(RUNIT_UNIT_DIR,))]
    fragment=next((e for e in entries if e['path']==RUNIT_UNIT_DIR+'/'+RUNIT_UNIT),None)
    links=sorted(({'path':e['path'],'directory':m.group(1),'kind':e['kind'],**({'target':e['target'][:300]} if e['kind']=='symlink' else {})}
                  for e in entries if (m:=RUNIT_UNIT_LINK.fullmatch(e['path']))),key=lambda r:r['path'])
    dropins=sorted(e['path'] for e in entries if RUNIT_UNIT_DROPIN.fullmatch(e['path']))
    walked=RUNIT_UNIT_DIR in inventory['scope']
    complete=walked and (inventory['state']=='collected' or RUNIT_UNIT_DIR in inventory['missing_roots'])
    masked=fragment is not None and fragment['kind']=='symlink' and fragment.get('target')=='/dev/null'
    if masked:state='masked'
    elif links:state='linked'
    elif complete:state='no_link_observed'
    else:state='not_observed'
    if fragment is None:local=None
    elif masked:local='mask'
    elif fragment['kind']=='symlink':local='link'
    else:local='fragment'
    return {'unit':RUNIT_UNIT,'directory':RUNIT_UNIT_DIR,'state':state,'directory_observed':walked,'complete':complete,
            'links':links[:RUNIT_MAX_BOOT_PATHS],'links_omitted':max(0,len(links)-RUNIT_MAX_BOOT_PATHS),
            'local_unit':local,**({'local_target':fragment['target'][:300]} if local=='link' else {}),
            'dropins':dropins[:RUNIT_MAX_BOOT_PATHS],'dropins_omitted':max(0,len(dropins)-RUNIT_MAX_BOOT_PATHS),
            'manager':inventory.get('runit_unit'),'runtime':inventory.get('runit_runtime',{}),'not_evaluated':RUNIT_BOOT_NOT_EVALUATED,'authorizes_response':False}


def runit_origins(inventory, entries):
    data = inventory.get('runit_dpkg')
    if not data or data.get('error'):
        return {}
    files = [dict(item, sha256=entries[item['path']]['sha256']) for item in data['files']]
    result = dpkg_provenance.evaluate(
        files, data['search'], data['packages'], schema='mrpatchy.runit_provenance.v1',
        contract_version=1, max_files=128, accepts_path=persistence.RUNIT_PROGRAM.fullmatch,
        label='runit program', role_key='program', describe=lambda path: path.split('/', 4)[-1])
    return {r['path']: {k: r.get(k) for k in ('path', 'owner', 'provenance', 'basis', 'verification')}
            for r in result['records']}


def runit_view(inventory, *, review_paths=None):
    """Evaluate app/runit_services over the metadata already reported for /etc/service, /etc/runit and /etc/sv.

    Nothing is read from the host. A symlink is followed only through recorded entries inside RUNIT_ROOTS; a
    target outside them, an unrecorded or looping target, and absence in an incomplete collection stay
    unobserved, so they produce blocking contract gaps. New reports explicitly record directories and modes.
    Older reports infer directories from descendants and disclose that empty directories may be missing.
    Mount flags belong to the resolved file. Process evidence is optional. Never a safety verdict."""
    entries={e['path']:e for e in inventory['entries'] if within(e['path'],RUNIT_ROOTS)}
    directory_report = inventory.get('runit_directories')
    directories = {row['path']: row['mode'] for row in directory_report['entries']} if directory_report else {}
    directories_truncated = bool(directory_report and directory_report['truncated'])
    # Roots this agent walked; a root it reported missing is observed absent. A root outside the reported scope
    # (an older agent) is not observed at all.
    walked=[root for root in RUNIT_ROOTS if root in inventory['scope'] and root not in inventory['missing_roots']]
    gone=[root for root in RUNIT_ROOTS if root in inventory['scope'] and root in inventory['missing_roots']]
    collected=inventory['state']=='collected'
    ancestors={'/','/etc'}
    children={}
    for path in entries.keys() | directories.keys():
        parent,name=posixpath.split(path)
        while within(parent,RUNIT_ROOTS):
            children.setdefault(parent,set()).add(name)
            parent,name=posixpath.split(parent)
    def resolve(path):
        """The path with recorded symlinks substituted, or None when it leaves the roots, loops or ends in an empty target."""
        parts=[p for p in path.split('/') if p];current='/';hops=0
        while parts:
            part=parts.pop(0)
            if part=='.':continue
            current=posixpath.dirname(current) if part=='..' else posixpath.join(current,part)
            if current not in ancestors and not within(current,RUNIT_ROOTS):return None
            entry=entries.get(current)
            if entry is None or entry['kind']!='symlink':continue
            hops+=1
            if hops>RUNIT_MAX_HOPS or not entry.get('target'):return None
            parts=[p for p in entry['target'].split('/') if p]+parts
            current='/' if entry['target'].startswith('/') else posixpath.dirname(current)
        return current
    def kind(path):
        """'file' with its mode, 'directory', 'absent', or None when a stat that follows links is not observed."""
        real=resolve(path)
        if real is None or real in ancestors:return None
        if within(real,gone):return ('absent',None)
        entry=entries.get(real)
        if entry is not None:return ('file',entry['mode']) if entry['kind']=='regular' else None
        if real in directories:return ('directory',directories[real])
        if real in children:return ('directory',None)
        # After a bounded directory report, a path outside the retained records may still be a directory.
        return ('absent',None) if collected and not directories_truncated and within(real,walked) else None
    def meta(path, *, control=False):
        found=kind(path)
        if found is None:return None
        item={'type':found[0],'mode':found[1] if control else (found[1] or 0)}
        if found[0]=='file':
            item['noexec']=entries[resolve(path)].get('runit_noexec')
        return item
    def listing(path):
        found=kind(path)
        if found is None:return None
        state={'absent':'absent','file':'not_directory','directory':'listed'}[found[0]]
        return {'state':state,'entries':sorted(children.get(resolve(path),())) if state=='listed' else []}
    def control_entry(path,name):
        return {'name':name,**(meta(path,control=True) or {})}
    uid = inventory.get('runit_runtime', {}).get('service_uid')
    supervisor = None if uid is None else {'state': 'running', 'uid': uid, 'directory': RUNIT_SCAN_DIR}
    gaps=[] if supervisor else [{'code':'supervisor_not_observed','blocking':True,'detail':'Whether runsvdir runs, which directory it scans and as which account are not observed. /etc/service is the directory the packaged runit.service scans.'}]
    if directory_report is None:
        gaps.append({'code':'empty_directories_not_recorded','blocking':True,'detail':'This agent did not record directories. An empty down, log or control directory may appear absent.'})
    elif directories_truncated:
        gaps.append({'code':'runit_directories_truncated','blocking':True,'detail':'The directory metadata limit was reached. A directory without a record may still exist.'})
    if not collected:
        gaps.append({'code':'collection_incomplete','blocking':True,'detail':'The stored collection is incomplete, so a path that was not recorded may still exist.'})
    scan=listing(RUNIT_SCAN_DIR);scan_real=resolve(RUNIT_SCAN_DIR)
    scan_dir=None
    control_states={}
    if scan is not None:
        scan_dir={'path':RUNIT_SCAN_DIR,'state':scan['state'],'truncated':False,'entries':[]}
        for name in scan['entries']:
            base=RUNIT_SCAN_DIR+'/'+name
            found=kind(base);item={'name':name}
            own=entries.get(scan_real+'/'+name)
            if own is not None and own['kind']=='symlink':
                item['type']='symlink'
                if found is not None:item['target']=None if found[0]=='absent' else {'type':found[0]}
            elif found is not None:item['type']=found[0]
            if found is not None and found[0]=='directory':
                log=listing(base+'/log');control=listing(base+'/control')
                if directory_report is not None and control is not None:
                    control_states[name] = control['state']
                item['service']={'state':'listed','files':{k:meta(base+'/'+k) for k in ('run','finish','down','log')},
                                 'log':{'state':'listed','files':{k:meta(base+'/log/'+k) for k in ('run','down')}} if log is not None and log['state']=='listed' else None,
                                 'control':None if control is None else {'state':control['state'],'entries':[control_entry(base+'/control/'+c,c) for c in control['entries']]}}
            scan_dir['entries'].append(item)
    else:
        gaps.append({'code':'scan_directory_not_observed','blocking':True,'path':RUNIT_SCAN_DIR,'detail':'/etc/service, or the directory its symlinks lead to, is not observed in this inventory.'})
    result=runit_services.assess(scan_dir, supervisor=supervisor)
    if any(g['code']=='mount_flags_unobserved' for g in result['gaps']):
        gaps.append({'code':'mount_flags_unobserved','blocking':False,
                     'detail':'At least one executable lacks mount evidence. A noexec mount could block it.'})
    gaps+=[{**{k:str(g[k])[:300] for k in ('code','path','detail') if k in g},'blocking':g['code'] in runit_services.BLOCKING}
           for g in result['gaps'] if g['code'] not in ('supervisor_not_observed','mount_flags_unobserved','directory_not_observed')]
    origins = runit_origins(inventory, entries)
    def program(p):
        real = resolve(p['path']) if origins or review_paths is not None else None
        if review_paths is not None and real in entries and entries[real]['kind'] == 'regular':
            review_paths[p['path']] = real
        origin = origins.get(real)
        return {**({'package_origin': origin} if origin else {}), **{k:(list(p[k]) if k=='argv' else p[k]) for k in ('role','path','letter','argv','cwd','event','outcome','reason','automatic') if k in p}}
    services=[{**{k:s[k] for k in ('name','path','outcome','reason','wanted_down','has_log','log_wanted_down') if k in s},
               **({'control_state':control_states[s['name']]} if s['name'] in control_states else {}),
               'programs':[program(p) for p in s['programs'][:RUNIT_MAX_PROGRAMS]],
               'programs_omitted':max(0,len(s['programs'])-RUNIT_MAX_PROGRAMS)} for s in result['services'][:RUNIT_MAX_SERVICES]]
    # Every count covers the whole evaluation, so a total never exceeds what the listed rows can explain silently.
    services_omitted=max(0,len(result['services'])-RUNIT_MAX_SERVICES)
    programs_omitted=sum(len(s['programs']) for s in result['services'])-sum(len(s['programs']) for s in services)
    runs_listed=sum(p['outcome']=='runs' for s in services for p in s['programs'])
    runs=sum(p['outcome']=='runs' for s in result['services'] for p in s['programs'])
    if services_omitted or programs_omitted:
        gaps.append({'code':'display_truncated','blocking':False,
                     'detail':f'This view lists at most {RUNIT_MAX_SERVICES} services and {RUNIT_MAX_PROGRAMS} programs per service; '
                              f'{services_omitted} services and {programs_omitted} programs ({runs-runs_listed} runnable) were evaluated but are not listed.'})
    gaps_omitted=max(0,len(gaps)-RUNIT_MAX_GAPS)
    return {'directory':RUNIT_SCAN_DIR,'resolved_directory':scan_real,'services':services,
            'service_count':len(result['services']),'services_omitted':services_omitted,'programs_omitted':programs_omitted,
            'runs':runs,'runs_listed':runs_listed,
            'limits':{'services':RUNIT_MAX_SERVICES,'programs_per_service':RUNIT_MAX_PROGRAMS,'gaps':RUNIT_MAX_GAPS},
            'complete':False,'gaps':gaps[:RUNIT_MAX_GAPS],'gaps_omitted':gaps_omitted,'origin':'not_assessed','authorizes_response':False,
            'boot':runit_boot(inventory),'contract_version':result['contract_version']}


# D-Bus system-bus activation (#1874 increment 4): one evaluation of the reduced service keys agents report.
DBUS_ROOTS=dbus_system_activation.DEFAULT_SERVICE_DIRS
DBUS_MECHANISMS=('dbus_system_local','dbus_system','dbus_system_lib')
# Display limits: the view lists at most this many services, skipped files and gaps, and reports what it omits.
DBUS_MAX_SERVICES=200
DBUS_MAX_SKIPPED=100
DBUS_MAX_GAPS=100
_DBUS_SERVICE_KEYS=('name','route','runs','reason','unit','run_as','argv','exec','helper_argv','helper_file','helper_name',
                    'detail','account_resolution','executable_absolute','differs_from_daemon_entry')
_DBUS_GAP_TEXT={'unobserved_directory':'This agent did not report a complete readdir() order for this directory, so the files dbus-daemon loads from it are not known.',
                'unobserved_file':'This file is a symlink, was truncated by the agent or was not reduced, so its keys are not known.',
                'input_limit':'More service files than the contract evaluates.',
                'exec_redacted':'The Exec line was redacted by the agent, so the argv shown is not exact.'}


def dbus_text_search(entry):
    keys=(entry.get('dbus_service') or {}).get('keys') or {}
    return ' '.join(str(keys.get(k) or '') for k in ('Name','Exec','User','SystemdService'))


def dbus_system_view(inventory):
    """Evaluate app/dbus_system_activation over the reduced service keys and readdir order agents report.

    Nothing is read from the host. The packaged default <servicedir> list and --systemd-activation are assumed and
    disclosed as blocking gaps, because system.conf, system.d and the dbus-daemon command line are not observed.
    Never a safety verdict and never authorizes a response."""
    inputs=dbus_system_activation.inputs_from_inventory(inventory)
    result=dbus_system_activation.assess(**inputs)
    gaps=[{'code':'service_dirs_not_observed','blocking':True,
           'detail':'The <servicedir> entries in /etc/dbus-1/system.conf, /usr/share/dbus-1/system.conf and system.d are not observed; the packaged default directories are assumed.'},
          {'code':'daemon_not_observed','blocking':True,
           'detail':'Whether dbus-daemon --system runs, and with --systemd-activation as the packaged unit starts it, is not observed. Without it, SystemdService= hand-offs would run through the launch helper instead.'}]
    if inventory['state']!='collected':
        gaps.append({'code':'collection_incomplete','blocking':True,'detail':'The stored collection is incomplete, so a file that was not recorded may still exist.'})
    for g in result['gaps']:
        gaps.append({'code':g['code'],'blocking':g['code'] in dbus_system_activation.BLOCKING_GAPS,'path':str(g.get('path',''))[:300],
                     'detail':_DBUS_GAP_TEXT.get(g['code'],'')})
    def service(s):
        entry=s['daemon_entry']
        item={k:(list(s[k]) if isinstance(s[k],list) else s[k]) for k in _DBUS_SERVICE_KEYS if k in s}
        item['daemon_entry']={'path':entry['path'],'user':entry['user'],'systemd_service':entry['systemd_service'],
                              'assumed_apparmor_label':entry['assumed_apparmor_label'],'canonical_file_name':entry['canonical_file_name']}
        if 'helper_tried' in s:item['helper_tried']=[{k:t[k] for k in ('path','state','detail') if k in t} for t in s['helper_tried']]
        return item
    services=[service(s) for s in result['services'][:DBUS_MAX_SERVICES]]
    skipped=[{k:x[k] for k in ('path','reason','detail','name','winner') if k in x} for x in result['skipped_files'][:DBUS_MAX_SKIPPED]]
    services_omitted=max(0,len(result['services'])-DBUS_MAX_SERVICES)
    skipped_omitted=max(0,len(result['skipped_files'])-DBUS_MAX_SKIPPED)
    runs=sum(s['runs'] is True for s in result['services'])
    runs_listed=sum(s['runs'] is True for s in services)
    if services_omitted or skipped_omitted:
        gaps.append({'code':'display_truncated','blocking':False,
                     'detail':f'This view lists at most {DBUS_MAX_SERVICES} services and {DBUS_MAX_SKIPPED} skipped files; '
                              f'{services_omitted} services ({runs-runs_listed} that start a program) and {skipped_omitted} skipped files were evaluated but are not listed.'})
    gaps_omitted=max(0,len(gaps)-DBUS_MAX_GAPS)
    return {'service_dirs':list(result['service_dirs']),'observed_dirs':[d for d,names in inputs['directories'].items() if names is not None],
            'services':services,'service_count':len(result['services']),'services_omitted':services_omitted,
            'runs':runs,'runs_listed':runs_listed,'skipped_files':skipped,'skipped_count':len(result['skipped_files']),'skipped_omitted':skipped_omitted,
            'limits':{'services':DBUS_MAX_SERVICES,'skipped_files':DBUS_MAX_SKIPPED,'gaps':DBUS_MAX_GAPS},
            'helper':dbus_system_activation.HELPER,'systemd_activation_assumed':True,'not_modeled':list(result['not_modeled']),
            'complete':False,'gaps':gaps[:DBUS_MAX_GAPS],'gaps_omitted':gaps_omitted,'origin':'not_assessed','authorizes_response':False,
            'contract_version':result['contract_version'],'fingerprint':result['fingerprint']}


# lighttpd configuration (#1603): agents report each /etc/lighttpd/**/*.conf file as the contract's tokens.
LIGHTTPD_ROOT='/etc/lighttpd'
# Strings the agent did not retain are rebuilt as this marker; a command that contains it is not trusted.
LIGHTTPD_DROPPED='[value not retained by the agent]'
_LIGHTTPD_ERROR_TEXT={'unterminated_string':'"','bad_conditional':'$'}
_LIGHTTPD_GAP_KEYS=('code','blocking','path','pattern','source','line','command','key','name','user','group','directive','limit','message','detail')
_LIGHTTPD_COMMAND_KEYS=('kind','key','extension','command','argv','account','uid','gid','runs','source','line','condition',
                        'starts','privileged_at_service_start','max_procs')


def _lighttpd_quote(value):
    # lighttpd's lexer only unescapes \" inside strings, and agents never report a string ending in a backslash.
    return '"'+value.replace('"','\\"')+'"'


def lighttpd_text(report):
    """Rebuild configuration text the contract tokenizes identically: every token on its reported line."""
    out=[];line=1
    for kind,value,end in report['tokens']:
        if kind=='str':text=_lighttpd_quote(value)
        elif kind=='drop':text=_lighttpd_quote(LIGHTTPD_DROPPED)
        elif kind=='int':text=str(value)
        elif kind=='error':text=_LIGHTTPD_ERROR_TEXT[value]
        else:text=value
        start=end-(value.count('\n') if kind=='str' else 0)
        if start>line:out.append('\n'*(start-line));line=start
        out.append(' '+text);line=end
    # No trailing newline: an unterminated string or a lone '$' must stay on its own reported line.
    return ''.join(out)


def lighttpd_state(entry):
    """Whether lighttpd tokens were reported, refused or not reported (older agent) for this file."""
    if 'lighttpd' in entry:return 'parsed' if entry['lighttpd']['parsed'] else 'unparsed'
    return 'not_reported' if entry['kind']=='regular' and persistence.lighttpd_reads(entry['path']) else None


_LIGHTTPD_ACCOUNT_GAPS={
    'not_reported':'This agent version does not look up server.{key} through NSS, so commands show the account by name, without UID or GID or whether lighttpd rejects it. Update the agent and collect a new integrity inspection.',
    'incomplete':'The agent did not finish the server.{key} lookup (the inventory deadline passed, too many names were assigned or the assigned value was redacted), so commands show the account by name only.',
    'conflict':'Files report different NSS lookups for server.{key} {name!r}, so commands show the account by name only.',
    'not_looked_up':'The effective server.{key} {name!r} is built when lighttpd evaluates the configuration (for example from a variable or with +), not assigned as one literal string, so agents do not look it up and commands show it by name only.'}


def lighttpd_account_text(entries,user,group):
    """passwd/group text for app/lighttpd_commands from the agents' NSS lookups (#1603), or None with a blocking gap.
    Each needed name must be a literal server.username/server.groupname assignment in a parsed file whose agent
    finished its lookups; a name such a file did not find is one NSS had no entry for."""
    found={'username':{},'groupname':{}};state={'username':None,'groupname':None}
    needed={'username':user,'groupname':group}
    for entry in entries:
        if lighttpd_state(entry)!='parsed':continue
        report=entry['lighttpd']
        if report['truncated'] or any(t[0] in ('error','char') for t in report['tokens']):continue
        users,groups=persistence.lighttpd_account_names(report['tokens'])
        for key,names,table in (('username',users,'passwd'),('groupname',groups,'group')):
            name=needed[key]
            if name is None or name not in names:continue
            accounts=report.get('accounts')
            if accounts is None:state[key]=state[key] or 'not_reported';continue
            if not accounts['complete']:
                if state[key]!='found':state[key]='incomplete'
                continue
            value=accounts[table].get(name)
            value=tuple(value) if isinstance(value,list) else value
            if state[key]=='found' and found[key].get(name,'missing')!=(value if value is not None else 'missing'):
                return None,None,{'code':'account_lookup_conflict','blocking':True,'path':entry['path'],
                                  'detail':_LIGHTTPD_ACCOUNT_GAPS['conflict'].format(key=key,name=name[:64])}
            state[key]='found'
            found[key][name]=value if value is not None else 'missing'
    for key,name in needed.items():
        if name is None or state[key]=='found':continue
        reason=state[key] or 'not_looked_up'
        return None,None,{'code':'account_'+reason,'blocking':True,
                          'detail':_LIGHTTPD_ACCOUNT_GAPS[reason].format(key=key,name=name[:64])}
    passwd=found['username'].get(user);gid=found['groupname'].get(group) if group is not None else None
    return ((f'{user}:x:{passwd[0]}:{passwd[1]}:::\n' if isinstance(passwd,tuple) else ''),
            (f'{group}:x:{gid}:\n' if isinstance(gid,int) else ''),None)



def lighttpd_view(inventory):
    """Evaluate app/lighttpd_commands from /etc/lighttpd/lighttpd.conf over the reported tokens. Unreported,
    unparsed and truncated files and anything outside /etc/lighttpd stay unobserved; absent paths, include
    glob matches and symlinks to a reported file under /etc/lighttpd (Debian's conf-enabled) are observed
    only when the stored inventory is a complete collection. include_shell output is not captured; accounts
    come only from the agents' NSS lookups of literal server.username/server.groupname values
    (lighttpd_account_text). The service is assumed to start with SHELL unset in /. Never a safety verdict."""
    root=LIGHTTPD_ROOT
    entries={e['path']:e for e in inventory['entries'] if e['path'].startswith(root+'/')}
    complete=inventory['state']=='collected' and root not in inventory['missing_roots']
    links={p:e['target'] for p,e in entries.items() if e['kind']=='symlink'}
    def behind_link(path):return any(path.startswith(link+'/') for link in links)
    texts={};gaps=[]
    for path,entry in entries.items():
        state=lighttpd_state(entry)
        if state=='parsed' and not entry['lighttpd']['truncated']:texts[path]=lighttpd_text(entry['lighttpd'])
        elif state=='parsed':gaps.append({'code':'statements_truncated','path':path,'blocking':True})
    files=dict(texts);followed={}
    if complete:
        # lighttpd opens a symlink's target; one that is a reported file in the same collection is observed.
        for link,target in links.items():
            resolved=posixpath.normpath(posixpath.join(posixpath.dirname(link),target))
            if resolved in texts and not behind_link(resolved):files[link]=texts[resolved];followed[link]=resolved
    def absent(path):
        return complete and path.startswith(root+'/') and path not in entries and not behind_link(path) and not any(p.startswith(path+'/') for p in entries)
    class Observed(dict):
        def __contains__(self,path):return dict.__contains__(self,path) or absent(path)
        def __getitem__(self,path):
            if dict.__contains__(self,path):return dict.__getitem__(self,path)
            if absent(path):return None
            raise KeyError(path)
        def get(self,path,default=None):return dict.get(self,path) if dict.__contains__(self,path) else None if absent(path) else default
    def matches(pattern):
        directory,base=posixpath.split(pattern)
        if not complete or lighttpd_commands._GLOB.search(directory) or '[' in base or not (directory+'/').startswith(root+'/'):return None
        if directory in links or behind_link(directory):return None
        names=sorted({p[len(directory)+1:].split('/')[0] for p in entries if p.startswith(directory+'/')})
        # glob(3): a leading dot is matched only by a leading dot in the pattern.
        return [directory+'/'+n for n in names if fnmatch.fnmatchcase(n,base) and (not n.startswith('.') or base.startswith('.'))]
    observed=Observed(files);globs={}
    for _ in range(lighttpd_commands.MAX_DEPTH+1):
        result=lighttpd_commands.evaluate(files=observed,globs=globs,environment={},cwd='/')
        found={g['pattern']:matches(g['pattern']) for g in result['gaps'] if g['code']=='unobserved_glob' and g['pattern'] not in globs}
        found={k:v for k,v in found.items() if v is not None}
        if not found:break
        globs.update(found)
    resolved=False
    if result['server_user']!='invoking_user':
        passwd_text,group_text,account_gap=lighttpd_account_text(entries.values(),result['server_user'],result['server_group'])
        if account_gap:gaps.append(account_gap)
        else:
            result=lighttpd_commands.evaluate(files=observed,globs=globs,environment={},cwd='/',passwd_text=passwd_text,group_text=group_text)
            resolved=True
    gaps+=[{'code':'environment_assumed','blocking':False,'detail':'lighttpd is assumed to start as root from its packaged service, with SHELL unset (so /bin/sh) in /; its environment is not observed.'}]
    for row in result['commands']:
        if LIGHTTPD_DROPPED in row['command']:
            gaps.append({'code':'value_not_retained','blocking':True,'source':row['source'],'line':row['line'],
                         'detail':'This command uses a value the agent does not retain, so the command shown is not the one lighttpd runs.'})
    # An account the view could not resolve already carries its specific gap above.
    gaps+=[{k:(str(g[k])[:300] if isinstance(g[k],str) else g[k]) for k in _LIGHTTPD_GAP_KEYS if k in g} for g in result['gaps']
           if g['code'] not in ('passwd_not_captured','group_not_captured')]
    notes=[{k:(str(n[k])[:300] if isinstance(n[k],str) else n[k]) for k in ('code','command','source','line') if k in n} for n in result['notes']]
    return {'commands':[{k:r.get(k) for k in _LIGHTTPD_COMMAND_KEYS} for r in result['commands'][:200]],
            'root_commands':[i for i in result['root_commands'] if i<200],'files':result['files'][:100],
            'config_path':result['config_path'],'config_accepted':result['config_accepted'],'server_user':result['server_user'],
            'server_uid':result['server_uid'],'server_gid':result['server_gid'],'server_group':result['server_group'],'accounts_resolved':resolved,'config_complete':result['complete'],'complete':False,'gaps':gaps[:100],'notes':notes[:100],
            'origin':'not_assessed','authorizes_response':False,'contract_version':result['contract_version'],
            'provenance':lighttpd_provenance_view(inventory,result['commands'][:200],followed)}


LIGHTTPD_PROVENANCE_GAPS=24


def lighttpd_provenance_view(inventory,commands,links):
    """Package provenance of the reduced /etc/lighttpd files from agent dpkg-query evidence (#1603 increment 6).

    ``state`` is ``not_reported`` (older agent, or a host without a dpkg database), ``query_failed``,
    ``too_many_files`` or ``evaluated``. ``records`` come from app/lighttpd_provenance: custom, modified,
    unverifiable or unknown, never ``verified_default``. ``commands`` gives, for each command shown, the regular
    file that defines it (through a followed conf-enabled symlink) and that file's class; ``review`` lists the
    commands defined in a file whose bytes are not shown to match the package. Never a safety verdict and never
    authorizes a response. Missing provenance never makes the command evaluation incomplete."""
    data=inventory.get('lighttpd_dpkg')
    base={'records':{},'commands':[],'review':[],'complete':False,'gaps':[],'safety':'not_assessed','authorizes_response':False}
    if 'lighttpd_rpm' in inventory:
        from .startup_packages import rpm_origin
        owners=inventory['lighttpd_rpm']
        records={e['path']:rpm_origin(e,owners) for e in inventory['entries'] if 'lighttpd' in e}
        evidence={'schema':lighttpd_provenance.SCHEMA,
                  'complete':all(r['provenance']!='unknown' for r in records.values()),
                  'records':[dict(path=p,**row) for p,row in records.items()]}
        origins=lighttpd_provenance.command_origins(commands,evidence,links)
        return {**base,'state':'evaluated' if owners is not None else 'query_failed',
                'records':records,'commands':origins['commands'],'review':origins['review'],
                'complete':origins['complete'],'gaps':origins['gaps'][:LIGHTTPD_PROVENANCE_GAPS]}
    if data is None:
        return {**base,'state':'not_reported','gaps':[{'code':'provenance_not_reported','detail':'The agent did not report package-database evidence for lighttpd configuration files (older agent or a host without dpkg).'}]}
    if data['error'] is not None:
        return {**base,'state':data['error'],'gaps':[{'code':data['error'],'detail':'dpkg-query evidence for lighttpd configuration files was not collected.'}]}
    sha={e['path']:e['sha256'] for e in inventory['entries'] if 'lighttpd' in e}
    files=[{'path':f['path'],'sha256':sha[f['path']],'md5':f['md5']} for f in data['files']]
    result=lighttpd_provenance.evaluate(files,data['search'],data['packages'])
    origins=lighttpd_provenance.command_origins(commands,result,links)
    records={r['path']:{k:r.get(k) for k in ('provenance','basis','verification','lighttpd_file')}|{'gaps':[{'code':g['code'],'detail':g['detail']} for g in r['gaps'][:8]]}
             for r in result['records']}
    gaps=[{'code':g['code'],'detail':g['detail'],**({'path':g['path']} if g.get('path') else {})} for g in result['gaps']+origins['gaps']]
    return {**base,'state':'evaluated','records':records,'commands':origins['commands'],'review':origins['review'],
            'complete':result['complete'] and origins['complete'],'gaps':gaps[:LIGHTTPD_PROVENANCE_GAPS]}


def lighttpd_text_search(entry):
    return ' '.join(str(v) for k,v,_ in entry.get('lighttpd',{}).get('tokens',()) if k in ('str','word'))


def with_at_jobs(rows,inventory,q,changes):
    """Attach parsed at jobs to matching rows and add entries found only by an at account or command."""
    by_path={r['path']:r for r in rows}
    for entry in inventory['entries']:
        state=at_state(entry)
        if state is None:continue
        row=by_path.get(entry['path'])
        if row is None:
            at=entry.get('at') or {}
            text=' '.join([at.get('account') or '']+list(at.get('commands',())))
            if not q or q.casefold() not in text.casefold():continue
            key,label=mechanism(entry['path'])
            row={k:entry[k] for k in ('path','kind','uid','gid','mode','size','sha256','target') if k in entry}
            row.update(mechanism=key,mechanism_label=label,change=changes.get(entry['path'],'unchanged') if changes is not None else 'not_compared',origin='not_assessed',jobs_state=jobs_state(entry))
            rows.append(row)
        row['at_state']=state
        if 'at' in entry:row['at']=entry['at']
    rows.sort(key=lambda r:r['path'])
    return rows


def systemd_manager_detail(inventory):
    """Explain the running PID 1 manager release next to the installed systemctl release (#702)."""
    manager = inventory.get('systemd_manager')
    gate = systemd_specifier_gate.label(systemd_specifier_gate.gate(inventory))
    if manager is None:
        return f'running manager release not reported by this agent version · {gate}'
    state = manager['state']
    if state != 'observed':
        return {
            'not_booted': 'not booted with systemd; no running manager',
            'unavailable': 'running manager release unavailable',
            'unrecognized': 'running manager version unrecognized',
        }[state] + f' · {gate}'
    detail = f"running manager release {manager['release']}"
    installed = inventory.get('systemctl_release', {})
    if installed.get('state') == 'observed' and installed['release'] != manager['release']:
        detail += ' · differs from the installed release until the manager re-executes or the server reboots'
    return f'{detail} · {gate}'


def catalog_rows(inventory,family=None):
    """Mechanism counts; the at, anacron, TCP wrappers, kdump, request-key and ClamAV rows also report parsed jobs/commands and older-agent files."""
    result=[]
    for key,label,_ in CATALOG:
        if key == 'systemd_local':
            release = inventory.get('systemctl_release', {})
            state = release.get('state')
            labels = {
                'unavailable': 'Installed systemctl release unavailable',
                'unrecognized': 'systemctl version output unrecognized',
            }
            detail = f"Installed systemctl release {release['release']}" if state == 'observed' else labels.get(
                state, 'Installed systemctl release not collected',
            )
            label += f' · {detail} · {systemd_manager_detail(inventory)}'
        if key=='anacron':
            states=[anacron_state(e) for e in inventory['entries']]
            jobs=sum(len(e['anacron']['jobs']) for e in inventory['entries'] if 'anacron' in e)
            label+=f' · {jobs} parsed job{"" if jobs==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('tcp_wrappers_allow','tcp_wrappers_deny'):
            path=persistence.TCP_WRAPPERS_FILES[key=='tcp_wrappers_deny']
            found=[e for e in inventory['entries'] if e['path']==path]
            commands=sum(len(e['tcp_wrappers']['commands']) for e in found if 'tcp_wrappers' in e)
            label+=f' · {commands} parsed command{"" if commands==1 else "s"}'+(' · not reported by this agent version' if any(tcp_wrappers_state(e)=='not_reported' for e in found) else '')
        if key=='kdump':
            found=[e for e in inventory['entries'] if e['path']==persistence.KDUMP_CONF]
            hooks=sum(len(e['kdump']['hooks']) for e in found if 'kdump' in e)
            label+=f' · {hooks} parsed hook{"" if hooks==1 else "s"}'+(' · refused by kdumpctl' if any(e.get('kdump',{}).get('starts') is False for e in found) else '')+(' · not reported by this agent version' if any(kdump_state(e)=='not_reported' for e in found) else '')
        if key in ('request_key','request_key_d'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key]
            rules=sum(len(e['request_key']['rules']) for e in found if 'request_key' in e)
            label+=f' · {rules} parsed rule{"" if rules==1 else "s"}'+(' · every lookup aborts' if any(e.get('request_key',{}).get('universal_abort_line') is not None for e in found) else '')+(' · not reported by this agent version' if any(request_key_state(e)=='not_reported' for e in found) else '')
        if key=='autofs':
            found=[e for e in inventory['entries'] if e['path']==persistence.AUTOFS_MASTER]
            views=[autofs_view(e,inventory,family) for e in found if autofs_state(e)=='resolved']
            entries=sum(len(v['entries']) for v in views)
            selected=views[0]['selection'] if views else None
            master='' if selected is None else (' · master map selection undetermined' if not selected['complete'] else
                    f' · selects {selected["effective_name"]}'+(' (default)' if selected['source']=='default' else f' from {selected["source"]}'))
            label+=f'{master} · {entries} master-map entr{"y" if entries==1 else "ies"} · map paths not looked up'+(' · not reported by this agent version' if any(autofs_state(e)=='not_reported' for e in found) else '')
        if key in ('clamav','clamav_clamd_d','clamav_freshclam'):
            found=[e for e in inventory['entries'] if persistence.clamav_tool(e['path']) and mechanism(e['path'])[0]==key]
            commands=sum(len(clamav_view(e)['commands']) for e in found if 'clamav' in e)
            label+=f' · {commands} parsed event command{"" if commands==1 else "s"}'+(' · rejected by the option parser' if any(e.get('clamav',{}).get('error') for e in found) else '')+(' · not reported by this agent version' if any(clamav_state(e)=='not_reported' for e in found) else '')
        if key=='lvm':
            found=[e for e in inventory['entries'] if e['path'] in persistence.LVM_FILES]
            label+=' · program settings evaluated' if any(lvm_state(e)=='parsed' for e in found) else ''
            label+=(' · rejected by the LVM parser' if any(lvm_state(e)=='rejected' for e in found) else '')+(' · not reported by this agent version' if any(lvm_state(e)=='not_reported' for e in found) else '')
        if key=='rsnapshot':
            found=[e for e in inventory['entries'] if e['path']==persistence.RSNAPSHOT_CONF]
            commands=sum(len(rsnapshot_view(e)['commands']) for e in found if rsnapshot_state(e)=='parsed')
            label+=f' · {commands} parsed command{"" if commands==1 else "s"}' if any(rsnapshot_state(e)=='parsed' for e in found) else ''
            label+=(' · not UTF-8 or contains NUL bytes' if any(rsnapshot_state(e)=='undecodable' for e in found) else '')+(' · not reported by this agent version' if any(rsnapshot_state(e)=='not_reported' for e in found) else '')
        if key=='git_system':
            found=[e for e in inventory['entries'] if e['path']==persistence.GIT_SYSTEM_CONFIG]
            views=[git_system_view(e) for e in found if git_system_state(e)=='parsed']
            commands=sum(len(v['executions']) for v in views)
            label+=f' · {commands} parsed command{"" if commands==1 else "s"}' if views else ''
            label+=(' · git refuses this file' if any(v['git_refuses_file'] for v in views) else '')+(' · over the 256 KiB parse limit' if any(git_system_state(e)=='over_limit' for e in found) else '')
            label+=(' · not UTF-8 or contains NUL bytes' if any(git_system_state(e)=='undecodable' for e in found) else '')+(' · not reported by this agent version' if any(git_system_state(e)=='not_reported' for e in found) else '')
        if key=='haproxy':
            found=[e for e in inventory['entries'] if e['path']==persistence.HAPROXY_CONF]
            views=[haproxy_view(e,inventory) for e in found if haproxy_state(e)=='parsed']
            if views:
                programs=sum(v['program_count'] for v in views);checks=sum(v['external_check_count'] for v in views);lua=sum(v['lua_load_count'] for v in views)
                label+=f' · {programs} program section{"" if programs==1 else "s"}, {checks} external check{"" if checks==1 else "s"}, {lua} Lua file{"" if lua==1 else "s"}'
            label+=(' · not UTF-8 or too many lines' if any(haproxy_state(e)=='undecodable' for e in found) else '')+(' · not reported by this agent version' if any(haproxy_state(e)=='not_reported' for e in found) else '')
        if key=='squid':
            found=[e for e in inventory['entries'] if e['path']==persistence.SQUID_CONF]
            helpers=sum(squid_view(e,inventory)['helper_count'] for e in found if squid_state(e)=='parsed')
            label+=f' · {helpers} parsed helper program{"" if helpers==1 else "s"}' if any(squid_state(e)=='parsed' for e in found) else ''
            label+=(' · not UTF-8 or contains NUL bytes' if any(squid_state(e)=='undecodable' for e in found) else '')+(' · not reported by this agent version' if any(squid_state(e)=='not_reported' for e in found) else '')
        if key in ('dovecot','dovecot_protocols'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular']
            states=[dovecot_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('postgresql','postgresql_auto','postgresql_rpm'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular' and postgresql_path(e['path'])]
            states=[postgresql_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('collectd','collectd_rpm','collectd_d'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular']
            states=[collectd_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · rejected by the collectd parser' if 'syntax_error' in states else '')+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('dhcpd','dhcpd_ltsp'):
            conf=persistence.DHCPD_CONF if key=='dhcpd' else persistence.DHCPD_LTSP_CONF
            state=next((dhcpd_state(e) for e in inventory['entries'] if e['path']==conf and e['kind']=='regular'),None)
            if state=='parsed':label+=' · execute() programs parsed'
            elif state=='unparsed':label+=' · not parsed (over limit, NUL bytes or not UTF-8)'
            elif state=='not_reported':label+=' · not reported by this agent version'
        if key=='dkms':
            found=[e for e in inventory['entries'] if e['kind']=='regular' and persistence.dkms_reads(e['path']) and not persistence.dkms_module_conf(e['path'])]
            states=[dkms_state(e) for e in found];parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key=='samba':
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular']
            states=[samba_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('pam_namespace','pam_namespace_d'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular' and persistence.pam_namespace_reads(e['path'])]
            states=[pam_namespace_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('strongswan','strongswan_rpm','strongswan_conf','strongswan_conf_d'):
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular']
            states=[strongswan_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key in ('ipsec_conf','ipsec_d'):
            # Only ipsec.conf and *.conf files outside ipsec.d/private are reduced; credentials are hashed only.
            states=[s for s in (ipsec_conf_state(e) for e in inventory['entries'] if mechanism(e['path'])[0]==key) if s]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key=='lighttpd':
            found=[e for e in inventory['entries'] if mechanism(e['path'])[0]==key and e['kind']=='regular']
            states=[lighttpd_state(e) for e in found]
            parsed=states.count('parsed')
            label+=f' · {parsed} parsed file{"" if parsed==1 else "s"}'+(' · not reported by this agent version' if 'not_reported' in states else '')
        if key=='at':
            states=[at_state(e) for e in inventory['entries']]
            parsed=states.count('parsed');missing=states.count('not_reported')
            label+=f' · {parsed} parsed job{"" if parsed==1 else "s"}'+(f' · {missing} not reported by this agent version' if missing else '')
        result.append({'id':key,'label':label,'observed_files':sum(mechanism(e['path'])[0]==key for e in inventory['entries'])})
    return result


def page(s,host_id,offset=0,q='',expected_digest=''):
    assessment=persistence.status(s,host_id);latest=assessment['latest']
    if latest is None and expected_digest:raise ValueError('Startup inventory changed; reopen the browser')
    if latest is None:return {'state':'unavailable','items':[],'more':False,'total':0,'digest':'','catalog':[], 'gaps':GAPS,'scope':[],'inspection_id':None,'created':None,'baseline_state':assessment['state']}
    inventory=latest['inventory'];persistence.validate(inventory)
    revision=digest({'inspection':latest['id'],'inventory':inventory,'baseline':assessment['baseline']})
    if expected_digest and expected_digest!=revision:raise ValueError('Startup inventory or baseline changed; reopen the browser')
    changes={r['path']:r['kind'] for r in assessment['comparison']['changes']} if assessment['comparison']['state']=='compared' else None
    host=s.get(Host,host_id);family=cron_loading.family_of(host.inventory if host else None)
    loading={e['path']:cron_loading.assess(e,family) for e in inventory['entries'] if cron_loading.applies(e['path'])}
    from . import startup_packages
    from . import haproxy_inventory
    from . import pam_inventory
    pam_files=pam_inventory.origins(inventory) if 'pam_stack' in inventory else {}
    ha_files=haproxy_inventory.origins(inventory) if 'haproxy_host' in inventory else {}
    from . import tuned_inventory
    tuned=tuned_inventory.view(inventory)
    tuned_search=' '.join(i['path']+' '+i['unit'] for i in tuned['items']) if tuned else ''
    from . import mercurial_inventory
    hg=mercurial_inventory.view(inventory)
    hg_names={}
    if hg:
        for item in hg['items']:
            hg_names.setdefault(item['path'],[]).extend([item['name'],item['kind']])
    package_files,fail2ban_packages=startup_packages.evaluate(inventory)
    from . import exim_inventory
    exim=exim_inventory.view(inventory,package_files)
    exim_search={}
    if exim:
        for site in exim['sites']:
            exim_search.setdefault(site['path'],[]).extend(site.get(k) or '' for k in ('name','executable','kind','account'))
    ifplugd=ifplugd_evidence_view(inventory)
    origins={item['path']:item for item in ifplugd['files']} if ifplugd else {}
    scripts = freshclam_scripts(inventory)
    rows=[];lookups=request_key_lookups(inventory);dovecot=None;lvm=None
    newly=assessment['comparison'].get('newly_in_scope',[]) if changes is not None else []
    earlier=assessment['comparison'].get('previously_custom',[]) if changes is not None else []
    for entry in inventory['entries']:
        key,label=mechanism(entry['path'])
        row={k:entry[k] for k in ('path','kind','uid','gid','mode','size','sha256','target') if k in entry}
        row.update(mechanism=key,mechanism_label=label,change=changes.get(entry['path'],'unchanged') if changes is not None else 'not_compared',origin='not_assessed',jobs_state=jobs_state(entry))
        if entry['path'] in pam_files:row['pam_origin']=pam_files[entry['path']]
        if entry['path'] in ha_files:row['haproxy_origin']=ha_files[entry['path']]
        if tuned and entry['path'] in tuned['files']:row['tuned_origin']=tuned['files'][entry['path']]
        if hg and entry['path'] in hg['files']:row['hg_origin']=hg['files'][entry['path']]
        if entry['path'] in package_files:row['package_origin']=package_files[entry['path']]
        if entry['path'] in origins:row['ifplugd_origin']=origins[entry['path']]
        if 'cron' in entry:row['cron']=entry['cron']
        state=anacron_state(entry)
        if state:row['anacron_state']=state
        if 'anacron' in entry:row['anacron']=entry['anacron']
        state=tcp_wrappers_state(entry)
        if state:row['tcp_wrappers_state']=state
        if 'tcp_wrappers' in entry:row['tcp_wrappers']=tcp_wrappers_view(entry,inventory)
        state=kdump_state(entry)
        if state:row['kdump_state']=state
        if 'kdump' in entry:
            row['kdump']=entry['kdump']
            if entry['kdump']['parsed']:row['kdump_run']=kdump_view(entry,inventory)
        state=request_key_state(entry)
        if state:row['request_key_state']=state
        if 'request_key' in entry:row['request_key']=request_key_view(entry,lookups)
        state=autofs_state(entry)
        if state:row['autofs_state']=state
        if state=='resolved':row['autofs']=autofs_view(entry,inventory,family)
        if entry['path'] in scripts:
            row['freshclam_script'] = scripts[entry['path']]
        state=clamav_state(entry)
        if state:row['clamav_state']=state
        if 'clamav' in entry:row['clamav']=clamav_view(entry)
        state=dovecot_state(entry)
        if state:row['dovecot_state']=state
        if state=='parsed':row['dovecot_statements']=len(entry['dovecot']['statements'])
        if entry['path']==dovecot_services.DEFAULT_CONFIG and state=='parsed':
            if dovecot is None:dovecot=dovecot_view(inventory)
            row['dovecot']=dovecot
        state=lvm_state(entry)
        if state:row['lvm_state']=state
        if persistence.lvm_reads(entry['path']):
            if lvm is None:lvm=lvm_view(inventory)
            if entry['path']==persistence.LVM_FILES[0]:row['lvm']=lvm
            row['lvm_origin']=lvm_origin(lvm['provenance'],entry['path'])
        state=rsnapshot_state(entry)
        if entry['path']==persistence.RSNAPSHOT_CONF and 'rsnapshot_package' in inventory:
            from . import rsnapshot_review
            row['rsnapshot_origin']=rsnapshot_review.origin(inventory,entry)
        if state:row['rsnapshot_state']=state
        if state=='parsed':row['rsnapshot']=rsnapshot_view(entry)
        state=git_system_state(entry)
        if state and 'git_package' in inventory:
            from . import config_origin
            row['git_origin']=config_origin.origin(inventory,entry,'git',persistence.GIT_SYSTEM_CONFIG)
        if state:row['git_system_state']=state
        if state=='parsed':row['git_system']=git_system_view(entry)
        state=haproxy_state(entry)
        if state:row['haproxy_state']=state
        if state=='parsed' and entry['path']==persistence.HAPROXY_CONF:row['haproxy']=haproxy_view(entry,inventory)
        elif state=='parsed':
            # A conf.d file is evaluated after haproxy.cfg, in the haproxy.cfg row, as HAProxy reads them together.
            main=next((e for e in inventory['entries'] if e['path']==persistence.HAPROXY_CONF),None)
            rpm=inventory.get('haproxy_host',{}).get('backend','rpm')=='rpm'
            row['haproxy_evaluated_with']=persistence.HAPROXY_CONF if rpm and main is not None and haproxy_state(main)=='parsed' else None
        state=squid_state(entry)
        if state:row['squid_state']=state
        if state=='parsed':row['squid']=squid_view(entry,inventory)
        if state=='included_parsed':row['squid_statements']=len(entry['squid']['statements'])
        state=strongswan_state(entry)
        if state:row['strongswan_state']=state
        if state=='parsed':row['strongswan_statements']=len(entry['strongswan']['statements'])
        if entry['path'] in SWANCTL_CONFIG_PATHS and state=='parsed':row['strongswan']=strongswan_view(inventory,entry['path'])
        state=ipsec_conf_state(entry)
        if state:row['ipsec_conf_state']=state
        if state=='parsed':row['ipsec_conf_statements']=len(entry['ipsec_conf']['statements'])
        if entry['path'] in IPSEC_CONF_ROOTS and state=='parsed':row['ipsec_conf']=ipsec_conf_view(inventory,entry['path'])
        state=lighttpd_state(entry)
        if state:row['lighttpd_state']=state
        if state=='parsed':row['lighttpd_tokens']=len(entry['lighttpd']['tokens'])
        if entry['path']==lighttpd_commands.DEFAULT_CONFIG and state=='parsed':row['lighttpd']=lighttpd_view(inventory)
        state=postgresql_state(entry)
        if state:row['postgresql_state']=state
        if state=='parsed':row['postgresql_statements']=len(entry['postgresql']['statements'])
        if state=='parsed' and POSTGRESQL_MAIN.fullmatch(entry['path']):row['postgresql']=postgresql_view(inventory,entry['path'])
        state=collectd_state(entry)
        if state:row['collectd_state']=state
        if state=='parsed':row['collectd_items']=len(entry['collectd']['items'])
        if (entry['path'] in COLLECTD_CONFIGS or entry['path']==inventory.get('collectd_host',{}).get('config')) and state:
            row['collectd']=collectd_view(inventory,entry['path'])
        state=dhcpd_state(entry)
        if state:row['dhcpd_state']=state
        if state=='parsed':row['dhcpd']=dhcpd_view(entry,inventory)
        state=dhcpd_defaults_state(entry)
        if state:row['dhcpd_defaults_state']=state
        state=syslog_ng_options_state(entry)
        if state:row['syslog_ng_options_state']=state
        if entry['path'] in persistence.SYSLOG_NG_OPTION_FILES and entry['kind']=='regular':row['syslog_ng_service']=syslog_ng_service_view(inventory)
        state=syslog_ng_config_state(entry)
        if state:row['syslog_ng_state']=state
        if entry['path']==syslog_ng_programs.DEFAULT_CONFIG and state:row['syslog_ng']=syslog_ng_view(inventory)
        state=ifplugd_defaults_state(entry)
        if state:row['ifplugd_defaults_state']=state
        if state=='reduced':row['ifplugd_defaults']=ifplugd_defaults_view(entry,inventory.get('ifplugd_host'),inventory['entries'])
        state=samba_state(entry)
        if state:row['samba_state']=state
        if entry['path']==samba_commands.DEFAULT_CONFIG_PATH and state in ('parsed','unparsed'):row['samba']=samba_view(inventory)
        state=cups_state(entry)
        if state:row['cups_state']=state
        if entry['path']==CUPS_PRINTERS and state=='parsed':row['cups']=cups_view(inventory)
        state=pam_namespace_state(entry)
        if state:row['pam_namespace_state']=state
        if state=='parsed':row['pam_namespace_lines']=len(entry['pam_namespace']['lines'])
        state=fail2ban_state(entry)
        if state:row['fail2ban_state']=state
        if state=='parsed':row['fail2ban_withheld']=entry['fail2ban']['withheld']
        state=dkms_state(entry)
        if state:row['dkms_state']=state
        if state=='parsed':row['dkms_lines']=len(entry['dkms']['lines'])
        if entry['path'] in loading:row['cron_loading']=loading[entry['path']]
        jobs=' '.join(str(j['account'] or '')+' '+j['command'] for j in entry.get('cron',{}).get('jobs',()))
        # Built-in paths added after the baseline was collected were never compared, so they are not "unchanged".
        if changes is not None and within(entry['path'],newly) and not within(entry['path'],earlier):row['change']='not_in_baseline'
        if q.casefold() in (entry['path']+' '+label+' '+jobs+' '+anacron_text(entry)+' '+tcp_wrappers_text(entry)+' '+kdump_text(entry)+' '+request_key_text(entry)+' '+autofs_text(entry,inventory,family)+' '+clamav_text(entry)+' '+dovecot_text_search(entry)+' '+strongswan_text_search(entry)+' '+ipsec_conf_text_search(entry)+' '+lighttpd_text_search(entry)+' '+lvm_text_search(entry)+' '+postgresql_text_search(entry)+' '+dhcpd_text_search(entry)+' '+rsnapshot_text_search(entry)+' '+git_system_text_search(entry)+' '+samba_text_search(entry)+' '+collectd_text_search(entry)+' '+cups_text_search(entry)+' '+pam_namespace_text_search(entry)+' '+squid_text_search(entry)+' '+haproxy_text_search(entry)+' '+dkms_text_search(entry)+' '+fail2ban_text_search(entry)+' '+dbus_text_search(entry)+' '+' '.join(exim_search.get(entry['path'],[]))+' '+(tuned_search if 'tuned_origin' in row else '')+' '+' '.join(hg_names.get(entry['path'],[]))).casefold():rows.append(row)
    rows.sort(key=lambda r:r['path'])
    rows=with_at_jobs(rows,inventory,q,changes)
    if exim:
        holder=next((r for r in rows if r['path']==exim['config']),None)
        if not holder:holder=next((r for r in rows if r['path'] in exim['files']),None)
        if holder:holder['exim']=exim
    if tuned:
        holder=next((r for r in rows if 'tuned_origin' in r),None)
        if holder:holder['tuned']=tuned
    if hg:
        holder=next((r for r in rows if 'hg_origin' in r),None)
        if holder:holder['mercurial']=hg
    # One runit evaluation (#1628), on the first matching runit row: /etc/service itself when it was recorded.
    holder=next((r for r in rows if r['path']==RUNIT_SCAN_DIR),None) or next((r for r in rows if r['mechanism'] in ('runit','runit_stages','runit_sv')),None)
    runit = None
    if holder is not None:
        holder['runit'] = runit_view(inventory)
    elif any(row['path'] == RUNIT_SCAN_DIR for row in inventory.get('runit_directories', {}).get('entries', ())):
        label = mechanism(RUNIT_SCAN_DIR)[1]
        if q.casefold() in (RUNIT_SCAN_DIR + ' ' + label).casefold():
            runit = runit_view(inventory)
    # One pam_namespace evaluation (#1564), on namespace.conf when it is listed, otherwise the first drop-in or init-script row.
    if persistence.PAM_NAMESPACE_CONF in inventory['scope']:
        holder=next((r for r in rows if r['path']==persistence.PAM_NAMESPACE_CONF),None) or next((r for r in rows if r['mechanism'] in _PAM_NAMESPACE_HOLDERS),None)
        if not holder and 'pam_stack' in inventory:
            holder=next((r for r in rows if r['mechanism'] in ('pam_stacks','pam_vendor')),None)
        if holder is not None:holder['pam_namespace']=pam_namespace_page_view(inventory)
    # One ifplugd action evaluation (#1377), on ifplugd.action when it is listed, otherwise the first action.d row.
    holder=next((r for r in rows if r['path']=='/etc/ifplugd/ifplugd.action'),None) or next((r for r in rows if r['path'].startswith('/etc/ifplugd/action.d/')),None)
    if holder is not None:holder['ifplugd_actions']=ifplugd_actions_view(inventory)
    # One rsnapshot jobs evaluation (#1530), on /etc/rsnapshot.conf when it is listed, otherwise on the first listed
    # file that holds a job running rsnapshot, so jobs using -c files show even when the default file is absent.
    jobs_view=rsnapshot_invocations_view(inventory,loading)
    sources={i['source']['path'] for i in jobs_view['invocations']}
    holder=next((r for r in rows if r['path']==persistence.RSNAPSHOT_CONF),None) or next((r for r in rows if r['path'] in sources),None)
    if holder is not None and (sources or holder['path']==persistence.RSNAPSHOT_CONF):holder['rsnapshot_invocations']=jobs_view
    # One DKMS evaluation (#1524), on framework.conf when it is listed, otherwise the first /etc/dkms row.
    if persistence.DKMS_DIR in inventory['scope']:
        holder=next((r for r in rows if r['path']==persistence.DKMS_FRAMEWORK),None) or next((r for r in rows if r['mechanism'] in ('dkms','dkms_modules')),None)
        if holder is not None:holder['dkms']=dkms_view(inventory)
    # One D-Bus activation evaluation (#1874), on the first listed service-file row; with no matching row, on the first
    # page when a default service directory is in scope and the search matches it.
    dbus=None
    if any(root in inventory['scope'] for root in DBUS_ROOTS):
        holder=next((r for r in rows if r['mechanism'] in DBUS_MECHANISMS),None)
        if holder is not None:holder['dbus_system']=dbus_system_view(inventory)
        elif offset==0 and any(q.casefold() in (prefix+' '+label).casefold() for key,label,prefix in CATALOG if key in DBUS_MECHANISMS and prefix in inventory['scope']):
            dbus=dbus_system_view(inventory)
    # One GDM script evaluation per configuration directory (#1405 increment 3), on its first listed row.
    for confdir in GDM_CONFDIRS:
        holder=next((r for r in rows if r['path'].startswith(confdir+'/')),None)
        if holder is not None:holder['gdm']=gdm_view(inventory,confdir)
    # One fail2ban evaluation (#1263 increment 3), on jail.conf when it is listed, otherwise the first /etc/fail2ban row.
    if persistence.FAIL2BAN_DIR in inventory['scope']:
        holder=next((r for r in rows if r['path']==FAIL2BAN_JAIL_CONF),None) or next((r for r in rows if r['mechanism']=='fail2ban'),None)
        if holder is not None:holder['fail2ban']=fail2ban_view(inventory,fail2ban_packages)
    if 'fail2ban_alternate' in inventory:
        alt=inventory['fail2ban_alternate']['root']
        holder=next((r for r in rows if r['path']==alt+'/jail.conf'),None) or next(
            (r for r in rows if r['path'].startswith(alt+'/')),None)
        if holder is not None:holder['fail2ban']=alternate_fail2ban_view(inventory)
    catalog=catalog_rows(inventory,family)
    parsed=[e for e in inventory['entries'] if 'cron' in e]
    cron={'files':len(parsed),'jobs':sum(len(e['cron']['jobs']) for e in parsed),'unparsed':sum(e['cron']['unparsed'] for e in parsed),
          'truncated':any(e['cron']['truncated'] for e in parsed),'not_reported':sum(jobs_state(e)=='not_reported' for e in inventory['entries']),
          'skipped_files':sum(r['state']=='skipped' for r in loading.values()),'unknown_loading':sum(r['state']=='unknown' for r in loading.values()),
          'loading_family':family,'loading_limitation':cron_loading.LIMITATION}
    return {'state':inventory['state'],'items':rows[offset:offset+25],'cron':cron,'more':len(rows)>offset+25,'total':len(rows),'digest':revision,
        'inspection_id':latest['id'],'created':latest['created'],'baseline_state':assessment['state'],'catalog':catalog,'scope':inventory['scope'],
        'missing_roots':inventory['missing_roots'],'newly_in_scope':newly,'skipped':inventory['skipped'],'gaps':GAPS+inventory['gaps'],
        **({'ifplugd_evidence': ifplugd} if offset == 0 and 'ifplugd_status' in inventory
           and (not q or q.casefold() in 'ifplugd /lib/udev/ifplugd.agent' or any('ifplugd' in r['path'] for r in rows)) else {}),
        **({'runit': runit} if runit is not None and offset == 0 else {}),
        **({'cloud_init': cloud_init_view(inventory,package_files)} if 'cloud_init_scripts' in inventory and offset == 0 else {}),
        **({'dbus_system':dbus} if dbus is not None else {}),
        'note':'Only files present in this bounded stored receipt. Missing files/mechanisms are not proof of absence or safety; removed files remain in baseline differences.'}
