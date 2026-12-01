/**
 * @file preload_scanner.h
 * @brief Offline forensic scanner for LD_PRELOAD rootkits and PAM interceptors.
 */
#ifndef BOOTO_PRELOAD_SCANNER_H
#define BOOTO_PRELOAD_SCANNER_H

#include "booto.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_PRELOAD_THREATS 32

typedef struct {
    char file_path[256];
    char threat_name[64];
    char target_library[256];
    char sha256[65];
    char rule_id[64];
    char description[256];
    booto_severity_t severity; /* CRITICAL, except YARA matches (their rule's severity) and ACCT_* rules */
} preload_finding_t;

typedef struct {
    int files_scanned;
    int files_unreadable; /* config files present but unreadable or over 1 MiB: their hooks are not audited */
    int threats_detected;
    preload_finding_t findings[MAX_PRELOAD_THREATS];
} preload_scan_result_t;

/**
 * @brief Audit every library listed in <root>/etc/ld.so.preload (whitespace/':' separated, '#' comments),
 *        LD_PRELOAD in <root>/etc/environment, suspicious ld.so.conf.d search paths, modprobe.d
 *        install hooks (PERSIST_MODPROBE_INSTALL), udev RUN hooks (PERSIST_UDEV_RUN), systemd Exec lines
 *        (PERSIST_SYSTEMD_EXEC), cron jobs and rc.local (PERSIST_CRON), shell profiles (PERSIST_SHELL_PROFILE)
 *        authorized_keys forced commands (PERSIST_SSH_FORCED_COMMAND), PAM stacks (PERSIST_PAM_PERMIT, PERSIST_PAM_EXEC,
 *        PERSIST_PAM_MODULE_PATH), sshd_config (PERSIST_SSHD_EMPTY_PASSWORDS,
 *        PERSIST_SSHD_AUTHKEYS_COMMAND, PERSIST_SSHD_FORCE_COMMAND) that run temp/hidden-path programs
 *        or code fetched at run time (curl/wget/base64 piped into a shell), and known rootkit install
 *        paths from rootkit_file_iocs.json (IOC_*), and the signed YARA rules over every ELF file directly in the
 *        program, library, PAM module and temp folders (bin, sbin, lib, lib/security, usr/local, tmp, ...).
 *        Account triage: a second UID 0
 *        account (ACCT_UID0_ALIAS), an empty shadow password (ACCT_EMPTY_PASSWORD), sudoers NOPASSWD: ALL
 *        (ACCT_SUDO_NOPASSWD_ALL), zeroed wtmp records (ACCT_WTMP_ZEROED) and shell history linked to /dev/null
 *        (ACCT_HISTORY_DEVNULL).
 * @param target_rootfs Path to mounted target rootfs (e.g. /tmp/booto_target_mnt).
 * @param result Output structure to record findings.
 * @return BOOTO_OK on success; BOOTO_ERR_IO if a present preload/environment file or any audited config file cannot be
 *         read (files_unreadable counts the latter),
 *         BOOTO_ERR_CORRUPT_DATA if it exceeds 1 MiB or the IOC or YARA rules fail their seal, other negative codes on failure.
 */
booto_error_t preload_scan_rootfs(const char *target_rootfs, preload_scan_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* BOOTO_PRELOAD_SCANNER_H */
