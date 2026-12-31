#ifndef __KSU_H_ADB_ROOT
#define __KSU_H_ADB_ROOT
#include <asm/ptrace.h>

long ksu_adb_root_handle_execve(struct pt_regs *regs);
long ksu_adb_root_handle_execveat(struct pt_regs *regs);
/* Legacy manual-hook variant used by sucompat's init-exec path. */
long ksu_adb_root_handle_execveat_filename(const char *filename, void __user ***envp_user_ptr);

void ksu_adb_root_init(void);

void ksu_adb_root_exit(void);

#endif
