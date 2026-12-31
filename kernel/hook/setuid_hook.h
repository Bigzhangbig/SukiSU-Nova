#ifndef __KSU_H_KSU_CORE
#define __KSU_H_KSU_CORE

#include <linux/init.h>
#include <linux/types.h>

void ksu_setuid_hook_init(void);
void ksu_setuid_hook_exit(void);

/* Legacy manual-hook API called by the SUSFS common kernel patch (kernel/sys.c). */
int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);
/* Native c8051be3 post-syscall setresuid path. */
int ksu_handle_setresuid_after_syscall(uid_t old_uid, uid_t new_uid);

#endif
