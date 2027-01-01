/*********************IMPORTANT DRAKVUF LICENSE TERMS***********************
 *                                                                         *
 * DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                  *
 * Tamas K Lengyel is hereinafter referred to as the author.               *
 * This program is free software; you may redistribute and/or modify it    *
 * under the terms of the GNU General Public License as published by the   *
 * Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE   *
 * CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your   *
 * right to use, modify, and redistribute this software under certain      *
 * conditions.  If you wish to embed DRAKVUF technology into proprietary   *
 * software, alternative licenses can be acquired from the author.         *
 *                                                                         *
 * Note that the GPL places important restrictions on "derivative works",  *
 * yet it does not provide a detailed definition of that term.  To avoid   *
 * misunderstandings, we interpret that term as broadly as copyright law   *
 * allows.  For example, we consider an application to constitute a        *
 * derivative work for the purpose of this license if it does any of the   *
 * following with any software or content covered by this license          *
 * ("Covered Software"):                                                   *
 *                                                                         *
 * o Integrates source code from Covered Software.                         *
 *                                                                         *
 * o Reads or includes copyrighted data files.                             *
 *                                                                         *
 * o Is designed specifically to execute Covered Software and parse the    *
 * results (as opposed to typical shell or execution-menu apps, which will *
 * execute anything you tell them to).                                     *
 *                                                                         *
 * o Includes Covered Software in a proprietary executable installer.  The *
 * installers produced by InstallShield are an example of this.  Including *
 * DRAKVUF with other software in compressed or archival form does not     *
 * trigger this provision, provided appropriate open source decompression  *
 * or de-archiving software is widely available for no charge.  For the    *
 * purposes of this license, an installer is considered to include Covered *
 * Software even if it actually retrieves a copy of Covered Software from  *
 * another source during runtime (such as by downloading it from the       *
 * Internet).                                                              *
 *                                                                         *
 * o Links (statically or dynamically) to a library which does any of the  *
 * above.                                                                  *
 *                                                                         *
 * o Executes a helper program, module, or script to do any of the above.  *
 *                                                                         *
 * This list is not exclusive, but is meant to clarify our interpretation  *
 * of derived works with some common examples.  Other people may interpret *
* the plain GPL differently, so we consider this a special exception to   *
 * the GPL that we apply to Covered Software.  Works which meet any of     *
 * these conditions must conform to all of the terms of this license,      *
 * particularly including the GPL Section 3 requirements of providing      *
 * source code and allowing free redistribution of the work as a whole.    *
 *                                                                         *
 * Any redistribution of Covered Software, including any derived works,    *
 * must obey and carry forward all of the terms of this license, including *
 * obeying all GPL rules and restrictions.  For example, source code of    *
 * the whole work must be provided and free redistribution must be         *
 * allowed.  All GPL references to "this License", are to be treated as    *
 * including the terms and conditions of this license text as well.        *
 *                                                                         *
 * Because this license imposes special exceptions to the GPL, Covered     *
 * Work may not be combined (even as part of a larger work) with plain GPL *
 * software.  The terms, conditions, and exceptions of this license must   *
 * be included as well.  This license is incompatible with some other open *
 * source licenses as well.  In some cases we can relicense portions of    *
 * DRAKVUF or grant special permissions to use it in other open source     *
 * software.  Please contact tamas.k.lengyel@gmail.com with any such       *
 * requests.  Similarly, we don't incorporate incompatible open source     *
 * software into Covered Software without special permission from the      *
 * copyright holders.                                                      *
 *                                                                         *
 * If you have any questions about the licensing restrictions on using     *
 * DRAKVUF in other works, are happy to help.  As mentioned above,         *
 * alternative license can be requested from the author to integrate       *
 * DRAKVUF into proprietary applications and appliances.  Please email     *
 * tamas.k.lengyel@gmail.com for further information.                      *
 *                                                                         *
 * If you have received a written license agreement or contract for        *
 * Covered Software stating terms other than these, you may choose to use  *
 * and redistribute Covered Software under those terms instead of these.   *
 *                                                                         *
 * Source is provided to this software because we believe users have a     *
 * right to know exactly what a program is going to do before they run it. *
 * This also allows you to audit the software for security holes.          *
 *                                                                         *
 * Source code also allows you to port DRAKVUF to new platforms, fix bugs, *
 * and add new features.  You are highly encouraged to submit your changes *
 * on https://github.com/tklengyel/drakvuf, or by other methods.           *
 * By sending these changes, it is understood (unless you specify          *
 * otherwise) that you are offering unlimited, non-exclusive right to      *
 * reuse, modify, and relicense the code.  DRAKVUF will always be          *
 * available Open Source, but this is important because the inability to   *
 * relicense code has caused devastating problems for other Free Software  *
 * projects (such as KDE and NASM).                                        *
 * To specify special license conditions of your contributions, just say   *
 * so when you send them.                                                  *
 *                                                                         *
 * This program is distributed in the hope that it will be useful, but     *
 * WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF   *
 * license file for more details (it's in a COPYING file included with     *
 * DRAKVUF, and also available from                                        *
 * https://github.com/tklengyel/drakvuf/COPYING)                           *
 *                                                                         *
 ***************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <inttypes.h>
#include <glib.h>
#include <libvmi/libvmi.h>

#include <libdrakvuf/libdrakvuf.h>
#include <libinjector/libinjector.h>
#include <libinjector/private.h>
#include <libinjector/injector_utils.h>
#include <libinjector/debug_helpers.h>
#include "macos_injector.h"

/*
 * How a program is started in a macOS guest, with nothing installed in it.
 *
 * A thread of the target process is borrowed when it comes back from a system call:
 *   1. a breakpoint on the kernel's system call entry point (MSR_LSTAR) waits for the
 *      thread; RCX holds the address it will return to, right behind a SYSCALL instruction;
 *   2. a breakpoint at that address catches the thread back in user mode. Its registers
 *      are saved, the path, arguments and environment of the program are written to the
 *      unused part of its stack, and it is sent back to the SYSCALL instruction to fork();
 *   3. fork() returns twice at the same address. The parent gets its registers back and
 *      goes on as if nothing had happened. The child is sent to SYSCALL again, to execve();
 *   4. execve() does not return when it succeeds, which a breakpoint in the kernel tells.
 *      If it fails the child comes back to the breakpoint and is made to exit().
 *
 * A target that sits idle never makes that first system call. After a few seconds without
 * one, a thread of it that waits for a Mach message (where an idle program sits) is woken up:
 * a thread of any other process, caught on entry to a Mach trap, is made to call the kernel's
 * thread_abort_safely() on it and then carries on. That is what a debugger does to interrupt
 * a thread: the receive returns to user mode with an "interrupted" status, the program
 * retries it, and that retry is the system call awaited. Threads in any other kind of wait
 * are left alone: a target with none waiting for a message is simply waited for.
 *
 * A file is copied to or from the guest the same way, without fork(): the borrowed thread is
 * made to open() the file, then to write() or read() it one block at a time through a buffer
 * on its stack, which is filled or emptied from here between two system calls, then to close().
 */

/* <sys/syscall.h>, with the class of BSD system calls in the high byte */
#define MACOS_SYSCALL_CLASS_UNIX 0x2000000
#define MACOS_SYSCALL_CLASS_MASK 0xff000000
#define MACOS_SYS_SYSCALL (MACOS_SYSCALL_CLASS_UNIX | 0)    /* the number of the real one is the first argument */
#define MACOS_SYS_EXIT   (MACOS_SYSCALL_CLASS_UNIX | 1)
#define MACOS_SYS_FORK   (MACOS_SYSCALL_CLASS_UNIX | 2)
#define MACOS_SYS_READ   (MACOS_SYSCALL_CLASS_UNIX | 3)
#define MACOS_SYS_WRITE  (MACOS_SYSCALL_CLASS_UNIX | 4)
#define MACOS_SYS_OPEN   (MACOS_SYSCALL_CLASS_UNIX | 5)
#define MACOS_SYS_CLOSE  (MACOS_SYSCALL_CLASS_UNIX | 6)
#define MACOS_SYS_SIGACTION   (MACOS_SYSCALL_CLASS_UNIX | 46)
#define MACOS_SYS_SIGPROCMASK (MACOS_SYSCALL_CLASS_UNIX | 48)
#define MACOS_SYS_EXECVE (MACOS_SYSCALL_CLASS_UNIX | 59)
#define MACOS_SYS_VFORK  (MACOS_SYSCALL_CLASS_UNIX | 66)

/* A system call reports an error with the carry flag, the errno in RAX */
#define X86_EFLAGS_CF 0x1

/* The System V ABI lets a function use this much below its stack pointer */
#define MACOS_RED_ZONE 128

/* Bound on what is written to the stack for the new program */
#define MACOS_MAX_INJECTED_STRINGS 0x4000

/* <sys/signal.h>: the signals, the two that cannot be changed, and "set the mask" for sigprocmask() */
#define MACOS_NSIG        32
#define MACOS_SIGKILL     9
#define MACOS_SIGSTOP     17
#define MACOS_SIG_SETMASK 3
/* A zeroed struct __sigaction is SIG_DFL with no flags, and a zeroed sigset_t is the empty mask: 24 bytes hold both */
#define MACOS_SIGNAL_ZEROES 3

/* <sys/fcntl.h>: O_RDONLY, and O_WRONLY | O_CREAT | O_TRUNC */
#define MACOS_OPEN_READ  0x0000
#define MACOS_OPEN_WRITE 0x0601
/* A file copied to the guest can be run from there */
#define MACOS_FILE_MODE  0755

/* The block of a file that goes through the stack of the thread at each system call, and the room for its path */
#define MACOS_FILE_BLOCK 2048
#define MACOS_FILE_PATH_MAX 1024

/* An idle target is woken up after this long without a system call, and at most this many times */
#define MACOS_IDLE_SECONDS 3
#define MACOS_MAX_WAKEUPS 5
/* Bound on the walk of the threads of the target */
#define MACOS_MAX_THREADS 4096

typedef enum
{
    MACOS_WAKE_IDLE,        /* nothing in progress */
    MACOS_WAKE_WANTED,      /* the next thread caught in the kernel makes the call */
    MACOS_WAKE_CALLING,     /* a thread is in thread_abort_safely() on our behalf */
} macos_wake_state_t;

/* At the end, how long a thread still in the call made to wake the target up is waited for */
#define MACOS_WAKE_WAIT_SECONDS 5

/* How many threads are tried before giving up, when their stacks cannot be written */
#define MACOS_MAX_ATTEMPTS 32

/* Exit status of the child when execve() fails, the shell's "command not found" */
#define MACOS_EXIT_EXEC_FAILED 127

typedef enum
{
    MACOS_INJECT_WAIT_THREAD,   /* waiting for the target thread to make a system call */
    MACOS_INJECT_FORK,          /* waiting for the thread back in user mode, to make it fork */
    MACOS_INJECT_FORKED,        /* fork() issued: waiting for the parent and for the child */
    MACOS_INJECT_FILE_OPENED,   /* open() issued */
    MACOS_INJECT_FILE_IO,       /* read() or write() issued */
    MACOS_INJECT_FILE_CLOSED,   /* close() issued */
} macos_injector_step_t;

/* The threads the injection changes: the target's, the child's, and the one borrowed to wake the target up */
typedef enum
{
    MACOS_THREAD_TARGET,
    MACOS_THREAD_CHILD,
    MACOS_THREAD_WAKE,
    MACOS_THREADS,
} macos_thread_t;

typedef struct
{
    vmi_pid_t pid;
    uint32_t tid;
    bool owned;
} macos_owned_thread_t;

typedef struct macos_injector
{
    drakvuf_t drakvuf;
    vmi_pid_t target_pid;
    uint32_t target_tid;
    uint32_t requested_tid;         /* 0: any thread of the process will do */
    int attempts;
    const char* file;
    injection_method_t method;
    const char* host_file;          /* writefile, readfile: the file on this side */
    FILE* host;
    addr_t buffer_addr;             /* the block, in the target's stack */
    int fd;                         /* of the file, in the target */
    size_t block_size;              /* of the write() in flight */
    uint64_t copied;
    bool no_room;                   /* the stack of the thread just tried cannot be written */
    int args_count;
    const char** args;
    output_format_t format;

    macos_injector_step_t step;
    drakvuf_trap_t* syscall_entry_trap;
    drakvuf_trap_t* user_trap;      /* behind the SYSCALL instruction of the target thread */
    drakvuf_trap_t* exec_trap;      /* the kernel's handler of execve() */
    drakvuf_trap_t* exec_ret_trap;  /* where that handler returns */
    drakvuf_trap_t* wake_trap;      /* a Mach trap handler, where a thread can be borrowed in the kernel */

    macos_wake_state_t wake_state;
    gint64 wake_deadline;           /* monotonic time after which the target is taken for idle */
    gint64 wake_wait_limit;         /* at the end: how long the borrowed thread is waited for */
    int wakeups;
    addr_t wake_function;           /* thread_abort_safely() */
    addr_t receive_continuation[2]; /* where a thread that waits for a message resumes, by either Mach trap */
    vmi_pid_t wake_pid;             /* the thread making the call */
    uint32_t wake_tid;
    x86_registers_t wake_regs;
    addr_t syscall_addr;
    x86_registers_t saved_regs;

    addr_t path_addr;               /* in the target's memory, and so in the child's */
    addr_t argv_addr;
    addr_t envp_addr;
    addr_t zeroes_addr;             /* MACOS_SIGNAL_ZEROES zeroed quadwords, for the child's signal state */

    vmi_pid_t child_pid;
    bool parent_restored;
    bool child_done;
    int child_signal;               /* the last signal the child was made to reset, MACOS_NSIG once its mask is */
    bool exec_issued;
    int error;                      /* errno of the system call that failed */

    /* Each thread is the injection's own from its first change until it is handed back (see own_thread) */
    macos_owned_thread_t threads[MACOS_THREADS];

    injector_status_t rc;
} macos_injector_t;

/*
 * The injection changes a thread only once it owns it (an exclusive injection): plugins keep observing the thread
 * but cannot change it meanwhile. false: another injection, or another callback of this event, changes the thread
 * now; nothing has been changed in it, the caller tries again later.
 */
static bool own_thread(macos_injector_t* injector, drakvuf_trap_info_t* info, macos_thread_t which)
{
    macos_owned_thread_t* thread = &injector->threads[which];

    if ( thread->owned && thread->pid == info->proc_data.pid && thread->tid == info->proc_data.tid )
        return true;
    if ( thread->owned )
        return false;

    if ( !drakvuf_insert_exclusive_injection(injector->drakvuf, info, injector) )
    {
        PRINT_DEBUG("[INJECTOR] PID %d TID %u is busy with another change, waiting for a later hit\n",
            info->proc_data.pid, info->proc_data.tid);
        return false;
    }

    thread->pid = info->proc_data.pid;
    thread->tid = info->proc_data.tid;
    thread->owned = true;
    return true;
}

static void hand_back_thread(macos_injector_t* injector, macos_thread_t which)
{
    macos_owned_thread_t* thread = &injector->threads[which];

    if ( !thread->owned )
        return;

    drakvuf_trap_info_t info = { 0 };
    info.proc_data.pid = thread->pid;
    info.proc_data.tid = thread->tid;
    drakvuf_remove_exclusive_injection(injector->drakvuf, &info, injector);
    thread->owned = false;
}

/*
 * A step changes info->regs and answers VMI_EVENT_RESPONSE_SET_REGISTERS: the registers are set when the event
 * returns. The thread is owned, so no other callback of the event can have changed it first. Then the threads whose
 * part is over are handed back: the target once its registers are restored, or when it was let go untouched to wait
 * for another system call; the child once it has become the program or exits; the borrowed thread once it is back.
 */
static void end_step(macos_injector_t* injector, drakvuf_trap_info_t* info, event_response_t response)
{
    if ( (response & VMI_EVENT_RESPONSE_SET_REGISTERS) &&
        DRAKVUF_MUTATE_OK != drakvuf_set_registers(injector->drakvuf, info, info->regs) )
    {
        fprintf(stderr, "[INJECTOR] Failed to change the registers of PID %d TID %u\n",
            info->proc_data.pid, info->proc_data.tid);
        injector->rc = INJECTOR_FAILED;
        injector->parent_restored = true;
        injector->child_done = true;
        drakvuf_interrupt(injector->drakvuf, SIGDRAKVUFERROR);
    }

    if ( injector->parent_restored || injector->step == MACOS_INJECT_WAIT_THREAD )
        hand_back_thread(injector, MACOS_THREAD_TARGET);
    if ( injector->child_done )
        hand_back_thread(injector, MACOS_THREAD_CHILD);
    if ( injector->wake_state != MACOS_WAKE_CALLING )
        hand_back_thread(injector, MACOS_THREAD_WAKE);
}

static void remove_trap(macos_injector_t* injector, drakvuf_trap_t** trap)
{
    if ( *trap )
    {
        drakvuf_remove_trap(injector->drakvuf, *trap, (drakvuf_trap_free_t)g_free);
        *trap = NULL;
    }
}

/* Once the parent runs again and the child has become the program, or is gone, the work is over. */
static void finish_if_done(macos_injector_t* injector)
{
    if ( !injector->parent_restored || !injector->child_done )
        return;

    remove_trap(injector, &injector->user_trap);
    remove_trap(injector, &injector->exec_trap);
    remove_trap(injector, &injector->exec_ret_trap);
    if ( injector->wake_state != MACOS_WAKE_CALLING )
        remove_trap(injector, &injector->wake_trap);
    drakvuf_interrupt(injector->drakvuf, SIGINT);
}

static void fail(macos_injector_t* injector, const char* reason)
{
    fprintf(stderr, "[INJECTOR] %s\n", reason);
    injector->rc = INJECTOR_FAILED;
    injector->parent_restored = true;
    injector->child_done = true;
    finish_if_done(injector);
}

/*
 * Lays out, below the red zone of the thread's stack:
 *   the strings (path, arguments, environment), then argv[] and envp[], NULL-terminated,
 *   then the zeroes the child resets its signals with.
 */
static bool write_program_strings(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    GPtrArray* argv = g_ptr_array_new();
    GPtrArray* envp = g_ptr_array_new_with_free_func(g_free);
    GHashTable* environ = NULL;
    bool ret = false;

    /* argv[0] is the program, as a shell would set it */
    g_ptr_array_add(argv, (gpointer)injector->file);
    for (int i = 0; i < injector->args_count; i++)
        g_ptr_array_add(argv, (gpointer)injector->args[i]);

    /* The program gets the environment the target process was started with */
    if ( drakvuf_get_current_process_environ(injector->drakvuf, info, &environ) && environ )
    {
        GHashTableIter iter;
        gpointer key;
        gpointer value;
        g_hash_table_iter_init(&iter, environ);
        while (g_hash_table_iter_next(&iter, &key, &value))
            g_ptr_array_add(envp, g_strdup_printf("%s=%s", (char*)key, (char*)value));
        g_hash_table_destroy(environ);
    }

    size_t strings_size = strlen(injector->file) + 1;
    for (guint i = 0; i < argv->len; i++)
        strings_size += strlen(g_ptr_array_index(argv, i)) + 1;
    for (guint i = 0; i < envp->len; i++)
        strings_size += strlen(g_ptr_array_index(envp, i)) + 1;
    strings_size = (strings_size + 7) & ~7ULL;

    size_t pointers = argv->len + 1 + envp->len + 1 + MACOS_SIGNAL_ZEROES;
    size_t size = strings_size + pointers * sizeof(uint64_t);

    if ( size <= MACOS_MAX_INJECTED_STRINGS && info->regs->rsp > MACOS_RED_ZONE + size + 0x1000 )
    {
        addr_t base = (info->regs->rsp - MACOS_RED_ZONE - size) & ~0xfULL;
        uint8_t* block = g_malloc0(size);
        uint64_t* table = (uint64_t*)(block + strings_size);
        size_t offset = 0;
        size_t slot = 0;

        injector->path_addr = base;
        memcpy(block, injector->file, strlen(injector->file) + 1);
        offset += strlen(injector->file) + 1;

        injector->argv_addr = base + strings_size;
        for (guint i = 0; i < argv->len; i++)
        {
            const char* arg = g_ptr_array_index(argv, i);
            memcpy(block + offset, arg, strlen(arg) + 1);
            table[slot++] = base + offset;
            offset += strlen(arg) + 1;
        }
        table[slot++] = 0;

        injector->envp_addr = base + strings_size + slot * sizeof(uint64_t);
        for (guint i = 0; i < envp->len; i++)
        {
            const char* var = g_ptr_array_index(envp, i);
            memcpy(block + offset, var, strlen(var) + 1);
            table[slot++] = base + offset;
            offset += strlen(var) + 1;
        }
        table[slot++] = 0;

        /* The block was allocated zeroed */
        injector->zeroes_addr = base + strings_size + slot * sizeof(uint64_t);

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = base
        );

        vmi_instance_t vmi = drakvuf_lock_and_get_vmi(injector->drakvuf);
        /* Not through an address LibVMI translated earlier: see target_memory() */
        vmi_v2pcache_flush(vmi, info->regs->cr3);
        ret = VMI_SUCCESS == vmi_write(vmi, &ctx, size, block, NULL);
        drakvuf_release_vmi(injector->drakvuf);
        g_free(block);
    }

    g_ptr_array_free(argv, TRUE);
    g_ptr_array_free(envp, TRUE);
    return ret;
}

/* Sends the thread back to the SYSCALL instruction it came from, to make this system call. */
static event_response_t issue_syscall(macos_injector_t* injector, drakvuf_trap_info_t* info, uint64_t number,
    uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    /* The steps change info->regs themselves: the other callbacks of the event see the registers of the event */
    drakvuf_keep_event_registers(injector->drakvuf, info);
    info->regs->rax = number;
    info->regs->rdi = arg1;
    info->regs->rsi = arg2;
    info->regs->rdx = arg3;
    info->regs->rip = injector->syscall_addr;
    return VMI_EVENT_RESPONSE_SET_REGISTERS;
}

static event_response_t exec_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    macos_injector_t* injector = info->trap->data;

    /* Another child of the target may start a program at the same time */
    if ( injector->child_pid ? info->proc_data.pid != injector->child_pid : info->proc_data.ppid != injector->target_pid )
        return VMI_EVENT_RESPONSE_NONE;
    if ( !injector->exec_issued || injector->child_done )
        return VMI_EVENT_RESPONSE_NONE;

    /* The handler returns an errno: 0 means the child now is the program. A failure comes back to user mode. */
    if ( !(int)info->regs->rax )
    {
        PRINT_DEBUG("[INJECTOR] execve() succeeded in PID %d\n", info->proc_data.pid);
        injector->child_pid = info->proc_data.pid;
        injector->rc = INJECTOR_SUCCEEDED;
        injector->child_done = true;
        hand_back_thread(injector, MACOS_THREAD_CHILD);
        finish_if_done(injector);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t exec_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    macos_injector_t* injector = info->trap->data;

    /* The child is known by its parent until fork() has returned its PID there */
    if ( !injector->exec_issued || injector->exec_ret_trap || info->proc_data.ppid != injector->target_pid )
        return VMI_EVENT_RESPONSE_NONE;
    if ( injector->child_pid && info->proc_data.pid != injector->child_pid )
        return VMI_EVENT_RESPONSE_NONE;

    drakvuf_trap_t* trap = g_malloc0(sizeof(drakvuf_trap_t));
    trap->type = BREAKPOINT;
    trap->name = "macos_injector_exec_ret";
    trap->cb = exec_ret_cb;
    trap->data = injector;
    trap->breakpoint.lookup_type = LOOKUP_DTB;
    trap->breakpoint.dtb = info->regs->cr3;
    trap->breakpoint.addr_type = ADDR_VA;
    trap->breakpoint.addr = drakvuf_get_function_return_address(drakvuf, info);
    trap->ttl = UNLIMITED_TTL;

    if ( trap->breakpoint.addr && drakvuf_add_trap(drakvuf, trap) )
        injector->exec_ret_trap = trap;
    else
    {
        g_free(trap);
        PRINT_DEBUG("[INJECTOR] Failed to trap the return of execve()\n");
    }

    return VMI_EVENT_RESPONSE_NONE;
}

/* The thread goes back to what it was doing, and the work is over. */
static event_response_t restore_target(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    drakvuf_keep_event_registers(injector->drakvuf, info);
    copy_gprs(info->regs, &injector->saved_regs);
    injector->parent_restored = true;
    injector->child_done = true;
    finish_if_done(injector);
    return VMI_EVENT_RESPONSE_SET_REGISTERS;
}

static bool target_memory(macos_injector_t* injector, drakvuf_trap_info_t* info, addr_t addr, void* data, size_t size, bool write)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(injector->drakvuf);
    /*
     * LibVMI remembers where it found a page. The kernel gives the page another frame when it
     * writes to one the target shares since a fork(), the one of execproc for instance: what
     * read() has put there would not be seen, only what was written here before.
     */
    vmi_v2pcache_flush(vmi, info->regs->cr3);
    bool ok = write ? VMI_SUCCESS == vmi_write(vmi, &ctx, size, data, NULL) : VMI_SUCCESS == vmi_read(vmi, &ctx, size, data, NULL);
    drakvuf_release_vmi(injector->drakvuf);
    return ok;
}

/* Next block of the host file to the target's buffer, then write() it; close() once the file is through. */
static event_response_t write_next_block(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    uint8_t block[MACOS_FILE_BLOCK];
    size_t size = fread(block, 1, sizeof(block), injector->host);

    if ( !size )
    {
        injector->step = MACOS_INJECT_FILE_CLOSED;
        return issue_syscall(injector, info, MACOS_SYS_CLOSE, injector->fd, 0, 0);
    }

    if ( !target_memory(injector, info, injector->buffer_addr, block, size, true) )
    {
        fprintf(stderr, "[INJECTOR] Failed to write to the target's stack\n");
        injector->error = -1;
        injector->step = MACOS_INJECT_FILE_CLOSED;
        return issue_syscall(injector, info, MACOS_SYS_CLOSE, injector->fd, 0, 0);
    }

    injector->block_size = size;
    injector->step = MACOS_INJECT_FILE_IO;
    return issue_syscall(injector, info, MACOS_SYS_WRITE, injector->fd, injector->buffer_addr, size);
}

/* The steps of writefile and readfile, all in the borrowed thread. */

/* close() the file in the target: the copy is over, injector->error says how */
static event_response_t file_close(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    injector->step = MACOS_INJECT_FILE_CLOSED;
    return issue_syscall(injector, info, MACOS_SYS_CLOSE, injector->fd, 0, 0);
}

/* Puts the path below the red zone, then calls open() */
static event_response_t file_open(macos_injector_t* injector, drakvuf_trap_info_t* info, bool writing)
{
    /* Below the red zone: the block, then the path */
    size_t path_size = strlen(injector->file) + 1;
    addr_t base = (info->regs->rsp - MACOS_RED_ZONE - MACOS_FILE_BLOCK - MACOS_FILE_PATH_MAX) & ~0xfULL;
    uint8_t probe[MACOS_FILE_BLOCK] = { 0 };

    memcpy(&injector->saved_regs, info->regs, sizeof(x86_registers_t));
    injector->buffer_addr = base;

    if ( info->regs->rsp < 0x10000 || !target_memory(injector, info, base, probe, sizeof(probe), true) ||
        !target_memory(injector, info, base + MACOS_FILE_BLOCK, (void*)injector->file, path_size, true) )
    {
        injector->no_room = true;
        return VMI_EVENT_RESPONSE_NONE;
    }

    PRINT_DEBUG("[INJECTOR] PID %d TID %u: open(%s)\n", info->proc_data.pid, info->proc_data.tid, injector->file);
    injector->step = MACOS_INJECT_FILE_OPENED;
    return issue_syscall(injector, info, MACOS_SYS_OPEN, base + MACOS_FILE_BLOCK,
            writing ? MACOS_OPEN_WRITE : MACOS_OPEN_READ, MACOS_FILE_MODE);
}

/* open() returned: the first write or read */
static event_response_t file_opened(macos_injector_t* injector, drakvuf_trap_info_t* info, bool writing, bool failed)
{
    if ( failed )
    {
        injector->error = (int)info->regs->rax;
        fprintf(stderr, "[INJECTOR] open(%s) failed in the target: errno %d\n", injector->file, injector->error);
        return restore_target(injector, info);
    }

    injector->fd = (int)info->regs->rax;
    if ( writing )
        return write_next_block(injector, info);

    injector->step = MACOS_INJECT_FILE_IO;
    return issue_syscall(injector, info, MACOS_SYS_READ, injector->fd, injector->buffer_addr, MACOS_FILE_BLOCK);
}

/* write() returned: the next block, or close() when it went wrong */
static event_response_t file_written(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    /* write() tells how much it took, which can be less than what it was given */
    size_t written = info->regs->rax;
    if ( written && written <= injector->block_size )
    {
        injector->copied += written;
        if ( written < injector->block_size )
            fseek(injector->host, (long)written - (long)injector->block_size, SEEK_CUR);
        return write_next_block(injector, info);
    }
    injector->error = -1;
    return file_close(injector, info);
}

/* read() returned: the next read, or close() at the end of the file or when it went wrong */
static event_response_t file_read(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    uint8_t block[MACOS_FILE_BLOCK];
    size_t size = info->regs->rax;

    if ( size && size <= sizeof(block) && target_memory(injector, info, injector->buffer_addr, block, size, false) &&
        size == fwrite(block, 1, size, injector->host) )
    {
        injector->copied += size;
        return issue_syscall(injector, info, MACOS_SYS_READ, injector->fd, injector->buffer_addr, MACOS_FILE_BLOCK);
    }
    if ( size )
        injector->error = -1;
    return file_close(injector, info);
}

/* write() or read() returned: go on, or close() the file */
static event_response_t file_io(macos_injector_t* injector, drakvuf_trap_info_t* info, bool writing, bool failed)
{
    if ( !failed )
        return writing ? file_written(injector, info) : file_read(injector, info);

    injector->error = (int)info->regs->rax;
    fprintf(stderr, "[INJECTOR] %s() failed in the target: errno %d\n", writing ? "write" : "read", injector->error);
    return file_close(injector, info);
}

static event_response_t file_cb(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    bool writing = injector->method == INJECT_METHOD_WRITE_FILE;
    bool failed = info->regs->rflags & X86_EFLAGS_CF;

    switch (injector->step)
    {
        case MACOS_INJECT_FORK:
            return file_open(injector, info, writing);

        case MACOS_INJECT_FILE_OPENED:
            return file_opened(injector, info, writing, failed);

        case MACOS_INJECT_FILE_IO:
            return file_io(injector, info, writing, failed);

        case MACOS_INJECT_FILE_CLOSED:
            PRINT_DEBUG("[INJECTOR] %" PRIu64 " bytes copied, registers restored\n", injector->copied);
            injector->rc = injector->error ? INJECTOR_FAILED : INJECTOR_SUCCEEDED;
            return restore_target(injector, info);

        default:
            return VMI_EVENT_RESPONSE_NONE;
    }
}

/*
 * No room on the stack of the target's thread, or the thread is held by another change: nothing
 * was changed. Let the thread go and wait for the next system call of the process.
 */
static event_response_t retry_later(macos_injector_t* injector, drakvuf_trap_info_t* info, const char* give_up)
{
    if ( ++injector->attempts >= MACOS_MAX_ATTEMPTS )
    {
        fail(injector, give_up);
        return VMI_EVENT_RESPONSE_NONE;
    }

    PRINT_DEBUG("[INJECTOR] No room on the stack of TID %u, waiting for another system call\n", info->proc_data.tid);
    remove_trap(injector, &injector->user_trap);
    injector->target_tid = injector->requested_tid;
    injector->step = MACOS_INJECT_WAIT_THREAD;
    return VMI_EVENT_RESPONSE_NONE;
}

/* writefile and readfile: every step is in the target's thread */
static event_response_t file_step(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    /* Taken for good from the first step on; when it cannot be taken it is let go as with no room */
    injector->no_room = !own_thread(injector, info, MACOS_THREAD_TARGET);
    event_response_t response = injector->no_room ? VMI_EVENT_RESPONSE_NONE : file_cb(injector, info);
    if ( !injector->no_room )
        return response;

    return retry_later(injector, info, "Failed to write to the target's stack");
}

/* execproc, in the target's thread: the program's strings on its stack, then fork() */
static event_response_t fork_step(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    memcpy(&injector->saved_regs, info->regs, sizeof(x86_registers_t));

    /* Another change in progress in this thread is handled like no room on its stack */
    if ( !own_thread(injector, info, MACOS_THREAD_TARGET) || !write_program_strings(injector, info) )
        return retry_later(injector, info, "Failed to write the program's path and arguments to the target's stack");

    PRINT_DEBUG("[INJECTOR] PID %d TID %u: fork()\n", info->proc_data.pid, info->proc_data.tid);
    injector->step = MACOS_INJECT_FORKED;
    return issue_syscall(injector, info, MACOS_SYS_FORK, 0, 0, 0);
}

/* fork() returned in the parent: the target gets its registers back */
static event_response_t forked_parent(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    /* In the parent fork() returns the PID of the child */
    if ( info->regs->rflags & X86_EFLAGS_CF )
    {
        injector->error = (int)info->regs->rax;
        injector->child_done = true;
        injector->rc = INJECTOR_FAILED;
        fprintf(stderr, "[INJECTOR] fork() failed in the target: errno %d\n", injector->error);
    }
    else if ( !injector->child_pid )
        injector->child_pid = (vmi_pid_t)info->regs->rax;

    PRINT_DEBUG("[INJECTOR] PID %d: fork() returned %d, registers restored\n", info->proc_data.pid, (int)info->regs->rax);
    drakvuf_keep_event_registers(injector->drakvuf, info);
    copy_gprs(info->regs, &injector->saved_regs);
    injector->parent_restored = true;
    finish_if_done(injector);
    return VMI_EVENT_RESPONSE_SET_REGISTERS;
}

/* In the child of fork(): execve() the program, or exit() if execve() came back */
static event_response_t forked_child(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    /* In the child fork() returns its own PID, with RDX set to 1, and the child has a single thread: this one */
    bool is_new = info->regs->rdx == 1 && info->regs->rax == (uint64_t)info->proc_data.pid;
    bool is_child = info->proc_data.pid != injector->target_pid && info->proc_data.ppid == injector->target_pid &&
        (injector->child_pid ? info->proc_data.pid == injector->child_pid : is_new);
    if ( !is_child || injector->child_done )
        return VMI_EVENT_RESPONSE_NONE;

    if ( !injector->exec_issued )
    {
        /*
         * Refused only when another callback of this very event changed the new thread: it is tried again
         * at the child's next hit of this breakpoint, and until then the child runs the target's code.
         */
        if ( !own_thread(injector, info, MACOS_THREAD_CHILD) )
            return VMI_EVENT_RESPONSE_NONE;

        injector->child_pid = info->proc_data.pid;

        /*
         * fork() gave the child the signal mask of the borrowed thread, and execve() would keep it, as well as the
         * signals the target ignores: a thread of a dispatch queue blocks most signals, so the program would never
         * get SIGINT, SIGTERM, SIGALRM or a SIGABRT sent with kill(). The program is started as launchd would
         * start it: every signal with its default action (KILL and STOP cannot be changed), then none blocked.
         * A failure here is not one of the injection: the child comes back to this breakpoint either way.
         */
        while ( ++injector->child_signal < MACOS_NSIG )
        {
            if ( injector->child_signal != MACOS_SIGKILL && injector->child_signal != MACOS_SIGSTOP )
                return issue_syscall(injector, info, MACOS_SYS_SIGACTION, injector->child_signal, injector->zeroes_addr, 0);
        }
        if ( injector->child_signal == MACOS_NSIG )
            return issue_syscall(injector, info, MACOS_SYS_SIGPROCMASK, MACOS_SIG_SETMASK, injector->zeroes_addr, 0);

        PRINT_DEBUG("[INJECTOR] PID %d: execve(%s)\n", info->proc_data.pid, injector->file);
        injector->exec_issued = true;
        return issue_syscall(injector, info, MACOS_SYS_EXECVE, injector->path_addr, injector->argv_addr, injector->envp_addr);
    }

    /* Back from execve(): it failed. The child has nothing else to do. */
    injector->error = (int)info->regs->rax;
    injector->rc = INJECTOR_FAILED;
    injector->child_done = true;
    fprintf(stderr, "[INJECTOR] execve(%s) failed: errno %d\n", injector->file, injector->error);
    event_response_t response = issue_syscall(injector, info, MACOS_SYS_EXIT, MACOS_EXIT_EXEC_FAILED, 0, 0);
    finish_if_done(injector);
    return response;
}

static event_response_t user_step(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    /* The breakpoint is on a page of code every process shares: only two threads matter */
    if ( (info->regs->cs_sel & 3) != 3 || info->regs->rip != info->trap->breakpoint.addr )
        return VMI_EVENT_RESPONSE_NONE;

    bool is_target = info->proc_data.pid == injector->target_pid && info->proc_data.tid == injector->target_tid;

    if ( injector->method != INJECT_METHOD_EXECPROC )
        return is_target ? file_step(injector, info) : VMI_EVENT_RESPONSE_NONE;

    switch (injector->step)
    {
        case MACOS_INJECT_FORK:
            return is_target ? fork_step(injector, info) : VMI_EVENT_RESPONSE_NONE;

        case MACOS_INJECT_FORKED:
            if ( is_target && !injector->parent_restored )
                return forked_parent(injector, info);
            return forked_child(injector, info);

        default:
            return VMI_EVENT_RESPONSE_NONE;
    }
}

static event_response_t user_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    macos_injector_t* injector = info->trap->data;

    (void)drakvuf;
    end_step(injector, info, user_step(injector, info));
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * A thread of the target that waits for a Mach message: one the kernel will resume in
 * ipc_mqueue_receive_continue() or mach_msg_receive_continue(). Interrupting that wait is harmless, every program retries
 * the receive; interrupting another kind of wait can make a program believe it is done.
 * The threads of a task are on a queue whose links, in thread.task_threads, point to the
 * threads themselves; the task is right behind its proc.
 */
static addr_t target_waiting_thread(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    addr_t process = 0;
    addr_t threads = 0;
    addr_t links = 0;
    addr_t continuation = 0;
    size_t proc_size = 0;

    if ( !drakvuf_find_process(injector->drakvuf, injector->target_pid, NULL, &process) ||
        !drakvuf_get_kernel_struct_size(injector->drakvuf, "proc", &proc_size) ||
        !drakvuf_get_kernel_struct_member_rva(injector->drakvuf, "task", "threads", &threads) ||
        !drakvuf_get_kernel_struct_member_rva(injector->drakvuf, "thread", "task_threads", &links) ||
        !drakvuf_get_kernel_struct_member_rva(injector->drakvuf, "thread", "continuation", &continuation) )
        return 0;

    addr_t head = process + proc_size + threads;
    addr_t thread = 0;
    if ( !target_memory(injector, info, head, &thread, sizeof(thread), false) )
        return 0;

    for (int i = 0; i < MACOS_MAX_THREADS && thread && thread != head; i++)
    {
        addr_t resume = 0;
        if ( !target_memory(injector, info, thread + continuation, &resume, sizeof(resume), false) )
            return 0;
        if ( resume && (resume == injector->receive_continuation[0] || resume == injector->receive_continuation[1]) )
            return thread;
        if ( !target_memory(injector, info, thread + links, &thread, sizeof(thread), false) )
            return 0;
    }

    return 0;
}

static event_response_t wake_step(macos_injector_t* injector, drakvuf_trap_info_t* info)
{
    if ( injector->wake_state == MACOS_WAKE_WANTED )
    {
        /*
         * A thread of another process, on entry to a Mach trap handler: in the kernel, with no
         * lock held and free to block. It is made to call thread_abort_safely(target thread) as
         * if the handler had done so first thing: the return address pushed is the handler itself.
         */
        if ( info->proc_data.pid <= 0 || info->proc_data.pid == injector->target_pid || (info->regs->cs_sel & 3) )
            return VMI_EVENT_RESPONSE_NONE;

        /* A thread another change is in progress in is left alone: the next one will do */
        if ( !own_thread(injector, info, MACOS_THREAD_WAKE) )
            return VMI_EVENT_RESPONSE_NONE;

        addr_t thread = target_waiting_thread(injector, info);
        addr_t return_address = info->trap->breakpoint.addr;
        addr_t stack = info->regs->rsp - 2 * sizeof(addr_t);

        if ( !thread || !target_memory(injector, info, stack, &return_address, sizeof(return_address), true) )
        {
            /* No thread that can be woken safely: look again later, the target is left alone */
            injector->wake_state = MACOS_WAKE_IDLE;
            injector->wake_deadline = g_get_monotonic_time() + MACOS_IDLE_SECONDS * G_USEC_PER_SEC;
            return VMI_EVENT_RESPONSE_NONE;
        }

        PRINT_DEBUG("[INJECTOR] No system call from PID %d: PID %d wakes its thread 0x%" PRIx64 ", which waits for a message\n",
            injector->target_pid, info->proc_data.pid, thread);

        memcpy(&injector->wake_regs, info->regs, sizeof(x86_registers_t));
        injector->wake_pid = info->proc_data.pid;
        injector->wake_tid = info->proc_data.tid;
        injector->wake_state = MACOS_WAKE_CALLING;

        drakvuf_keep_event_registers(injector->drakvuf, info);
        info->regs->rsp = stack;
        info->regs->rdi = thread;
        info->regs->rip = injector->wake_function;
        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }

    if ( injector->wake_state == MACOS_WAKE_CALLING && info->proc_data.pid == injector->wake_pid &&
        info->proc_data.tid == injector->wake_tid && info->regs->rsp == injector->wake_regs.rsp - sizeof(addr_t) )
    {
        /* Back from the call: the thread enters the handler as it was about to */
        PRINT_DEBUG("[INJECTOR] thread_abort_safely() returned %d\n", (int)info->regs->rax);
        drakvuf_keep_event_registers(injector->drakvuf, info);
        copy_gprs(info->regs, &injector->wake_regs);
        injector->wake_state = MACOS_WAKE_IDLE;
        injector->wakeups++;
        injector->wake_deadline = g_get_monotonic_time() + MACOS_IDLE_SECONDS * G_USEC_PER_SEC;

        /* The work may have finished while the call was in flight */
        if ( injector->parent_restored && injector->child_done )
            remove_trap(injector, &injector->wake_trap);
        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t wake_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    (void)drakvuf;
    /* Read before the step, which may remove this trap */
    macos_injector_t* injector = info->trap->data;
    end_step(injector, info, wake_step(injector, info));
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * The child of a fork() the target makes by itself comes back where its parent does: nothing would tell it from
 * the child of the injection.
 */
static bool is_fork(const x86_registers_t* regs)
{
    uint32_t number = regs->rax;
    if ( number == MACOS_SYS_SYSCALL )
        number = MACOS_SYSCALL_CLASS_UNIX | ((uint32_t)regs->rdi & ~MACOS_SYSCALL_CLASS_MASK);

    return number == MACOS_SYS_FORK || number == MACOS_SYS_VFORK;
}

static event_response_t syscall_entry_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    macos_injector_t* injector = info->trap->data;

    /*
     * This entry point is the clock: every process goes through it all the time. The target is
     * woken up while its first system call is awaited, and again while that system call is
     * awaited back in user mode: an idle program goes straight back to waiting for messages.
     */
    if ( info->proc_data.pid != injector->target_pid )
    {
        if ( (injector->step == MACOS_INJECT_WAIT_THREAD || injector->step == MACOS_INJECT_FORK) &&
            injector->wake_trap && injector->wake_state == MACOS_WAKE_IDLE && injector->wakeups < MACOS_MAX_WAKEUPS &&
            g_get_monotonic_time() > injector->wake_deadline )
            injector->wake_state = MACOS_WAKE_WANTED;
        return VMI_EVENT_RESPONSE_NONE;
    }

    if ( injector->step != MACOS_INJECT_WAIT_THREAD )
        return VMI_EVENT_RESPONSE_NONE;
    if ( injector->target_tid && info->proc_data.tid != injector->target_tid )
        return VMI_EVENT_RESPONSE_NONE;
    if ( is_fork(info->regs) )
        return VMI_EVENT_RESPONSE_NONE;

    /* SYSCALL has put the address of the next instruction in RCX; the page table is still the thread's own */
    addr_t return_addr = info->regs->rcx;
    uint8_t opcode[2] = { 0 };

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = return_addr - sizeof(opcode)
    );

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    bool is_syscall = VMI_SUCCESS == vmi_read(vmi, &ctx, sizeof(opcode), opcode, NULL) && opcode[0] == 0x0f && opcode[1] == 0x05;
    drakvuf_release_vmi(drakvuf);

    if ( !is_syscall )
        return VMI_EVENT_RESPONSE_NONE;

    drakvuf_trap_t* trap = g_malloc0(sizeof(drakvuf_trap_t));
    trap->type = BREAKPOINT;
    trap->name = "macos_injector_user";
    trap->cb = user_cb;
    trap->data = injector;
    trap->breakpoint.lookup_type = LOOKUP_DTB;
    trap->breakpoint.dtb = info->regs->cr3;
    trap->breakpoint.addr_type = ADDR_VA;
    trap->breakpoint.addr = return_addr;
    trap->ttl = UNLIMITED_TTL;

    if ( !drakvuf_add_trap(drakvuf, trap) )
    {
        /* Not fatal: the next system call of the thread is another chance */
        PRINT_DEBUG("[INJECTOR] Failed to trap 0x%" PRIx64 " in PID %d\n", return_addr, info->proc_data.pid);
        g_free(trap);
        return VMI_EVENT_RESPONSE_NONE;
    }

    PRINT_DEBUG("[INJECTOR] PID %d TID %u will return to 0x%" PRIx64 "\n", info->proc_data.pid, info->proc_data.tid, return_addr);
    injector->user_trap = trap;
    injector->syscall_addr = return_addr - sizeof(opcode);
    injector->target_tid = info->proc_data.tid;
    injector->step = MACOS_INJECT_FORK;
    if ( injector->wake_state == MACOS_WAKE_WANTED )
        injector->wake_state = MACOS_WAKE_IDLE;
    injector->wake_deadline = g_get_monotonic_time() + G_USEC_PER_SEC;

    /* The entry point is no longer needed. It is removed once the loop is over: this is its own callback. */
    return VMI_EVENT_RESPONSE_NONE;
}

static bool is_interrupted(drakvuf_t drakvuf, void* data __attribute__((unused)))
{
    return drakvuf_is_interrupted(drakvuf);
}

/*
 * Keeps the loop going until the thread borrowed for the wake-up is back, for MACOS_WAKE_WAIT_SECONDS at most:
 * drakvuf_loop stops only on this answer, so a thread that never comes back must not keep it going for good
 */
static bool wake_pending(drakvuf_t drakvuf, void* data)
{
    macos_injector_t* injector = data;
    return injector->wake_state != MACOS_WAKE_CALLING || g_get_monotonic_time() > injector->wake_wait_limit ||
        drakvuf_is_interrupted(drakvuf);
}

static void print_macos_injection_info(macos_injector_t* injector)
{
    const char* status = injector->rc == INJECTOR_SUCCEEDED ? "Success" : injector->rc == INJECTOR_TIMEOUTED ? "Timeout" : "Error";
    gint64 now = g_get_real_time();
    int64_t sec = now / G_USEC_PER_SEC;
    int64_t usec = now % G_USEC_PER_SEC;
    gchar* escaped = g_strescape(injector->file, NULL);

    switch (injector->format)
    {
        case OUTPUT_CSV:
            printf("inject,%" PRId64 ".%06" PRId64 ",%s,%d,\"%s\",%d\n", sec, usec,
                status, injector->target_pid, escaped, injector->child_pid);
            break;
        case OUTPUT_KV:
            printf("inject Time=%" PRId64 ".%06" PRId64 ",Status=%s,PID=%d,ProcessName=\"%s\",InjectedPid=%d\n",
                sec, usec, status, injector->target_pid, escaped, injector->child_pid);
            break;
        case OUTPUT_JSON:
            printf("{\"Plugin\":\"inject\",\"TimeStamp\":\"%" PRId64 ".%06" PRId64 "\",\"Status\":\"%s\",\"PID\":%d,"
                "\"ProcessName\":\"%s\",\"InjectedPid\":%d}\n", sec, usec, status,
                injector->target_pid, escaped, injector->child_pid);
            break;
        default:
            printf("[INJECT] TIME:%" PRId64 ".%06" PRId64 " STATUS:%s PID:%d FILE:\"%s\" INJECTED_PID:%d\n",
                sec, usec, status, injector->target_pid, escaped, injector->child_pid);
            break;
    }

    fflush(stdout);
    g_free(escaped);
}

/* A breakpoint of the injector in the kernel, at a virtual address; *trap stays NULL when it cannot be added */
static bool add_kernel_breakpoint(macos_injector_t* injector, drakvuf_trap_t** trap, const char* name,
    event_response_t (*cb)(drakvuf_t, drakvuf_trap_info_t*), addr_t addr)
{
    drakvuf_trap_t* new_trap = g_malloc0(sizeof(drakvuf_trap_t));
    new_trap->type = BREAKPOINT;
    new_trap->name = name;
    new_trap->cb = cb;
    new_trap->data = injector;
    new_trap->breakpoint.lookup_type = LOOKUP_KERNEL;
    new_trap->breakpoint.addr_type = ADDR_VA;
    new_trap->breakpoint.addr = addr;
    new_trap->ttl = UNLIMITED_TTL;

    if ( !drakvuf_add_trap(injector->drakvuf, new_trap) )
    {
        g_free(new_trap);
        return false;
    }

    *trap = new_trap;
    return true;
}

/* The traps every method needs: the system call entry point and the execve() handler */
static bool add_injection_traps(macos_injector_t* injector)
{
    reg_t lstar = 0;
    addr_t exec_handler = 0;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(injector->drakvuf);
    bool have_lstar = VMI_SUCCESS == vmi_get_vcpureg(vmi, &lstar, MSR_LSTAR, 0);
    drakvuf_release_vmi(injector->drakvuf);

    /* execve() is a wrapper around __mac_execve() in the kernel */
    if ( !have_lstar || !drakvuf_get_kernel_symbol_va(injector->drakvuf, "__mac_execve", &exec_handler) )
    {
        fprintf(stderr, "Failed to locate the system call entry point or the execve() handler\n");
        return false;
    }

    if ( !add_kernel_breakpoint(injector, &injector->exec_trap, "macos_injector_exec", exec_cb, exec_handler) )
    {
        fprintf(stderr, "Failed to trap the execve() handler\n");
        return false;
    }

    if ( !add_kernel_breakpoint(injector, &injector->syscall_entry_trap, "macos_injector_syscall_entry", syscall_entry_cb, lstar) )
    {
        fprintf(stderr, "Failed to trap the system call entry point\n");
        remove_trap(injector, &injector->exec_trap);
        return false;
    }

    return true;
}

/* Waking an idle target is optional: without these symbols the injector just waits */
static void add_wake_trap(macos_injector_t* injector)
{
    drakvuf_t drakvuf = injector->drakvuf;
    addr_t wake_handler = 0;

    if ( drakvuf_get_kernel_symbol_va(drakvuf, "thread_abort_safely", &injector->wake_function) &&
        drakvuf_get_kernel_symbol_va(drakvuf, "ipc_mqueue_receive_continue", &injector->receive_continuation[0]) &&
        drakvuf_get_kernel_symbol_va(drakvuf, "mach_msg2_trap", &wake_handler) )
        add_kernel_breakpoint(injector, &injector->wake_trap, "macos_injector_wake", wake_cb, wake_handler);

    /* The older trap, mach_msg_overwrite_trap(), has a continuation of its own */
    if ( !drakvuf_get_kernel_symbol_va(drakvuf, "mach_msg_receive_continue", &injector->receive_continuation[1]) )
        injector->receive_continuation[1] = 0;
    injector->wake_deadline = g_get_monotonic_time() + MACOS_IDLE_SECONDS * G_USEC_PER_SEC;
}

/* Runs the guest until the injection is over, then gives back everything it took */
static void run_injection(macos_injector_t* injector)
{
    drakvuf_t drakvuf = injector->drakvuf;

    if ( !drakvuf_is_interrupted(drakvuf) )
    {
        PRINT_DEBUG("[INJECTOR] Waiting for a system call of PID %d\n", injector->target_pid);
        drakvuf_loop(drakvuf, is_interrupted, NULL);
    }

    if ( SIGDRAKVUFTIMEOUT == drakvuf_is_interrupted(drakvuf) && injector->rc != INJECTOR_SUCCEEDED )
        injector->rc = INJECTOR_TIMEOUTED;

    /* A thread still in the call made for us must get its registers back before the trap goes */
    if ( injector->wake_state == MACOS_WAKE_CALLING )
    {
        injector->wake_wait_limit = g_get_monotonic_time() + MACOS_WAKE_WAIT_SECONDS * G_USEC_PER_SEC;
        drakvuf_loop(drakvuf, wake_pending, injector);
        if ( injector->wake_state == MACOS_WAKE_CALLING )
            fprintf(stderr, "[INJECTOR] PID %d TID %u did not come back from the call made to wake the target up\n",
                injector->wake_pid, injector->wake_tid);
    }

    /* An injection that was broken off still owns the threads it was changing */
    for (int i = 0; i < MACOS_THREADS; i++)
        hand_back_thread(injector, (macos_thread_t)i);

    remove_trap(injector, &injector->syscall_entry_trap);
    remove_trap(injector, &injector->user_trap);
    remove_trap(injector, &injector->exec_trap);
    remove_trap(injector, &injector->exec_ret_trap);
    remove_trap(injector, &injector->wake_trap);
}

/* writefile reads the host file, readfile writes it. Returns false when the arguments do not do. */
static bool open_host_file(const char* file, injection_method_t method, const char* binary_path, FILE** host)
{
    bool file_method = method == INJECT_METHOD_WRITE_FILE || method == INJECT_METHOD_READ_FILE;

    *host = NULL;

    if ( (method != INJECT_METHOD_EXECPROC && !file_method) || !file )
    {
        fprintf(stderr, "The methods supported for macOS guests are execproc, writefile and readfile, with a guest path\n");
        return false;
    }

    if ( !file_method )
        return true;

    if ( !binary_path || strlen(file) >= MACOS_FILE_PATH_MAX )
    {
        fprintf(stderr, "A host file is required, and a guest path shorter than %d characters\n", MACOS_FILE_PATH_MAX);
        return false;
    }

    *host = fopen(binary_path, method == INJECT_METHOD_WRITE_FILE ? "rb" : "wb");
    if ( !*host )
    {
        fprintf(stderr, "Failed to open the host file %s\n", binary_path);
        return false;
    }

    return true;
}

injector_status_t injector_start_app_on_macos(
    drakvuf_t drakvuf,
    vmi_pid_t pid,
    uint32_t tid,
    const char* file,
    injection_method_t method,
    output_format_t format,
    const char* binary_path,
    int args_count,
    const char** args,
    vmi_pid_t* injected_pid)
{
    FILE* host = NULL;

    if ( !open_host_file(file, method, binary_path, &host) )
        return INJECTOR_FAILED;

    macos_injector_t* injector = g_malloc0(sizeof(macos_injector_t));
    injector->method = method;
    injector->host_file = binary_path;
    injector->host = host;
    injector->fd = -1;
    injector->drakvuf = drakvuf;
    injector->target_pid = pid;
    injector->target_tid = tid;
    injector->requested_tid = tid;
    injector->file = file;
    injector->args_count = args_count;
    injector->args = args;
    injector->format = format;
    injector->step = MACOS_INJECT_WAIT_THREAD;
    injector->rc = INJECTOR_FAILED;

    if ( add_injection_traps(injector) )
    {
        add_wake_trap(injector);
        run_injection(injector);
        print_macos_injection_info(injector);
    }

    injector_status_t rc = injector->rc;
    if ( injected_pid )
        *injected_pid = rc == INJECTOR_SUCCEEDED ? injector->child_pid : 0;

    if ( injector->host )
        fclose(injector->host);

    g_free(injector);
    return rc;
}
