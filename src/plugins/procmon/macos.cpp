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

#include <inttypes.h>
#include <string>

#include "plugins/output_format.h"
#include "macos.h"

/* <spawn.h>: the new image replaces the caller, as execve() does */
#define MACOS_POSIX_SPAWN_SETEXEC 0x0040

/* Bounds on what is copied out of the guest for one event */
#define MACOS_MAX_ARGV 64
#define MACOS_MAX_COMMAND_LINE 4096

/*
 * A BSD system call handler is `int name(proc_t p, struct name_args *uap, int32_t *retval)`.
 * uap holds one 8-byte slot per argument, in the calling thread's uthread.
 */
bool macos_procmon::read_arguments(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t* values, size_t count)
{
    addr_t uap = drakvuf_get_function_argument(drakvuf, info, 2);

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = uap
    );

    return VMI_SUCCESS == vmi_read(vmi, &ctx, count * sizeof(uint64_t), values, nullptr);
}

std::string macos_procmon::read_string(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    std::string str;
    if (!addr)
        return str;

    char* cstr = drakvuf_read_ascii_str(drakvuf, info, addr);
    if (cstr)
    {
        str = cstr;
        g_free(cstr);
    }
    return str;
}

/* A NULL-terminated array of strings in the caller's memory (argv), joined with spaces. */
std::string macos_procmon::read_string_array(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    std::string joined;
    if (!addr)
        return joined;

    for (int i = 0; i < MACOS_MAX_ARGV && joined.size() < MACOS_MAX_COMMAND_LINE; i++)
    {
        addr_t item = 0;
        {
            auto vmi = vmi_lock_guard(drakvuf);
            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = info->regs->cr3,
                .addr = addr + i * sizeof(uint64_t)
            );

            if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &item))
                break;
        }
        if (!item)
            break;

        if (i)
            joined += " ";
        joined += this->read_string(drakvuf, info, item);
    }

    return joined;
}

void macos_procmon::track_exec(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t path, addr_t argv, addr_t pid_addr, bool replaces_caller)
{
    auto hook = this->createReturnHook<macos_exec_data>(info, &macos_procmon::exec_ret_cb, info->trap->name);
    if (!hook)
        return;

    auto params = libhook::GetTrapParams<macos_exec_data>(hook->trap_);
    params->setResultCallParams(drakvuf, info);
    params->image_path = this->read_string(drakvuf, info, path);
    params->command_line = this->read_string_array(drakvuf, info, argv);
    params->pid_addr = pid_addr;
    params->replaces_caller = replaces_caller;

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);
}

event_response_t macos_procmon::spawn_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int posix_spawn(proc_t ap, struct posix_spawn_args *uap, int32_t *retval)
    uap: pid_t *pid, const char *path, const struct _posix_spawn_args_desc *adesc, char **argv, char **envp
    */
    PRINT_DEBUG("[PROCMON] Callback: %s\n", info->trap->name);

    uint64_t args[5] = {0};
    if (!this->read_arguments(drakvuf, info, args, 5))
        return VMI_EVENT_RESPONSE_NONE;

    // adesc->attrp->psa_flags tells whether the caller itself becomes the new program
    uint16_t flags = 0;
    if (args[2])
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = args[2] + this->spawn_desc_attrp
        );

        addr_t attrp = 0;
        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &attrp) && attrp)
        {
            ctx.addr = attrp + this->spawnattr_flags;
            if (VMI_FAILURE == vmi_read_16(vmi, &ctx, &flags))
                flags = 0;
        }
    }

    this->track_exec(drakvuf, info, args[1], args[3], args[0], flags & MACOS_POSIX_SPAWN_SETEXEC);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_procmon::exec_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int __mac_execve(proc_t p, struct __mac_execve_args *uap, int32_t *retval)
    uap: char *fname, char **argp, char **envp, struct mac *mac_p
    */
    PRINT_DEBUG("[PROCMON] Callback: %s\n", info->trap->name);

    uint64_t args[2] = {0};
    if (!this->read_arguments(drakvuf, info, args, 2))
        return VMI_EVENT_RESPONSE_NONE;

    this->track_exec(drakvuf, info, args[0], args[1], 0, true);
    return VMI_EVENT_RESPONSE_NONE;
}

/* The proc the program runs in, or 0. *new_pid is set to 0 when it is not the PID of a child of the caller. */
static addr_t started_process(drakvuf_t drakvuf, drakvuf_trap_info_t* info, bool replaces_caller, int* new_pid)
{
    addr_t process = 0;
    bool found = *new_pid > 0 && drakvuf_find_process(drakvuf, *new_pid, nullptr, &process);

    // exec gives the program a new proc, which takes over the PID: the thread that returns here still belongs to the old one
    if (replaces_caller)
        return found ? process : info->proc_data.base_addr;

    // The PID was read in the memory of the caller, where another of its threads may have changed it
    vmi_pid_t parent = -1;
    if (found && drakvuf_get_process_ppid(drakvuf, process, &parent) && parent == info->proc_data.pid)
        return process;

    // A child that has ended already is not found: its PID is given as the caller has it
    if (found)
        *new_pid = 0;
    return 0;
}

event_response_t macos_procmon::exec_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_exec_data>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    // The handler returns an errno. On success posix_spawn() has stored the new PID at *pid.
    int error = (int)info->regs->rax;
    int new_pid = params->replaces_caller ? info->proc_data.pid : 0;

    if (!error && !params->replaces_caller && params->pid_addr)
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = params->pid_addr
        );

        uint32_t pid = 0;
        if (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &pid))
            new_pid = (int)pid;
    }

    /*
     * Once the program is started the kernel knows its executable and holds a copy of
     * its arguments, which is more reliable than the caller's strings read on entry:
     * those are relative paths, or sit on pages that were not in memory yet.
     */
    if (!error)
    {
        addr_t process = started_process(drakvuf, info, params->replaces_caller, &new_pid);
        if (process)
        {
            char* path = drakvuf_get_process_name(drakvuf, process, true);
            if (path && path[0] == '/')
                params->image_path = path;
            g_free(path);

            char* command_line = drakvuf_get_process_commandline(drakvuf, info, process);
            if (command_line && command_line[0])
                params->command_line = command_line;
            g_free(command_line);
        }
    }

    fmt::print(
        this->m_output_format,
        "procmon",
        drakvuf,
        info,
        keyval("ImagePathName", fmt::Estr(params->image_path)),
        keyval("CommandLine", fmt::Estr(params->command_line)),
        keyval("NewPid", fmt::Nval(new_pid)),
        keyval("ReplacesCaller", fmt::Nval((int)params->replaces_caller)),
        keyval("Error", fmt::Nval(error))
    );

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_procmon::fork_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int fork(proc_t parent_proc, struct fork_args *uap, int32_t *retval)
    */
    PRINT_DEBUG("[PROCMON] Callback: %s\n", info->trap->name);

    auto hook = this->createReturnHook<macos_fork_data>(info, &macos_procmon::fork_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = libhook::GetTrapParams<macos_fork_data>(hook->trap_);
    params->setResultCallParams(drakvuf, info);
    params->retval = drakvuf_get_function_argument(drakvuf, info, 3);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_procmon::fork_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_fork_data>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    int error = (int)info->regs->rax;
    int new_pid = 0;

    if (!error && params->retval)
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = params->retval
        );

        uint32_t pid = 0;
        if (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &pid))
            new_pid = (int)pid;
    }

    fmt::print(
        this->m_output_format,
        "procmon",
        drakvuf,
        info,
        keyval("NewPid", fmt::Nval(new_pid)),
        keyval("Error", fmt::Nval(error))
    );

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_procmon::exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int exit_with_reason(proc_t p, int rv, int *retval, boolean_t thread_can_terminate, boolean_t perf_notify,
        int jetsam_flags, struct os_reason *exit_reason)

    Every termination goes through it: exit(), a fatal signal, a memory-pressure kill.
    rv is a wait status: the exit code in bits 8-15, the terminating signal in bits 0-6.
    */
    PRINT_DEBUG("[PROCMON] Callback: %s\n", info->trap->name);

    addr_t process = drakvuf_get_function_argument(drakvuf, info, 1);
    uint32_t status = (uint32_t)drakvuf_get_function_argument(drakvuf, info, 2);

    vmi_pid_t exit_pid = info->proc_data.pid;
    if (process && process != info->proc_data.base_addr)
        drakvuf_get_process_pid(drakvuf, process, &exit_pid);

    fmt::print(
        this->m_output_format,
        "procmon",
        drakvuf,
        info,
        keyval("ExitPid", fmt::Nval((int)exit_pid)),
        keyval("ExitStatus", fmt::Nval((int)((status >> 8) & 0xff))),
        keyval("Signal", fmt::Nval((int)(status & 0x7f)))
    );

    return VMI_EVENT_RESPONSE_NONE;
}

/* <sys/signal.h>: the numbers are part of the ABI and have not changed since 4.4BSD */
static const char* const macos_signal_names[] =
{
    nullptr, "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT", "SIGFPE", "SIGKILL",
    "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGURG", "SIGSTOP", "SIGTSTP", "SIGCONT",
    "SIGCHLD", "SIGTTIN", "SIGTTOU", "SIGIO", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGINFO",
    "SIGUSR1", "SIGUSR2"
};

event_response_t macos_procmon::signal_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    static void psignal_internal(proc_t p, task_t task, thread_t thread, int flavor, int signum, os_reason_t signal_reason)

    Every signal is posted through it: kill(), pthread_kill(), the signals the kernel raises itself.
    The target is given as a process, or as one of its threads.
    */
    PRINT_DEBUG("[PROCMON] Callback: %s\n", info->trap->name);

    addr_t process = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t thread = drakvuf_get_function_argument(drakvuf, info, 3);
    int signum = (int)drakvuf_get_function_argument(drakvuf, info, 5);

    if (!process && thread && this->thread_t_tro && this->thread_ro_tro_proc)
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = thread + this->thread_t_tro
        );

        addr_t thread_ro = 0;
        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &thread_ro) && thread_ro)
        {
            ctx.addr = thread_ro + this->thread_ro_tro_proc;
            if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &process))
                process = 0;
        }
    }

    vmi_pid_t target_pid = -1;
    std::string target_name;
    if (process)
    {
        drakvuf_get_process_pid(drakvuf, process, &target_pid);
        char* name = drakvuf_get_process_name(drakvuf, process, true);
        if (name)
            target_name = name;
        g_free(name);
    }

    const char* signal_name = signum > 0 && signum < (int)(sizeof(macos_signal_names) / sizeof(macos_signal_names[0]))
        ? macos_signal_names[signum] : "";

    fmt::print(
        this->m_output_format,
        "procmon",
        drakvuf,
        info,
        keyval("TargetPID", fmt::Nval((int)target_pid)),
        keyval("TargetProcessName", fmt::Estr(target_name)),
        keyval("Signal", fmt::Nval(signum)),
        keyval("SignalStr", fmt::Rstr(std::string(signal_name)))
    );

    return VMI_EVENT_RESPONSE_NONE;
}

macos_procmon::macos_procmon(drakvuf_t drakvuf, const procmon_config* config, output_format_t output)
    : pluginex(drakvuf, output), spawn_desc_attrp(8), spawnattr_flags(0), thread_t_tro(0), thread_ro_tro_proc(0)
{
    (void)config;

    // struct _posix_spawn_args_desc { size_t attr_size; _posix_spawnattr_t attrp; ... }
    // struct _posix_spawnattr { short psa_flags; ... }
    addr_t offset = 0;
    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "_posix_spawn_args_desc", "attrp", &offset))
        this->spawn_desc_attrp = offset;
    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "_posix_spawnattr", "psa_flags", &offset))
        this->spawnattr_flags = offset;

    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "thread", "t_tro", &offset))
        this->thread_t_tro = offset;
    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "thread_ro", "tro_proc", &offset))
        this->thread_ro_tro_proc = offset;

    this->spawn_hook = createSyscallHook("posix_spawn", &macos_procmon::spawn_cb);
    if (!this->spawn_hook)
        PRINT_DEBUG("[PROCMON] Failed to hook posix_spawn\n");

    // execve() is a wrapper around __mac_execve(), so hooking the latter sees both
    this->mac_execve_hook = createSyscallHook("__mac_execve", &macos_procmon::exec_cb);
    if (!this->mac_execve_hook)
        PRINT_DEBUG("[PROCMON] Failed to hook __mac_execve\n");

    this->fork_hook = createSyscallHook("fork", &macos_procmon::fork_cb);
    if (!this->fork_hook)
        PRINT_DEBUG("[PROCMON] Failed to hook fork\n");

    this->exit_hook = createSyscallHook("exit_with_reason", &macos_procmon::exit_cb);
    if (!this->exit_hook)
        PRINT_DEBUG("[PROCMON] Failed to hook exit_with_reason\n");

    this->signal_hook = createSyscallHook("psignal_internal", &macos_procmon::signal_cb);
    if (!this->signal_hook)
        PRINT_DEBUG("[PROCMON] Failed to hook psignal_internal\n");
}
