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

#include <libdrakvuf/libdrakvuf.h>
#include <libvmi/libvmi.h>

#include "plugins/output_format.h"
#include "macos.h"

/* <sys/ptrace.h> */
#define MACOS_PT_TRACE_ME 0
#define MACOS_PT_SIGEXC 12
#define MACOS_PT_FORCEQUOTA 30
#define MACOS_PT_DENY_ATTACH 31

/* <sys/ptrace.h> of xnu */
static const char* macos_ptrace_request(int request)
{
    switch (request)
    {
        case 0:
            return "PT_TRACE_ME";
        case 1:
            return "PT_READ_I";
        case 2:
            return "PT_READ_D";
        case 3:
            return "PT_READ_U";
        case 4:
            return "PT_WRITE_I";
        case 5:
            return "PT_WRITE_D";
        case 6:
            return "PT_WRITE_U";
        case 7:
            return "PT_CONTINUE";
        case 8:
            return "PT_KILL";
        case 9:
            return "PT_STEP";
        case 10:
            return "PT_ATTACH";
        case 11:
            return "PT_DETACH";
        case 12:
            return "PT_SIGEXC";
        case 13:
            return "PT_THUPDATE";
        case 14:
            return "PT_ATTACHEXC";
        case 30:
            return "PT_FORCEQUOTA";
        case 31:
            return "PT_DENY_ATTACH";
        default:
            return "UNKNOWN";
    }
}

void macos_ptracemon::print_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* type, int pid)
{
    std::string target_name;
    addr_t target = 0;

    if (pid > 0 && drakvuf_find_process(drakvuf, pid, nullptr, &target))
    {
        char* name = drakvuf_get_process_name(drakvuf, target, true);
        if (name)
            target_name = name;
        g_free(name);
    }

    fmt::print(this->m_output_format, "ptracemon", drakvuf, info,
        keyval("Type", fmt::Rstr(type)),
        keyval("TargetPID", fmt::Nval(pid)),
        keyval("TargetProcessName", fmt::Estr(target_name))
    );
}

event_response_t macos_ptracemon::ptrace_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int ptrace(struct proc *p, struct ptrace_args *uap, int32_t *retval)
    uap: int req, pid_t pid, caddr_t addr, int data -- one 8-byte slot each
    */
    uint64_t args[2] = { 0 };
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = drakvuf_get_function_argument(drakvuf, info, 2)
        );

        if (VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(args), args, nullptr))
            return VMI_EVENT_RESPONSE_NONE;
    }

    // These are about the caller itself: the kernel does not look at the PID
    int request = (int)args[0];
    bool about_caller = request == MACOS_PT_TRACE_ME || request == MACOS_PT_SIGEXC ||
        request == MACOS_PT_FORCEQUOTA || request == MACOS_PT_DENY_ATTACH;
    this->print_info(drakvuf, info, macos_ptrace_request(request), about_caller ? 0 : (int)args[1]);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_ptracemon::task_for_pid_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    kern_return_t task_for_pid(struct task_for_pid_args *args)                                  Mach traps,
    kern_return_t debug_control_port_for_pid(struct debug_control_port_for_pid_args *args)      as is
    int task_read_for_pid(struct proc *p, struct task_read_for_pid_args *args, int *ret)       BSD system calls,
    int task_inspect_for_pid(struct proc *p, struct task_inspect_for_pid_args *args, int *ret) as is
    args: mach_port_name_t target_tport, int pid, user_addr_t t -- one 8-byte slot each
    */
    bool mach_trap = !strcmp(info->trap->name, "task_for_pid") || !strcmp(info->trap->name, "debug_control_port_for_pid");
    uint64_t args[2] = { 0 };
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = drakvuf_get_function_argument(drakvuf, info, mach_trap ? 1 : 2)
        );

        if (VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(args), args, nullptr))
            return VMI_EVENT_RESPONSE_NONE;
    }

    this->print_info(drakvuf, info, info->trap->name, (int)args[1]);
    return VMI_EVENT_RESPONSE_NONE;
}

macos_ptracemon::macos_ptracemon(drakvuf_t drakvuf, output_format_t output) : pluginex(drakvuf, output)
{
    ptrace_hook = createSyscallHook("ptrace", &macos_ptracemon::ptrace_cb);
    if (!ptrace_hook)
        PRINT_DEBUG("[PTRACEMON] Failed to hook ptrace\n");

    static const char* const task_port_traps[] = { "task_for_pid", "task_read_for_pid", "task_inspect_for_pid", "debug_control_port_for_pid" };
    for (const char* trap : task_port_traps)
    {
        auto hook = createSyscallHook(trap, &macos_ptracemon::task_for_pid_cb);
        if (hook)
            task_port_hooks.push_back(std::move(hook));
        else
            PRINT_DEBUG("[PTRACEMON] Failed to hook %s\n", trap);
    }
}
