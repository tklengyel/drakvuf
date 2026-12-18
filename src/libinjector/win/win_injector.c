/*********************IMPORTANT DRAKVUF LICENSE TERMS**********************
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

#include "win_injector.h"
#include "win_functions.h"
#include "methods/win_shellcode.h"
#include "methods/win_read_file.h"
#include "methods/win_write_file.h"
#include "methods/win_createproc.h"
#include "methods/win_shellexec.h"
#include "methods/win_terminate.h"
#include "methods/win_exitthread.h"

static bool injector_set_hijacked(injector_t injector, drakvuf_trap_info_t* info)
{
    if (!injector->target_tid)
    {
        uint32_t threadid = 0;
        if (!drakvuf_get_current_thread_id(injector->drakvuf, info, &threadid) || !threadid)
            return false;

        injector->target_tid = threadid;
    }

    injector->hijacked = true;

    return true;
}

static bool setup_int3_trap(injector_t injector, drakvuf_trap_info_t* info, addr_t bp_addr)
{
    injector->bp.type = BREAKPOINT;
    injector->bp.name = "entry";
    injector->bp.cb = injector_int3_cb;
    injector->bp.data = injector;
    injector->bp.breakpoint.lookup_type = LOOKUP_DTB;
    injector->bp.breakpoint.dtb = info->regs->cr3;
    injector->bp.breakpoint.addr_type = ADDR_VA;
    injector->bp.breakpoint.addr = bp_addr;
    injector->bp.ttl = UNLIMITED_TTL;
    injector->bp.ah_cb = NULL;

    if (!drakvuf_add_trap(injector->drakvuf, &injector->bp))
        return false;

    injector->bp_registered = true;
    return true;
}

/*
 * Own the hijacked thread for the whole injection (drakvuf_insert_exclusive_injection): other subscribers keep
 * observing it, but cannot change its registers or inject into it; with the active callback check enabled
 * (--enable-active-callback-check) their breakpoint callbacks are not run in it at all. Removed when inject()
 * returns, whatever the outcome.
 */
static bool injector_register_thread(drakvuf_t drakvuf, injector_t injector, drakvuf_trap_info_t* info)
{
    if (injector->injection_registered)
        return true;
    // Another injection is in progress in the thread, or a plugin's chain holds it: the caller waits for a later hit
    if (!drakvuf_insert_exclusive_injection(drakvuf, info, injector))
    {
        PRINT_DEBUG("Thread %u is busy (another injection or a plugin's chain), waiting for a later hit\n",
            info->proc_data.tid);
        return false;
    }
    injector->injection_registered = true;
    injector->injection_reg_pid = info->proc_data.pid;
    injector->injection_reg_tid = info->proc_data.tid;
    return true;
}

/* The registers of an injection step could not be set at all: the injection ends with an error */
static void injector_step_failed(drakvuf_t drakvuf, injector_t injector)
{
    injector->rc = INJECTOR_FAILED;
    drakvuf_remove_trap(drakvuf, &injector->bp, NULL);
    injector->bp_registered = false;
    drakvuf_interrupt(drakvuf, SIGDRAKVUFERROR);
}

static event_response_t mem_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    (void)drakvuf;
    injector_t injector = info->trap->data;
    base_injector_t base_injector = &injector->base_injector;

    if ( info->proc_data.pid != injector->target_pid || ( injector->target_tid && (uint32_t)info->proc_data.tid != injector->target_tid ))
    {
        PRINT_DEBUG("MemX received but PID:TID (%u:%u) doesn't match target process (%u:%u)\n",
            info->proc_data.pid, info->proc_data.tid, injector->target_pid, injector->target_tid);
        return 0;
    }

    PRINT_DEBUG("MemX at 0x%lx\n", info->regs->rip);

    /* We might have already hijacked a thread on another vCPU */
    if (injector->hijacked)
        return 0;

    /*
     * The first injected call starts here on 32-bit guests: own the thread from now on (see injector_int3_cb), or
     * wait for a later access while another injection or a plugin's chain holds it
     */
    if (!injector_register_thread(drakvuf, injector, info))
        return 0;

    free_memtraps(injector);

    if (!setup_int3_trap(injector, info, info->regs->rip))
    {
        fprintf(stderr, "Failed to trap return location of injected function call @ 0x%lx!\n",
            info->regs->rip);
        return 0;
    }

    if (!injector_set_hijacked(injector, info))
        return 0;

    // The step changes info->regs itself
    drakvuf_keep_event_registers(drakvuf, info);
    const injector_step_t step = base_injector->step;
    event_response_t event;
    switch (injector->method)
    {
        case INJECT_METHOD_READ_FILE: // UNTESTED on 32bit
        {
            event = handle_readfile_x64(drakvuf, info);
            break;
        }
        case INJECT_METHOD_WRITE_FILE:
        {
            event = handle_writefile(drakvuf, info);
            break;
        }
        case INJECT_METHOD_CREATEPROC:
        {
            event = handle_createproc(drakvuf, info);
            break;
        }
        case INJECT_METHOD_SHELLEXEC:
        {
            event = handle_shellexec(drakvuf, info);
            break;
        }
        default:
        {
            fprintf(stderr, "This method is not implemented for 32bit\n");
            drakvuf_remove_trap(drakvuf, info->trap, NULL);
            drakvuf_interrupt(drakvuf, SIGDRAKVUFERROR);
            event = VMI_EVENT_RESPONSE_NONE;
            break;
        }
    }

    if (DRAKVUF_MUTATE_FAILED == injector_step_done(drakvuf, info, base_injector, step, event, true))
        injector_step_failed(drakvuf, injector);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t wait_for_crash_of_target_process(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    injector_t injector = info->trap->data;

    vmi_pid_t crashed_pid = 0;
    if (drakvuf_is_crashreporter(drakvuf, info, &crashed_pid) && crashed_pid == injector->target_pid)
    {
        injector->rc = INJECTOR_FAILED;
        injector->detected = false;

        drakvuf_interrupt(drakvuf, SIGDRAKVUFCRASH);
    }

    return 0;
}

static event_response_t setup_usermode_trap_x64(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /**
     * For 64-bit Windows we use the trapframe approach, where we read
     * the saved RIP from the stack trap frame and breakpoint it.
     * When this address is hit, we hijack the flow and afterwards return
     * the registers to the original values, thus the process continues to run.
     */
    injector_t injector = info->trap->data;

    if ((info->regs->rsp & VMI_BIT_MASK(0, 62)) == info->regs->cr3)
    {
        /**
         * CR3 update doesn't mean that our trap frame is valid.
         * When KVAS (Windows KPTI implementation) is enabled for the process,
         * CR3 is switched very early in the KiSystemCall64Shadow routine,
         * even before kernel stack pointer is properly set. So if our target
         * thread just switched from user mode to kernel mode, we will get an
         * invalid trap frame.
         *
         * Prologue of KiSystemCall64Shadow uses RSP to set CR3 from
         * GS:[KPRCB::KernelDirectoryTableBase]. It's an implementation detail,
         * but that prologue is probably written in assembly and doesn't change
         * across Windows kernel versions. We can use RSP==CR3 as an indicator
         * that our target thread just made a system call and it's better to
         * wait for another CR3 change.
         */
        PRINT_DEBUG("Early syscall CR3 change, trapframe not yet valid, waiting for another one.\n");
        return 0;
    }

    addr_t thread = drakvuf_get_current_thread(drakvuf, info);
    if (!thread)
    {
        PRINT_DEBUG("Failed to find current thread\n");
        return 0;
    }

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    addr_t trapframe = 0;
    status_t status;

    status = vmi_read_addr_va(vmi,
            thread + injector->offsets[KTHREAD_TRAPFRAME],
            0, &trapframe);

    if (status == VMI_FAILURE || !trapframe)
    {
        PRINT_DEBUG("setup_usermode_trap: failed to read trapframe (0x%lx)\n", trapframe);
        goto done;
    }

    addr_t bp_addr;
    status = vmi_read_addr_va(vmi,
            trapframe + injector->offsets[KTRAP_FRAME_RIP],
            0, &bp_addr);

    if (status == VMI_FAILURE || !bp_addr)
    {
        PRINT_DEBUG("Failed to read RIP from trapframe or RIP is NULL!\n");
        goto done;
    }

    if (VMI_GET_BIT(bp_addr, 47))
    {
        PRINT_DEBUG("Got return address from kernel address space, waiting for another one.\n");
        goto done;
    }

    if (setup_int3_trap(injector, info, bp_addr))
    {
        PRINT_DEBUG("Got return address 0x%lx from trapframe and it's now trapped!\n", bp_addr);
        // Unsubscribe from the CR3 trap
        drakvuf_remove_trap(drakvuf, info->trap, NULL);
    }
    else
        fprintf(stderr, "Failed to trap trapframe return address\n");

done:
    drakvuf_release_vmi(drakvuf);
    return 0;
}

static event_response_t setup_usermode_trap_x86(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /**
     * For 32-bit Windows we use memory traps on user space.
     * Trap frame method is unreliable because in 32-bit Windows
     * most syscalls exit in common point: KiFastSystemCallRet
     * which may interfere with apicalls made by injector methods,
     * trapping them in the middle of the call. As KiFastSystemCallRet
     * is in User/Supervisor part of ntdll, we can solve this by
     * trapping on User-only pages.
     */
    injector_t injector = info->trap->data;

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);

    drakvuf_pause(drakvuf);

    GSList* va_pages = vmi_get_va_pages(vmi, info->regs->cr3);
    GSList* loop = va_pages;
    while (loop)
    {
        page_info_t* page = loop->data;
        if (page->vaddr < 0x80000000 && USER_SUPERVISOR(page->x86_pae.pte_value))
        {
            drakvuf_trap_t* new_trap = g_try_malloc0(sizeof(drakvuf_trap_t));
            new_trap->type = MEMACCESS;
            new_trap->cb = mem_callback;
            new_trap->data = injector;
            new_trap->ttl = UNLIMITED_TTL;
            new_trap->ah_cb = NULL;
            new_trap->memaccess.access = VMI_MEMACCESS_X;
            new_trap->memaccess.type = POST;
            new_trap->memaccess.gfn = page->paddr >> 12;
            if ( drakvuf_add_trap(injector->drakvuf, new_trap) )
                injector->memtraps = g_slist_prepend(injector->memtraps, new_trap);
            else
                g_free(new_trap);
        }
        g_free(page);
        loop = loop->next;
    }
    g_slist_free(va_pages);

    // Unsubscribe from the CR3 trap
    drakvuf_remove_trap(drakvuf, info->trap, NULL);

    drakvuf_resume(drakvuf);

    drakvuf_release_vmi(drakvuf);
    return 0;
}

static event_response_t wait_for_target_process_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    injector_t injector = info->trap->data;

    PRINT_DEBUG("CR3 changed to 0x%" PRIx64 ". PID: %u PPID: %u TID: %u\n",
        info->regs->cr3, info->proc_data.pid, info->proc_data.ppid, info->proc_data.tid);

    if (info->proc_data.pid != injector->target_pid)
        return 0;

    if (injector->target_tid && injector->target_tid != (uint32_t)info->proc_data.tid)
        return 0;
    /*
     * At this point the process is still in kernel mode, so
     * we need to trap when it enters into user mode.
     * For this we use different mechanisms on 32-bit and 64-bit.
     * The reason for this is that the same methods are not equally
     * reliable.
     */
    if (!injector->is32bit)
    {
        return setup_usermode_trap_x64(drakvuf, info);
    }
    else
    {
        return setup_usermode_trap_x86(drakvuf, info);
    }
}

bool check_int3_trap(injector_t injector, drakvuf_trap_info_t* info)
{
    PRINT_DEBUG("INT3 Callback @ 0x%lx. CR3 0x%lx. vcpu %i. TID %u\n",
        info->regs->rip, info->regs->cr3, info->vcpu, info->proc_data.tid);

    if ( info->proc_data.pid != injector->target_pid )
    {
        PRINT_DEBUG("INT3 received but '%s' PID (%u) doesn't match target process (%u)\n",
            info->proc_data.name, info->proc_data.pid, injector->target_pid);
        return false;
    }

    if (info->regs->rip != info->trap->breakpoint.addr)
        return false;

    if (injector->target_tid && (uint32_t)info->proc_data.tid != injector->target_tid)
    {
        PRINT_DEBUG("INT3 received but '%s' TID (%u) doesn't match target process (%u)\n",
            info->proc_data.name, info->proc_data.tid, injector->target_tid);
        return false;
    }

    if (injector->target_rsp && info->regs->rsp <= injector->target_rsp)
    {
        PRINT_DEBUG("INT3 received but RSP (0x%lx) doesn't match target rsp (0x%lx)\n",
            info->regs->rsp, injector->target_rsp);
        return false;
    }
    return true;
}

event_response_t injector_int3_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    injector_t injector = info->trap->data;
    base_injector_t base_injector = &injector->base_injector;

    if (!check_int3_trap(injector, info))
        return VMI_EVENT_RESPONSE_NONE;

    /*
     * Own the thread before hijacking it. Another injection (a plugin's injected call) or a plugin's chain holds it
     * right now: do not hijack it in the middle of that, wait for a later hit.
     */
    if (!injector_register_thread(drakvuf, injector, info))
        return VMI_EVENT_RESPONSE_NONE;

    // Without a thread given by the user, the first free one that gets here is taken: the thread is pinned only now
    if (!injector_set_hijacked(injector, info))
        return 0;

    // The step changes info->regs itself
    drakvuf_keep_event_registers(drakvuf, info);
    const injector_step_t step = base_injector->step;
    event_response_t event;
    switch (injector->method)
    {
        case INJECT_METHOD_READ_FILE:
        {
            event = handle_readfile_x64(drakvuf, info);
            break;
        }
        case INJECT_METHOD_WRITE_FILE:
        {
            event = handle_writefile(drakvuf, info);
            break;
        }
        case INJECT_METHOD_CREATEPROC:
        {
            event = handle_createproc(drakvuf, info);
            break;
        }
        case INJECT_METHOD_SHELLEXEC:
        {
            event = handle_shellexec(drakvuf, info);
            break;
        }
        case INJECT_METHOD_SHELLCODE:
        {
            event = handle_win_shellcode(drakvuf, info);
            break;
        }
        case INJECT_METHOD_TERMINATEPROC:
        {
            event = handle_win_terminate(drakvuf, info);
            break;
        }
        case INJECT_METHOD_EXITTHREAD:
        {
            event = handle_win_exitthread(drakvuf, info);
            break;
        }
        default:
        {
            fprintf(stderr, "This method is not implemented for 64bit\n");
            drakvuf_remove_trap(drakvuf, info->trap, NULL);
            drakvuf_interrupt(drakvuf, SIGDRAKVUFERROR);
            event = VMI_EVENT_RESPONSE_NONE;
            break;
        }
    }

    if (!injector->hijacked)
        return 0;

    if (DRAKVUF_MUTATE_FAILED == injector_step_done(drakvuf, info, base_injector, step, event, true))
        injector_step_failed(drakvuf, injector);
    return VMI_EVENT_RESPONSE_NONE;

}

static bool is_interrupted(drakvuf_t drakvuf, void* data __attribute__((unused)))
{
    return drakvuf_is_interrupted(drakvuf);
}

static bool inject(drakvuf_t drakvuf, injector_t injector)
{
    injector->hijacked = 0;

    drakvuf_trap_t trap =
    {
        .type = REGISTER,
        .regaccess.type = CR3,
        .cb = wait_for_target_process_cb,
        .data = injector,
    };
    if (!drakvuf_add_trap(drakvuf, &trap))
        return false;

    drakvuf_trap_t trap_crashreporter =
    {
        .type = REGISTER,
        .regaccess.type = CR3,
        .cb = wait_for_crash_of_target_process,
        .data = injector,
    };
    if (!drakvuf_add_trap(drakvuf, &trap_crashreporter))
        return false;

    if (!drakvuf_is_interrupted(drakvuf))
    {
#ifdef DRAKVUF_DEBUG
        const char* method = injector->method == INJECT_METHOD_TERMINATEPROC ? "termination" : ( injector->method == INJECT_METHOD_EXITTHREAD ? "exitthread" : "injection");
#endif
        PRINT_DEBUG("Starting %s loop\n", method);
        drakvuf_loop(drakvuf, is_interrupted, NULL);
        PRINT_DEBUG("Finished %s loop\n", method);
    }

    if (SIGDRAKVUFTIMEOUT == drakvuf_is_interrupted(drakvuf))
        injector->rc = INJECTOR_TIMEOUTED;

    if (injector->injection_registered)
    {
        drakvuf_trap_info_t reg_info = { 0 };
        reg_info.proc_data.pid = injector->injection_reg_pid;
        reg_info.proc_data.tid = injector->injection_reg_tid;
        drakvuf_remove_exclusive_injection(drakvuf, &reg_info, injector);
        injector->injection_registered = false;
    }

    free_memtraps(injector);
    remove_createproc_wait_trap(injector);
    drakvuf_remove_trap(drakvuf, &injector->bp, NULL);
    injector->bp_registered = false;

    drakvuf_remove_trap(drakvuf, &trap, NULL);
    drakvuf_remove_trap(drakvuf, &trap_crashreporter, NULL);

    return true;
}

static bool initialize_injector_functions(drakvuf_t drakvuf, injector_t injector, const char* file)
{
    addr_t eprocess_base = 0;
    if ( !drakvuf_find_process(drakvuf, injector->target_pid, NULL, &eprocess_base) )
    {
        fprintf(stderr, "Process not found\n");
        return false;
    }

    if (!injector->is32bit)
    {
        // Get the offsets from the Rekall profile
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_KTHREAD", "TrapFrame", &injector->offsets[KTHREAD_TRAPFRAME]))
            PRINT_DEBUG("Failed to find _KTHREAD:TrapFrame.\n");

        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_KTRAP_FRAME", "Rip", &injector->offsets[KTRAP_FRAME_RIP]))
            PRINT_DEBUG("Failed to find _KTRAP_FRAME:Rip.\n");
    }

    PRINT_DEBUG("Initializing function addresses\n");
    switch (injector->method)
    {
        case INJECT_METHOD_CREATEPROC:
        {
            injector->resume_thread = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "ResumeThread", injector->global_search);
            if (!injector->resume_thread) return false;
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "CreateProcessW", injector->global_search);
            break;
        }
        case INJECT_METHOD_TERMINATEPROC:
        {
            injector->open_process = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "OpenProcess", injector->global_search);
            if (!injector->open_process) return false;
            injector->exit_process = get_function_va(drakvuf, eprocess_base, "ntdll.dll", "RtlExitUserProcess", injector->global_search);
            if (!injector->exit_process) return false;
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "CreateRemoteThread", injector->global_search);
            break;
        }
        case INJECT_METHOD_EXITTHREAD:
        {
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "ntdll.dll", "RtlExitUserThread", injector->global_search);
            break;
        }
        case INJECT_METHOD_SHELLEXEC:
        {
            injector->close_handle = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "CloseHandle", injector->global_search);
            if (!injector->close_handle) return false;
            injector->get_process_id = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "GetProcessId", injector->global_search);
            if (!injector->get_process_id) return false;
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "shell32.dll", "ShellExecuteExW", injector->global_search);
            break;
        }
        case INJECT_METHOD_SHELLCODE:
        {
            // Read shellcode from a file
            if ( !load_file_to_memory(&injector->payload, &injector->payload_size, file) )
            {
                PRINT_DEBUG("Could not load file to memory\n");
                return false;
            }

            injector->memset = get_function_va(drakvuf, eprocess_base, "ntdll.dll", "memset", injector->global_search);
            if (!injector->memset) return false;
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "VirtualAlloc", injector->global_search);
            break;
        }
        case INJECT_METHOD_WRITE_FILE:
        {
            injector->write_file = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "WriteFile", injector->global_search);
            if (!injector->write_file) return false;
            goto file_methods_init;
        }
        case INJECT_METHOD_READ_FILE:
        {
            injector->read_file = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "ReadFile", injector->global_search);
            if (!injector->read_file) return false;
            goto file_methods_init;
        }
file_methods_init:
        {
            injector->payload_size = FILE_BUF_SIZE;

            injector->memset = get_function_va(drakvuf, eprocess_base, "ntdll.dll", "memset", injector->global_search);
            if (!injector->memset) return false;
            injector->create_file = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "CreateFileW", injector->global_search);
            if (!injector->create_file) return false;
            injector->expand_env = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "ExpandEnvironmentStringsW", injector->global_search);
            if (!injector->expand_env) return false;


            injector->close_handle = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "CloseHandle", injector->global_search);
            if (!injector->close_handle) return false;
            injector->exec_func = get_function_va(drakvuf, eprocess_base, "kernel32.dll", "VirtualAlloc", injector->global_search);
            break;
        }
        default:
        {
            PRINT_DEBUG("Should not be here");
            assert(false);
        }
    }

    return injector->exec_func != 0;
}

static char* join_shellexec_args(int args_count, const char** args)
{
    if (args_count <= 0 || !args)
        return NULL;

    GString* joined = g_string_new(args[0]);
    for (int i = 1; i < args_count; i++)
    {
        g_string_append_c(joined, ' ');
        g_string_append(joined, args[i]);
    }
    return g_string_free(joined, FALSE);
}

static bool init_shellexec_args(int args_count, const char** args, char** out_args, unicode_string_t** out_args_us)
{
    if (args_count <= 0)
        return true;

    char* joined = join_shellexec_args(args_count, args);
    unicode_string_t* joined_us = convert_utf8_to_utf16(joined);
    if (!joined_us)
    {
        PRINT_DEBUG("Unable to convert shellexec args from utf8 to utf16\n");
        g_free(joined);
        return false;
    }

    *out_args = joined;
    *out_args_us = joined_us;
    return true;
}

injector_t initialize_injector(
    drakvuf_t drakvuf,
    vmi_pid_t pid,
    uint32_t tid,
    const char* file,
    const char* cwd,
    injection_method_t method,
    const char* binary_path,
    const char* target_process,
    bool break_loop_on_detection,
    bool global_search,
    bool wait_for_exit,
    int args_count,
    const char** args,
    const char* shellexec_verb
)
{
    unicode_string_t* target_file_us = convert_utf8_to_utf16(file);
    unicode_string_t* cwd_us = NULL;
    unicode_string_t* shellexec_verb_us = NULL;
    unicode_string_t* shellexec_args_us = NULL;
    char* shellexec_args = NULL;

    if (!target_file_us)
    {
        PRINT_DEBUG("Unable to convert file path from utf8 to utf16\n");
        goto error;
    }

    if (cwd)
    {
        cwd_us = convert_utf8_to_utf16(cwd);
        if (!cwd_us)
        {
            PRINT_DEBUG("Unable to convert cwd from utf8 to utf16\n");
            goto error;
        }
    }

    if (shellexec_verb)
    {
        shellexec_verb_us = convert_utf8_to_utf16(shellexec_verb);
        if (!shellexec_verb_us)
        {
            PRINT_DEBUG("Unable to convert shellexecex verb from utf8 to utf16\n");
            goto error;
        }
    }

    if (!init_shellexec_args(args_count, args, &shellexec_args, &shellexec_args_us))
    {
        goto error;
    }

    injector_t injector = (injector_t)g_try_malloc0(sizeof(struct injector));
    if (!injector)
    {
        goto error;
    }

    injector->drakvuf = drakvuf;
    injector->target_pid = pid;
    injector->target_tid = tid;
    injector->target_file_us = target_file_us;
    injector->cwd_us = cwd_us;
    injector->shellexec_verb_us = shellexec_verb_us;
    injector->shellexec_args_us = shellexec_args_us;
    injector->shellexec_args = shellexec_args;
    injector->method = method;
    injector->global_search = global_search;
    injector->wait_for_exit = wait_for_exit;
    injector->binary_path = binary_path;
    injector->target_process = target_process;
    injector->is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);
    injector->break_loop_on_detection = break_loop_on_detection;
    injector->error_code.valid = false;
    injector->error_code.code = -1;
    injector->error_code.string = "<UNKNOWN>";
    injector->base_injector.step = STEP1;
    injector->base_injector.step_override = false;
    return injector;

error:
    vmi_free_unicode_str(target_file_us);
    vmi_free_unicode_str(cwd_us);
    vmi_free_unicode_str(shellexec_verb_us);
    vmi_free_unicode_str(shellexec_args_us);
    g_free(shellexec_args);
    return NULL;
}

injector_status_t injector_start_app_on_win(
    drakvuf_t drakvuf,
    vmi_pid_t pid,
    uint32_t tid,
    const char* file,
    const char* cwd,
    injection_method_t method,
    output_format_t format,
    const char* binary_path,
    const char* target_process,
    bool break_loop_on_detection,
    injector_t* to_be_freed_later,
    bool global_search,
    bool wait_for_exit,
    int args_count,
    const char** args,
    const char* shellexec_verb,
    vmi_pid_t* injected_pid)
{
    injector_status_t rc = 0;
    PRINT_DEBUG("Target PID %u to start '%s'\n", pid, file);

    injector_t injector = initialize_injector(
            drakvuf,
            pid,
            tid,
            file,
            cwd,
            method,
            binary_path,
            target_process,
            break_loop_on_detection,
            global_search,
            wait_for_exit,
            args_count,
            args,
            shellexec_verb);
    if (!injector)
    {
        PRINT_DEBUG("Error during injector initialization\n");
        return 0;
    }

    if (!initialize_injector_functions(drakvuf, injector, file))
    {
        PRINT_DEBUG("Unable to initialize injector functions\n");
        injector->result = INJECT_RESULT_INIT_FAIL;
        print_win_injection_info(format, file, injector);
        free_injector(injector);
        return 0;
    }

    if (inject(drakvuf, injector) && injector->rc == INJECTOR_SUCCEEDED)
    {
        injector->result = INJECT_RESULT_SUCCESS;
        print_win_injection_info(format, file, injector);
    }
    else
    {
        if (SIGDRAKVUFTIMEOUT == drakvuf_is_interrupted(drakvuf))
        {
            PRINT_DEBUG("Injection timeout\n");
            injector->result = INJECT_RESULT_TIMEOUT;
            print_win_injection_info(format, file, injector);
        }
        else if (SIGDRAKVUFCRASH == drakvuf_is_interrupted(drakvuf))
        {
            PRINT_DEBUG("Target process crash detected\n");
            injector->result = INJECT_RESULT_CRASH;
            print_win_injection_info(format, file, injector);
        }
        else if (injector->error_code.valid)
        {
            PRINT_DEBUG("Injection failed with error '%s' (%d)\n",
                injector->error_code.string,
                injector->error_code.code);
            injector->result = INJECT_RESULT_ERROR_CODE;
            print_win_injection_info(format, file, injector);
        }
        else
        {
            PRINT_DEBUG("Injection premature break\n");
            injector->result = INJECT_RESULT_PREMATURE;
            print_win_injection_info(format, file, injector);
        }
    }

    rc = injector->rc;
    if (injected_pid)
        *injected_pid = injector->pid;
    PRINT_DEBUG("Finished with injection. Ret: %i.\n", rc);

    switch (method)
    {
        case INJECT_METHOD_CREATEPROC:
            if ( break_loop_on_detection )
                if ( injector->resumed && injector->detected )
                {
                    free_injector(injector);
                }
                else
                {
                    *to_be_freed_later = injector;
                }
            else
                free_injector(injector);
            break;
        default:
            free_injector(injector);
            break;
    }

    return rc;
}

void injector_terminate_on_win(drakvuf_t drakvuf,
    vmi_pid_t injection_pid,
    uint32_t injection_tid,
    vmi_pid_t pid)
{
    injector_t injector = (injector_t)g_try_malloc0(sizeof(struct injector));
    if ( !injector )
        return;

    PRINT_DEBUG("Target PID %u to terminate %u\n", injection_pid, pid);
    drakvuf_interrupt(drakvuf, 0); // clean

    injector->method = INJECT_METHOD_TERMINATEPROC;
    injector->drakvuf = drakvuf;
    injector->target_pid = injection_pid;
    injector->target_tid = injection_tid;
    injector->is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);
    injector->terminate_pid = pid;
    injector->base_injector.step_override = false;
    injector->base_injector.step = STEP1;

    if (!initialize_injector_functions(drakvuf, injector, NULL))
    {
        PRINT_DEBUG("Unable to initialize injector functions\n");
        free_injector(injector);
        return;
    }

    inject(drakvuf, injector);
    PRINT_DEBUG("Finished with termination. Ret: %i.\n", injector->rc);

    free_injector(injector);
}

void injector_exitthread_on_win(drakvuf_t drakvuf,
    vmi_pid_t injection_pid,
    uint32_t injection_tid)
{
    injector_t injector = (injector_t)g_try_malloc0(sizeof(struct injector));
    if ( !injector )
        return;

    PRINT_DEBUG("Target PID %u to terminate TID %u\n", injection_pid, injection_tid);
    drakvuf_interrupt(drakvuf, 0); // clean

    injector->method = INJECT_METHOD_EXITTHREAD;
    injector->drakvuf = drakvuf;
    injector->target_pid = injection_pid;
    injector->target_tid = injection_tid;
    injector->is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);
    injector->base_injector.step_override = false;
    injector->base_injector.step = STEP1;

    if (!initialize_injector_functions(drakvuf, injector, NULL))
    {
        PRINT_DEBUG("Unable to initialize injector functions\n");
        free_injector(injector);
        return;
    }

    inject(drakvuf, injector);
    PRINT_DEBUG("Finished with termination. Ret: %i.\n", injector->rc);

    // e.g. after a timeout: the trap must not outlive the injector
    remove_exit_wait_trap(injector);
    free_injector(injector);
}
