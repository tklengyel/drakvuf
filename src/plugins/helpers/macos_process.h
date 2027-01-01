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
#pragma once

#include <libvmi/libvmi.h>

#include "../plugins.h"
#include "vmi_lock_guard.h"

/* <sys/proc_internal.h> */
#define MACOS_P_LEXIT 0x00000008
#define MACOS_P_REF_SHADOW 0x20

/*
 * How a process of a macOS guest ends. exit(), a fatal signal and a memory-pressure kill go through
 * exit_with_reason(), which sets P_LEXIT. A process whose last thread ends itself does not: it goes
 * straight to proc_exit(), and so does a proc that an exec leaves behind. execve() runs the program in
 * a new proc with the same PID; the old one ends when it succeeds, the new one when it fails. The
 * kernel marks the one that is not the process with P_REF_SHADOW. A posix_spawn() that fails once it has
 * made the child ends it with exit_with_reason(), and marks it with p_posix_spawn_failed: it never ran.
 */
class macos_process_end
{
public:
    bool init(drakvuf_t drakvuf)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "proc", "p_posix_spawn_failed", &p_posix_spawn_failed))
            p_posix_spawn_failed = 0;
        return drakvuf_get_kernel_struct_member_rva(drakvuf, "proc", "p_lflag", &p_lflag) && find_refcount(drakvuf);
    }

    /* On entry of exit_with_reason(): the process is the child of a posix_spawn() that failed */
    bool never_ran(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t process) const
    {
        uint8_t failed = 0;
        if (!p_posix_spawn_failed)
            return false;

        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = process + p_posix_spawn_failed
        );
        return VMI_SUCCESS == vmi_read_8(vmi, &ctx, &failed) && failed;
    }

    /* On entry of proc_exit(): the process ends here, and exit_with_reason() was not told */
    bool ends_unannounced(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t process) const
    {
        uint32_t flags = 0;
        uint32_t references = 0;

        auto vmi = vmi_lock_guard(drakvuf);
        return read_32(vmi, info, process + p_lflag, &flags) && !(flags & MACOS_P_LEXIT) &&
            read_32(vmi, info, process + p_refcount, &references) && !(references & MACOS_P_REF_SHADOW);
    }

private:
    addr_t p_lflag = 0;
    addr_t p_refcount = 0;
    addr_t p_posix_spawn_failed = 0;

    /* Some profiles have no atomic members: uint32_t p_ladvflag, p_refcount, p_waitref; int32_t p_childrencnt */
    bool find_refcount(drakvuf_t drakvuf)
    {
        addr_t before = 0;
        addr_t after = 0;
        if (drakvuf_get_kernel_struct_member_rva(drakvuf, "proc", "p_refcount", &p_refcount))
            return true;
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "proc", "p_ladvflag", &before) ||
            !drakvuf_get_kernel_struct_member_rva(drakvuf, "proc", "p_childrencnt", &after) ||
            after != before + 3 * sizeof(uint32_t))
            return false;
        p_refcount = before + sizeof(uint32_t);
        return true;
    }

    static bool read_32(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr, uint32_t* value)
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = addr
        );
        return VMI_SUCCESS == vmi_read_32(vmi, &ctx, value);
    }
};
