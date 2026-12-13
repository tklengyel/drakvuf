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

#ifndef LIBDRAKVUF_INJECTOR_H
#define LIBDRAKVUF_INJECTOR_H

/*
 * The part of libdrakvuf's API that only libinjector uses (and libdrakvuf itself): how the sample's injector owns its
 * thread (see "Thread ownership" in libdrakvuf.h) and changes its registers. Plugins do not include it.
 */

#include "libdrakvuf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LIBDRAKVUF_INJECTOR_GUARD

#pragma GCC visibility push(default)

/*
 * The Windows injector's way to change registers: the general purpose registers and rip of the callback's vCPU are
 * set right away through its Xen context (the rest of the vCPU state stays), not with the event's answer. Xen keeps
 * an answer's registers aside until the vCPU runs again and drops them when the monitor is closed first, which the
 * standalone injector does right after its loop. Same results as drakvuf_set_registers and counts as it for the
 * callback.
 */
drakvuf_mutate_status_t drakvuf_set_registers_now(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const x86_registers_t* regs);

/*
 * The injection steps change info->regs themselves before they ask for the change: called first, it keeps the
 * registers of the event, which the other callbacks of the event see again once this one returns (libdrakvuf does
 * not copy them for every callback; drakvuf_set_registers keeps them on its own).
 */
void drakvuf_keep_event_registers(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

/*
 * The thread belongs to an injection (the sample's injector) until drakvuf_remove_exclusive_injection. owner is the
 * data of the injection's traps: any of its traps is the owner, also one created later. It takes the thread only
 * when no other injection is in progress there and no other callback of this event changed it (false: try again
 * later, e.g. on the next hit).
 */
bool drakvuf_insert_exclusive_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner);
void drakvuf_remove_exclusive_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner);

/*
 * A call a plugin sets up on the thread's stack (inject_setup_stack) is not in the injection table. From the first
 * one until the plugin ends its chain of such calls (drakvuf_chain_end), the thread is in the chain of that owner:
 * an exclusive injection (the sample's injector) does not take the thread, it waits for a later hit, and a call of
 * another owner is refused there. inject_setup_stack asks before it writes the stack (refused: the thread is in
 * the chain of another owner, or there is no owner) and reports the call it set up.
 */
bool drakvuf_stack_call_refused(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner);
void drakvuf_stack_call_set_up(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner);
/* drakvuf_set_registers would return BUSY now (asked before the guest is changed for a call that needs it) */
bool drakvuf_registers_busy(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

/* true the first time it is asked: the deprecation warning of inject_function_call is printed once per drakvuf_t */
bool drakvuf_first_deprecated_inject(drakvuf_t drakvuf);

#pragma GCC visibility pop

#ifdef __cplusplus
}
#endif

#endif // LIBDRAKVUF_INJECTOR_H
