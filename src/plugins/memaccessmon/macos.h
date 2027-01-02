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

#ifndef MEMACCESSMON_MACOS_H
#define MEMACCESSMON_MACOS_H

#include <memory>
#include <vector>

#include "plugins/plugins_ex.h"

/* One of the routines of the kernel that serve the Mach calls on the memory of a task */
struct macos_vm_call
{
    const char* routine;
    const char* name;
    const char* operation;
    /* Where the address and the size are in the arguments of the request, after its NDR record */
    size_t address;
    size_t size;
    bool size_is_32bit;
    bool read_port;     // the port that only allows to read is enough
    bool optional;      // not in every version of xnu
};

/*
 * Memory of one task accessed by another on xnu. A task that holds the port of another one
 * (task_for_pid(), a port it was sent) reads, writes and changes the protection of its
 * memory with the Mach calls
 *   mach_vm_read, mach_vm_read_overwrite, mach_vm_read_list     Operation="Read"
 *   mach_vm_write, mach_vm_copy                                 Operation="Write"
 *   mach_vm_protect                                             Operation="Protect"
 *   mach_vm_map, mach_vm_remap, mach_vm_remap_new               Operation="Map", in its memory
 *   mach_vm_remap, mach_vm_remap_new, mach_make_memory_entry    Operation="Share", of its memory
 * which is what debuggers do, and what code injection does: the counterpart of
 * NtReadVirtualMemory and NtWriteVirtualMemory on Windows. The vm_read(), vm_write()... of a
 * 64-bit program are the same calls. Those of a 32-bit program have numbers of their own, which
 * the kernel still takes: they only reach the addresses below 4 GB, where a 64-bit program has
 * nothing unless it was linked to. They are not seen, except for mach_make_memory_entry.
 *
 * Each call is a message to the task port, served in the kernel by a routine MIG generates:
 *   _Xmach_vm_read(mach_msg_header_t *InHeadP, void *InDataP, mach_msg_max_trailer_t *InTrailerP,
 *                  mach_msg_header_t *OutHeadP, void *OutDataP)
 * These routines are hooked rather than mach_vm_read() and the others, which the compiler
 * inlines into them. InHeadP->msgh_remote_port is the port the message was sent to: the
 * kernel object of a task port is the task. InDataP holds the arguments of the call, in the
 * layout of the message a program sends, after a NDR record.
 *
 * A call is reported when the task is not the caller's, with the process of the task. A call
 * the kernel then refuses is reported too, unless the port it was made with does not allow it.
 * What another process does with memory that is shared already is not seen. What the crash
 * reporter reads in the corpse of a process that crashed is reported with the name and PID of
 * that process.
 */
class macos_memaccessmon : public pluginex
{
public:
    std::vector<std::unique_ptr<libhook::SyscallHook>> hooks;

    /* Offsets from the profile */
    addr_t header_bits;
    addr_t header_msgh_size;
    addr_t header_remote_port;
    addr_t port_kobject;
    addr_t task_bsd_info_ro;
    addr_t task_itk_task_ports;
    addr_t proc_ro_pr_proc;
    addr_t proc_ro_pr_task;
    size_t ndr_size;
    size_t header_size;

    event_response_t access_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    bool read_kernel(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size);
    addr_t read_pointer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr);
    addr_t port_process(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t port, bool read_port);
    void print_remap_source(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t header, addr_t arguments);
    void print_access(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t target, uint64_t address, uint64_t size);
    void print_list(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t target, addr_t arguments);

    macos_memaccessmon(drakvuf_t drakvuf, output_format_t output);
    macos_memaccessmon(const macos_memaccessmon&) = delete;
    macos_memaccessmon& operator=(const macos_memaccessmon&) = delete;

    virtual bool stop_impl() override;
};

#endif // MEMACCESSMON_MACOS_H
