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

#ifndef SYSCALLS_MACOS_H
#define SYSCALLS_MACOS_H

#include <json-c/json.h>

#include "private.h"
#include "private_2.h"

struct macos_syscall_arg
{
    std::string name;
    uint8_t size;   // bytes of the 8-byte slot the argument really uses
    bool is_path;
};

struct macos_syscall_data : PluginResult
{
    macos_syscall_data()
        : PluginResult()
        , num()
        , mach()
        , mach_msg2()
        , wide_result()
        , args()
    {
    }

    uint16_t num;
    bool mach;      // a Mach trap rather than a BSD system call
    bool mach_msg2; // the Mach trap that sends and receives messages
    bool wide_result;   // a BSD system call whose result is a 64-bit value and not two ints
    std::vector<macos_syscall_arg> args;
};

/* The system call a thread has entered and not returned from yet */
struct macos_pending_call
{
    uint16_t num;
    bool mach;
    addr_t rsp;             // the stack pointer once the handler has returned
    addr_t return_address;
    const char* name;       // of the handler, owned by its hook
    addr_t result;          // where a BSD handler stores the result of the system call
    bool wide_result;
};

/*
 * The two families of xnu system calls: BSD system calls (sysent) and Mach traps
 * (mach_trap_table). Nothing is hardcoded here: both tables are read from the guest,
 * and the names of the handlers and of their arguments come from the profile.
 */
class macos_syscalls : public syscalls_base
{
public:
    std::unordered_map<uint64_t, std::unique_ptr<libhook::SyscallHook>> hooks;
    // Returns: one permanent trap per return address, and the calls each thread is in
    std::unordered_map<addr_t, drakvuf_trap_t*> return_traps;
    std::unordered_map<uint64_t, std::vector<macos_pending_call>> pending;
    // The functions that end a call resumed through a continuation
    std::vector<std::unique_ptr<libhook::SyscallHook>> continuation_hooks;

    // Symbols of the kernel's __TEXT by address in the guest, while the tables are read
    std::unordered_map<addr_t, std::string> text_symbols;

    // Mach messages: the kernel's MIG routines by message number, and what leads from a port to its receiver
    std::unordered_map<int32_t, std::string> mig_routines;
    bool port_offsets_ok;
    size_t proc_size;
    size_t ipc_entry_size;
    addr_t task_itk_space;
    addr_t task_bsd_info_ro;
    addr_t ipc_space_is_table;
    addr_t ipc_space_is_task;
    addr_t ipc_entry_ie_object;
    addr_t ipc_port_ip_receiver;
    addr_t proc_ro_pr_proc;
    addr_t proc_ro_pr_task;
    addr_t ipc_space_kernel;

    void load_mig_routines(drakvuf_t drakvuf, const std::unordered_map<addr_t, std::string>& names);
    void load_port_offsets(drakvuf_t drakvuf);
    bool port_receiver(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t name, vmi_pid_t* pid, std::string* process);
    std::string xpc_payload(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t message, uint32_t bits, uint32_t send_size);
    void decode_mach_msg2(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::vector<uint64_t>& values);

    // Helpers
    std::vector<macos_syscall_arg> get_arguments(json_object* json, const std::string& name, int16_t narg);
    bool register_hook(const std::string& name, uint16_t number, bool mach, bool wide_result, std::vector<macos_syscall_arg> args);
    bool trap_table_entries(drakvuf_t drakvuf, bool mach);

    // Callbacks
    event_response_t syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    static event_response_t sysret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t continued_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    bool is_resumed(drakvuf_trap_info_t* info, addr_t return_address);
    void print_return(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_pending_call& call, uint64_t returned);
    void expect_return(drakvuf_trap_info_t* info, const macos_syscall_data* params, addr_t return_address);
    bool watch_return(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t return_address);

    macos_syscalls(drakvuf_t drakvuf, const syscalls_config* config, output_format_t output);
    ~macos_syscalls();
};

#endif // SYSCALLS_MACOS_H
