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

#include <algorithm>
#include <cstring>
#include <optional>
#include <string>

#include <libdrakvuf/libdrakvuf.h>
#include <libvmi/libvmi.h>

#include "plugins/output_format.h"
#include "macos.h"

/* The most regions a mach_vm_read_list() takes: VM_MAP_ENTRY_MAX of <mach/vm_region.h> */
#define MACOS_READ_LIST_MAX 256

/* sizeof(mach_msg_header_t) of a program: in the kernel, where ports are pointers, it is larger */
#define MACOS_USER_HEADER_SIZE 24

/* mach_vm_read_entry of <mach/vm_region.h> */
struct macos_read_entry
{
    uint64_t address;
    uint64_t size;
};

/*
 * The arguments of the requests, from <mach/mach_vm.defs>; all are 8 bytes but the ones noted:
 *   mach_vm_read            address, size
 *   mach_vm_read_overwrite  address, size, data
 *   mach_vm_read_list       data_list (256 regions of an address and a size), count
 *   mach_vm_write           address, dataCnt (4 bytes); the data is out of line
 *   mach_vm_copy            source_address, size, dest_address
 *   mach_vm_protect         address, size, set_maximum (4 bytes), new_protection (4 bytes)
 *   mach_vm_map             address, size, ...
 *   mach_vm_remap           target_address, size, mask, flags (4 bytes), src_address, ...
 *   mach_vm_remap_new       the same
 *   mach_make_memory_entry  size, offset, ...: offset is the address
 * The address reported for a copy is the one written to. The task a remap takes memory from is
 * given by a port in the message.
 */
static const macos_vm_call macos_vm_calls[] =
{
    { "_Xmach_vm_read", "mach_vm_read", "Read", 0, 8, false, true, false },
    { "_Xmach_vm_read_overwrite", "mach_vm_read_overwrite", "Read", 0, 8, false, true, false },
    { "_Xmach_vm_read_list", "mach_vm_read_list", "Read", 0, MACOS_READ_LIST_MAX * sizeof(macos_read_entry), true, true, false },
    { "_Xmach_vm_write", "mach_vm_write", "Write", 0, 8, true, false, false },
    { "_Xmach_vm_copy", "mach_vm_copy", "Write", 16, 8, false, false, false },
    { "_Xmach_vm_protect", "mach_vm_protect", "Protect", 0, 8, false, false, false },
    { "_Xmach_vm_map_external", "mach_vm_map", "Map", 0, 8, false, false, false },
    { "_Xmach_vm_remap_external", "mach_vm_remap", "Map", 0, 8, false, false, false },
    { "_Xmach_vm_remap_new_external", "mach_vm_remap_new", "Map", 0, 8, false, false, false },
    { "_X_mach_make_memory_entry", "mach_make_memory_entry", "Share", 8, 0, false, false, false },
    // The same call, by the number it has for a 32-bit program, which the kernel takes from any: its name changed with macOS 15
    { "_Xmake_memory_entry_64", "mach_make_memory_entry", "Share", 8, 0, false, false, true },
    { "_Xvm32_mach_make_memory_entry_64", "mach_make_memory_entry", "Share", 8, 0, false, false, true },
};

/* Where set_maximum and new_protection are in the arguments of mach_vm_protect */
#define MACOS_PROTECT_SET_MAXIMUM 16
#define MACOS_PROTECT_NEW_PROTECTION 20

/* Where src_address is in the arguments of mach_vm_remap */
#define MACOS_REMAP_SOURCE_ADDRESS 28

/* The ports of a task (<mach/mach_types.h>), task.itk_task_ports: the one that allows everything, then the one to read */
#define MACOS_TASK_FLAVOR_CONTROL 0
#define MACOS_TASK_FLAVOR_READ 1
#define MACOS_TASK_FLAVORS 2

/* <mach/message.h>, mach_msg_header_t.msgh_bits: the message has descriptors */
#define MACOS_MACH_MSGH_BITS_COMPLEX 0x80000000U

/* VM_MIN_KERNEL_ADDRESS of x86_64 xnu: every kernel pointer is above it */
#define MACOS_MIN_KERNEL_ADDRESS 0xffffff8000000000ULL

bool macos_memaccessmon::read_kernel(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size)
{
    if (!addr)
        return false;

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, value, nullptr);
}

addr_t macos_memaccessmon::read_pointer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    addr_t value = 0;
    return this->read_kernel(drakvuf, info, addr, &value, sizeof(value)) ? value : 0;
}

/*
 * The process of the task a port is for. What the port holds is taken for a task when its
 * read-only part names it back: the port of a thread, of a memory entry or of anything else
 * does not pass, nor does a task that has no process. Any process can get the name port of
 * another one of its user, which allows nothing: the kernel refuses a request made with it, and
 * with the read port (read_port says whether that one is enough) one that changes something.
 */
addr_t macos_memaccessmon::port_process(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t port, bool read_port)
{
    addr_t task = this->read_pointer(drakvuf, info, port + this->port_kobject);
    addr_t ro = this->read_pointer(drakvuf, info, task + this->task_bsd_info_ro);

    if (!task || this->read_pointer(drakvuf, info, ro + this->proc_ro_pr_task) != task)
        return 0;

    addr_t ports[MACOS_TASK_FLAVORS] = { 0 };
    if (!this->read_kernel(drakvuf, info, task + this->task_itk_task_ports, ports, sizeof(ports)))
        return 0;

    if (ports[MACOS_TASK_FLAVOR_CONTROL] != port && (!read_port || ports[MACOS_TASK_FLAVOR_READ] != port))
        return 0;

    return this->read_pointer(drakvuf, info, ro + this->proc_ro_pr_proc);
}

void macos_memaccessmon::print_access(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t target, uint64_t address, uint64_t size)
{
    std::optional<fmt::Estr<std::string>> name_opt;
    std::optional<fmt::Xval<uint32_t>> protection_opt;
    std::optional<fmt::Nval<uint32_t>> maximum_opt;
    vmi_pid_t pid = -1;

    drakvuf_get_process_pid(drakvuf, target, &pid);

    char* name = drakvuf_get_process_name(drakvuf, target, true);
    if (name)
        name_opt = fmt::Estr(std::string(name));
    g_free(name);

    if (!strcmp(call.operation, "Protect"))
    {
        addr_t arguments = drakvuf_get_function_argument(drakvuf, info, 2) + this->ndr_size;
        uint32_t values[2] = { 0 };

        static_assert(MACOS_PROTECT_NEW_PROTECTION == MACOS_PROTECT_SET_MAXIMUM + sizeof(values[0]), "set_maximum and new_protection follow each other");
        if (this->read_kernel(drakvuf, info, arguments + MACOS_PROTECT_SET_MAXIMUM, values, sizeof(values)))
        {
            maximum_opt = fmt::Nval(values[0]);
            protection_opt = fmt::Xval(values[1]);
        }
    }

    fmt::print(this->m_output_format, "memaccessmon", drakvuf, info,
        keyval("Operation", fmt::Rstr(call.operation)),
        keyval("TargetName", name_opt),
        keyval("TargetPID", fmt::Nval(pid)),
        keyval("Address", fmt::Xval(address)),
        keyval("Bytes", fmt::Xval(size)),
        keyval("Protection", protection_opt),
        keyval("SetMaximum", maximum_opt)
    );
}

/* mach_vm_read_list: one line for each region asked for */
void macos_memaccessmon::print_list(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t target, addr_t arguments)
{
    uint32_t count = 0;

    if (!this->read_kernel(drakvuf, info, arguments + call.size, &count, sizeof(count)) || !count)
        return;

    // The kernel refuses a longer list
    if (count > MACOS_READ_LIST_MAX)
        return;

    std::vector<macos_read_entry> entries(count);
    if (!this->read_kernel(drakvuf, info, arguments + call.address, entries.data(), entries.size() * sizeof(macos_read_entry)))
        return;

    for (const auto& entry : entries)
    {
        if (entry.size)
            this->print_access(drakvuf, info, call, target, entry.address, entry.size);
    }
}

/*
 * mach_vm_remap: the memory of the task of the second port appears in the one of the first. The
 * port is the one descriptor of the message, right behind its header and its descriptor count. The
 * kernel has not checked yet that there is one: without it, the program chose what is there.
 */
void macos_memaccessmon::print_remap_source(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_vm_call& call, addr_t header, addr_t arguments)
{
    uint32_t bits = 0;
    uint32_t count = 0;
    addr_t port = this->read_pointer(drakvuf, info, header + this->header_size + sizeof(count));

    if (!this->read_kernel(drakvuf, info, header + this->header_bits, &bits, sizeof(bits)) || !(bits & MACOS_MACH_MSGH_BITS_COMPLEX) ||
        !this->read_kernel(drakvuf, info, header + this->header_size, &count, sizeof(count)) || count != 1 || port < MACOS_MIN_KERNEL_ADDRESS)
        return;

    // Only the new call takes the read port
    addr_t source = this->port_process(drakvuf, info, port, !strcmp(call.name, "mach_vm_remap_new"));
    uint64_t address = 0;
    uint64_t size = 0;

    if (!source || source == info->proc_data.base_addr ||
        !this->read_kernel(drakvuf, info, arguments + MACOS_REMAP_SOURCE_ADDRESS, &address, sizeof(address)) ||
        !this->read_kernel(drakvuf, info, arguments + call.size, &size, sizeof(size)))
        return;

    const macos_vm_call shared = { call.routine, call.name, "Share", 0, 0, false, false, false };
    this->print_access(drakvuf, info, shared, source, address, size);
}

event_response_t macos_memaccessmon::access_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    const macos_vm_call* call = nullptr;
    for (const auto& known : macos_vm_calls)
    {
        if (!strcmp(info->trap->name, known.name))
            call = &known;
    }

    if (!call)
        return VMI_EVENT_RESPONSE_NONE;

    addr_t header = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t arguments = drakvuf_get_function_argument(drakvuf, info, 2) + this->ndr_size;
    addr_t port = this->read_pointer(drakvuf, info, header + this->header_remote_port);

    if (!strcmp(call->operation, "Map") && strcmp(call->name, "mach_vm_map"))
        this->print_remap_source(drakvuf, info, *call, header, arguments);

    // A task that works on its own memory is not reported
    addr_t target = this->port_process(drakvuf, info, port, call->read_port);
    if (!target || target == info->proc_data.base_addr)
        return VMI_EVENT_RESPONSE_NONE;

    if (!strcmp(call->name, "mach_vm_read_list"))
    {
        this->print_list(drakvuf, info, *call, target, arguments);
        return VMI_EVENT_RESPONSE_NONE;
    }

    // The kernel has not checked yet that the message holds the arguments: what it lacks is not to be made up
    uint32_t message_size = 0;
    if (!this->read_kernel(drakvuf, info, header + this->header_msgh_size, &message_size, sizeof(message_size)) ||
        message_size < MACOS_USER_HEADER_SIZE + this->ndr_size + std::max(call->address, call->size) + sizeof(uint32_t))
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t address = 0;
    uint64_t size = 0;
    if (!this->read_kernel(drakvuf, info, arguments + call->address, &address, sizeof(address)) ||
        !this->read_kernel(drakvuf, info, arguments + call->size, &size, sizeof(size)))
        return VMI_EVENT_RESPONSE_NONE;

    this->print_access(drakvuf, info, *call, target, address, call->size_is_32bit ? size & 0xffffffff : size);
    return VMI_EVENT_RESPONSE_NONE;
}

macos_memaccessmon::macos_memaccessmon(drakvuf_t drakvuf, output_format_t output)
    : pluginex(drakvuf, output)
    , header_bits(), header_msgh_size(), header_remote_port(), port_kobject(), task_bsd_info_ro(), task_itk_task_ports(), proc_ro_pr_proc(), proc_ro_pr_task()
    , ndr_size(), header_size()
{
    const struct
    {
        const char* structure;
        const char* member;
        addr_t* offset;
    } members[] =
    {
        { "mach_msg_header_t", "msgh_bits", &this->header_bits },
        { "mach_msg_header_t", "msgh_size", &this->header_msgh_size },
        { "mach_msg_header_t", "msgh_remote_port", &this->header_remote_port },
        { "ipc_port", "ip_kobject", &this->port_kobject },
        { "task", "bsd_info_ro", &this->task_bsd_info_ro },
        { "task", "itk_task_ports", &this->task_itk_task_ports },
        { "proc_ro", "pr_proc", &this->proc_ro_pr_proc },
        { "proc_ro", "pr_task", &this->proc_ro_pr_task },
    };

    for (const auto& member : members)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, member.structure, member.member, member.offset))
        {
            PRINT_DEBUG("[MEMACCESSMON] The profile lacks %s.%s\n", member.structure, member.member);
            throw -1;
        }
    }

    if (!drakvuf_get_kernel_struct_size(drakvuf, "NDR_record_t", &this->ndr_size) ||
        !drakvuf_get_kernel_struct_size(drakvuf, "mach_msg_header_t", &this->header_size))
    {
        PRINT_DEBUG("[MEMACCESSMON] The profile lacks the size of NDR_record_t or mach_msg_header_t\n");
        throw -1;
    }

    for (const auto& call : macos_vm_calls)
    {
        addr_t routine = 0;
        if (call.optional && !drakvuf_get_kernel_symbol_rva(drakvuf, call.routine, &routine))
            continue;

        auto hook = createSyscallHook(call.routine, &macos_memaccessmon::access_cb, call.name);
        if (!hook)
        {
            PRINT_DEBUG("[MEMACCESSMON] Failed to hook %s\n", call.routine);
            throw -1;
        }
        this->hooks.push_back(std::move(hook));
    }
}

bool macos_memaccessmon::stop_impl()
{
    this->hooks.clear();

    return pluginex::stop_impl();
}
