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
#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include <json-c/json.h>

#include "plugins/output_format.h"
#include "macos.h"

using namespace syscalls_ns;

/* <sys/errno.h>, in the kernel: the call is made again, or the registers are left as they are (sigreturn()...) */
#define MACOS_ERESTART (-1)
#define MACOS_EJUSTRETURN (-2)

/* Handlers of the table slots that are not system calls. */
static const std::set<std::string> macos_not_a_syscall = { "nosys", "enosys", "kern_invalid" };

/*
 * Where each table is and how its entries are laid out:
 *   struct sysent      { sy_call_t *sy_call; ...; int32_t sy_return_type; int16_t sy_narg; ... } sysent[nsysent]
 *   struct mach_trap_t { unsigned char mach_trap_arg_count; ...; mach_call_t mach_trap_function; ... }
 *                      mach_trap_table[mach_trap_count]
 */
struct macos_table
{
    const char* table;
    const char* count;
    const char* entry;
    const char* handler;
    const char* narg;
    const char* type;
};

static const macos_table macos_bsd_table = { "sysent", "nsysent", "sysent", "sy_call", "sy_narg", "bsd" };
static const macos_table macos_mach_table = { "mach_trap_table", "mach_trap_count", "mach_trap_t", "mach_trap_function", "mach_trap_arg_count", "mach" };

/* Arguments that hold the address of a string in the caller's memory, whatever the system call. */
static const std::set<std::string> macos_string_arguments =
{
    "path", "path1", "path2", "path_p", "link", "fname", "filename", "file_path", "mountdir", "attrname",
    "new_rootfs_path_before", "old_rootfs_path_after"
};

/* Arguments whose name means a string for these system calls only: elsewhere they are buffers, socket addresses or numbers. */
static const std::map<std::string, std::set<std::string>> macos_string_arguments_of =
{
    { "from", { "rename", "renameat", "renameatx_np", "copyfile" } },
    { "to",   { "rename", "renameat", "renameatx_np", "copyfile" } },
    { "src",  { "clonefileat" } },
    { "dst",  { "clonefileat", "fclonefileat" } },
    { "name", { "shm_open", "shm_unlink", "sem_open", "sem_unlink", "sysctlbyname" } },
    { "name1", { "fs_snapshot" } },
    { "name2", { "fs_snapshot" } },
    { "type", { "mount", "fmount", "__mac_mount" } },
};

/* <mach/message.h>: mach_msg_option64_t */
#define MACOS_MACH64_SEND_MSG 0x1ULL
#define MACOS_MACH64_RCV_MSG  0x2ULL
#define MACOS_MACH64_MSG_VECTOR 0x100000000ULL

/* Port names are an index in the table of the task above a generation number: MACH_PORT_INDEX() */
#define MACOS_MACH_PORT_INDEX(name) ((name) >> 8)

/* <sys/sysent.h>: sy_return_type. From this one on the result is one 64-bit value */
#define MACOS_SYSCALL_RET_OFF_T 3

/* Bounds of the returns that are waited for: the addresses, the threads, and the handlers one is in */
#define MACOS_MAX_RETURN_TRAPS      1024
#define MACOS_MAX_PENDING_THREADS   65536
#define MACOS_MAX_NESTED_CALLS      8
/* KERNEL_STACK_SIZE of x86_64 */
#define MACOS_KERNEL_STACK_SIZE     0x4000

/* The thread ends in these */
static const std::set<std::string> macos_never_returns = { "exit", "bsdthread_terminate" };

#define MACOS_MIN_KERNEL_ADDRESS 0xffffff8000000000ULL

static bool ends_with(const std::string& s, const char* suffix)
{
    size_t n = strlen(suffix);
    return s.size() >= n && !s.compare(s.size() - n, n, suffix);
}

/*
 * A BSD handler is `int name(proc_t p, struct name_args *uap, int *retval)`, a Mach trap
 * `kern_return_t name(struct name_args *args)`. The profile describes name_args: each
 * argument sits in an 8-byte slot, padded on both sides by the members that end in
 * _l_ and _r_.
 */
/* The fields of struct name_args in the profile, or nullptr */
static json_object* args_struct_fields(json_object* json, const std::string& name)
{
    json_object* user_types = nullptr;
    json_object* jstruct = nullptr;
    json_object* fields = nullptr;

    if (!json_object_object_get_ex(json, "user_types", &user_types))
        return nullptr;

    // Most handlers are name(struct name_args*); some Mach traps are name_trap(struct name_args*) or the reverse
    std::vector<std::string> candidates = { name + "_args", name + "_trap_args" };
    if (ends_with(name, "_trap"))
        candidates.push_back(name.substr(0, name.size() - 5) + "_args");

    for (const auto& candidate : candidates)
    {
        if (json_object_object_get_ex(user_types, candidate.c_str(), &jstruct) &&
            json_object_object_get_ex(jstruct, "fields", &fields))
            return fields;
    }
    return nullptr;
}

/* The size of an argument whose type is a base type of 1, 2 or 4 bytes; 8 otherwise */
static uint8_t argument_size(json_object* base_types, json_object* field)
{
    json_object* type = nullptr;
    json_object* type_name = nullptr;
    json_object* base = nullptr;
    json_object* size = nullptr;

    if (base_types &&
        json_object_object_get_ex(field, "type", &type) &&
        json_object_object_get_ex(type, "name", &type_name) &&
        json_object_object_get_ex(base_types, json_object_get_string(type_name), &base) &&
        json_object_object_get_ex(base, "size", &size))
    {
        int bytes = json_object_get_int(size);
        if (bytes == 1 || bytes == 2 || bytes == 4)
            return static_cast<uint8_t>(bytes);
    }
    return 8;
}

static bool is_path_argument(const std::string& field_name, const std::string& name)
{
    auto only_for = macos_string_arguments_of.find(field_name);
    return macos_string_arguments.count(field_name) ||
        (only_for != macos_string_arguments_of.end() && only_for->second.count(name));
}

std::vector<macos_syscall_arg> macos_syscalls::get_arguments(json_object* json, const std::string& name, int16_t narg)
{
    std::vector<macos_syscall_arg> args;
    std::map<uint64_t, macos_syscall_arg> by_slot;
    json_object* base_types = nullptr;
    json_object* fields = args_struct_fields(json, name);

    json_object_object_get_ex(json, "base_types", &base_types);

    if (fields)
    {
        json_object_object_foreach(fields, field, value)
        {
            std::string field_name = field;
            json_object* offset = nullptr;

            if (ends_with(field_name, "_l_") || ends_with(field_name, "_r_"))
                continue;
            if (!json_object_object_get_ex(value, "offset", &offset))
                continue;

            macos_syscall_arg arg = { field_name, argument_size(base_types, value), is_path_argument(field_name, name) };
            by_slot[json_object_get_uint64(offset) / 8] = arg;
        }
    }

    for (int16_t i = 0; i < narg; i++)
    {
        auto it = by_slot.find(i);
        if (it != by_slot.end())
            args.push_back(it->second);
        else
            args.push_back({ "arg" + std::to_string(i), 8, false });
    }

    return args;
}

/*
 * Prints what the program gets. A Mach trap returns it. A BSD handler returns an errno, and when that is 0 the
 * result is where its third argument points: two ints, or one 64-bit value, as sysent says.
 */
void macos_syscalls::print_return(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const macos_pending_call& call, uint64_t returned)
{
    x86_registers_t regs = *info->regs;
    auto event_regs = info->regs;
    const char* trap_name = info->trap->name;
    int error = call.mach ? 0 : (int)returned;

    regs.rax = returned & 0xffffffff;
    if (!call.mach && !error)
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = regs.cr3,
            .addr = call.result
        );

        uint64_t result = 0;
        if (VMI_SUCCESS == vmi_read_64(vmi, &ctx, &result))
            regs.rax = call.wide_result ? result : result & 0xffffffff;
    }

    // The event is named after the system call, not after the place it returns to
    info->regs = &regs;
    info->trap->name = call.name;
    const char* status = error > 0 ? "errno" : nullptr;
    if (error == MACOS_ERESTART)
        status = "ERESTART";
    else if (error == MACOS_EJUSTRETURN)
        status = "EJUSTRETURN";
    this->print_sysret(drakvuf, info, call.num, status);
    info->trap->name = trap_name;
    info->regs = event_regs;
}

/*
 * Every handler is called from a handful of places (unix_syscall64(), mach_call_munger64()...),
 * so every return goes through as few addresses. One breakpoint stays on each for good, and
 * what a thread is waiting the return of is remembered per thread: setting and removing a
 * breakpoint for each call costs more than the two traps of the call itself.
 * A handler that calls another one (execve() is a call of __mac_execve()) waits for it: the calls
 * of a thread are a stack. A call that waits may give its kernel stack away and be resumed
 * through a continuation: it ends in continued_cb() and not here.
 */
event_response_t macos_syscalls::sysret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = static_cast<macos_syscalls*>(info->trap->data);
    uint64_t thread = ((uint64_t)info->proc_data.pid << 32) | info->proc_data.tid;

    auto thread_calls = plugin->pending.find(thread);
    if (thread_calls == plugin->pending.end())
        return VMI_EVENT_RESPONSE_NONE;

    // A call that waits may be resumed on another stack and pass here for another reason: its entry stays
    auto& calls = thread_calls->second;
    auto is_returning = [&](const macos_pending_call& call)
    {
        return call.rsp == info->regs->rsp && call.return_address == info->trap->breakpoint.addr;
    };
    auto outermost = std::find_if(calls.begin(), calls.end(), is_returning);
    if (outermost == calls.end())
        return VMI_EVENT_RESPONSE_NONE;

    for (auto call = calls.rbegin(); call != std::make_reverse_iterator(outermost); call++)
    {
        // What was entered deeper in the stack and is still there did not return
        if (!is_returning(*call))
            continue;
        plugin->print_return(drakvuf, info, *call, info->regs->rax);
    }
    calls.erase(outermost, calls.end());

    if (calls.empty())
        plugin->pending.erase(thread_calls);
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * void unix_syscall_return(int error), void thread_syscall_return(kern_return_t ret): what a BSD
 * system call and a Mach trap resumed through a continuation end with, on a stack that is not the
 * one they began on. They go back to user mode from there.
 */
event_response_t macos_syscalls::continued_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto thread_calls = this->pending.find(((uint64_t)info->proc_data.pid << 32) | info->proc_data.tid);
    if (thread_calls == this->pending.end())
        return VMI_EVENT_RESPONSE_NONE;

    bool mach = libhook::GetTrapParams<macos_syscall_data>(info)->mach;
    auto& calls = thread_calls->second;

    // What the handler would have returned is the argument here
    for (; !calls.empty(); calls.pop_back())
    {
        if (calls.back().mach == mach)
            this->print_return(drakvuf, info, calls.back(), info->regs->rdi);
    }

    this->pending.erase(thread_calls);
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * Whether a handler ends by jumping to another one, which then returns for both: fcntl() to
 * sys_fcntl_nocancel(), execve() to __mac_execve(). The stack tells nothing, the names do.
 */
static bool continues_as(const char* outer, const char* inner)
{
    return strcmp(outer, inner) && strstr(inner, outer);
}

bool macos_syscalls::watch_return(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t return_address)
{
    if (this->return_traps.count(return_address))
        return true;

    if (this->return_traps.size() >= MACOS_MAX_RETURN_TRAPS)
        return false;

    auto trap = static_cast<drakvuf_trap_t*>(g_malloc0(sizeof(drakvuf_trap_t)));
    trap->type = BREAKPOINT;
    trap->name = "sysret";
    trap->cb = &macos_syscalls::sysret_cb;
    trap->data = this;
    trap->breakpoint.lookup_type = LOOKUP_KERNEL;
    trap->breakpoint.addr_type = ADDR_VA;
    trap->breakpoint.addr = return_address;
    trap->breakpoint.module = "xnu";
    trap->ttl = UNLIMITED_TTL;

    if (!drakvuf_add_trap(drakvuf, trap))
    {
        PRINT_DEBUG("[SYSCALLS] Failed to trap the return address 0x%" PRIx64 "\n", return_address);
        g_free(trap);
        return false;
    }

    PRINT_DEBUG("[SYSCALLS] Returns through 0x%" PRIx64 " are now watched\n", return_address);
    this->return_traps.emplace(return_address, trap);
    return true;
}

/*
 * Whether the handler is not called by the thread but by the continuation of the same call, which
 * begins it again once the wait is over: wait4_nocancel(), from wait1continue(). It then ends in
 * continued_cb(), and so do the calls it was made by.
 */
bool macos_syscalls::is_resumed(drakvuf_trap_info_t* info, addr_t return_address)
{
    auto thread_calls = this->pending.find(((uint64_t)info->proc_data.pid << 32) | info->proc_data.tid);
    if (thread_calls == this->pending.end() || thread_calls->second.empty())
        return false;

    const auto& calls = thread_calls->second;
    return !strcmp(calls.back().name, info->trap->name) &&
        std::none_of(calls.begin(), calls.end(), [&](const macos_pending_call& call)
    {
        return call.return_address == return_address;
    });
}

/* Adds the call to those its thread is in, and forgets the ones that are over without a return having been seen */
void macos_syscalls::expect_return(drakvuf_trap_info_t* info, const macos_syscall_data* params, addr_t return_address)
{
    uint64_t thread = ((uint64_t)info->proc_data.pid << 32) | info->proc_data.tid;
    addr_t rsp = info->regs->rsp + sizeof(addr_t);
    const char* name = info->trap->name;

    // A thread that was ended in a call leaves its entry behind, and its number is not used again
    if (this->pending.size() >= MACOS_MAX_PENDING_THREADS)
        this->pending.clear();

    /*
     * The calls this one is made by are above it on the same stack, and were made from other
     * places. Only a handler that ends by jumping to this one shares both with it.
     */
    auto& calls = this->pending[thread];
    calls.erase(std::remove_if(calls.begin(), calls.end(), [&](const macos_pending_call& call)
    {
        if (call.rsp == rsp && call.return_address == return_address)
            return !continues_as(call.name, name);
        return call.rsp <= rsp || call.rsp - rsp >= MACOS_KERNEL_STACK_SIZE || call.return_address == return_address;
    }), calls.end());

    if (calls.size() >= MACOS_MAX_NESTED_CALLS)
        calls.erase(calls.begin());
    calls.push_back({ params->num, params->mach, rsp, return_address, name, info->regs->rdx, params->wide_result });
}

macos_syscalls::~macos_syscalls()
{
    for (auto& trap : this->return_traps)
        drakvuf_remove_trap(this->drakvuf, trap.second, (drakvuf_trap_free_t)g_free);
}

/*
 * Who receives what is sent to a port: name -> entry of the sender's table -> port -> the
 * space the port's receive right is in -> its task -> its process.
 *   task->itk_space->is_table[MACH_PORT_INDEX(name)].ie_object->ip_receiver->is_task
 * Ports the kernel itself answers on (tasks, threads, hosts, IOKit...) are in ipc_space_kernel.
 */
bool macos_syscalls::port_receiver(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t name, vmi_pid_t* pid, std::string* process)
{
    if (!this->port_offsets_ok || !MACOS_MACH_PORT_INDEX(name) || !info->proc_data.base_addr)
        return false;

    addr_t receiver_proc = 0;
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3
        );

        addr_t space = 0;
        addr_t table = 0;
        addr_t port = 0;
        addr_t receiver = 0;
        addr_t task = 0;
        addr_t proc_ro = 0;
        addr_t back = 0;

        // The task is allocated right behind its proc
        ctx.addr = info->proc_data.base_addr + this->proc_size + this->task_itk_space;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &space) || space < MACOS_MIN_KERNEL_ADDRESS)
            return false;

        ctx.addr = space + this->ipc_space_is_table;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &table) || !table)
            return false;

        // A "kalloc array": the pointer carries the size of the array in the high bits, which every kernel address has
        // set. It is in bytes, or in pages when bit 47 is set. The name comes from the program, and may be anything.
        uint64_t table_size = (table >> 48) << (table & (1ULL << 47) ? 12 : 0);
        uint64_t entry = MACOS_MACH_PORT_INDEX(name) * this->ipc_entry_size;
        if (entry + this->ipc_entry_size > table_size)
            return false;
        table |= MACOS_MIN_KERNEL_ADDRESS;

        ctx.addr = table + entry + this->ipc_entry_ie_object;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &port) || port < MACOS_MIN_KERNEL_ADDRESS)
            return false;

        ctx.addr = port + this->ipc_port_ip_receiver;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &receiver) || receiver < MACOS_MIN_KERNEL_ADDRESS)
            return false;

        if (receiver == this->ipc_space_kernel)
        {
            *pid = 0;
            *process = "kernel";
            return true;
        }

        ctx.addr = receiver + this->ipc_space_is_task;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &task) || task < MACOS_MIN_KERNEL_ADDRESS)
            return false;

        // A port in transit has another port where its space would be: check that this is a task
        ctx.addr = task + this->task_bsd_info_ro;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &proc_ro) || proc_ro < MACOS_MIN_KERNEL_ADDRESS)
            return false;

        ctx.addr = proc_ro + this->proc_ro_pr_task;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &back) || back != task)
            return false;

        ctx.addr = proc_ro + this->proc_ro_pr_proc;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &receiver_proc) || receiver_proc < MACOS_MIN_KERNEL_ADDRESS)
            return false;
    }

    if (!drakvuf_get_process_pid(drakvuf, receiver_proc, pid))
        return false;

    char* name_str = drakvuf_get_process_name(drakvuf, receiver_proc, true);
    if (name_str)
    {
        *process = name_str;
        g_free(name_str);
    }
    return true;
}

/*
 * XPC, what most of macOS talks with, rides on Mach messages: after the header (and the
 * descriptors of a complex message) comes a serialized object, nearly always a dictionary.
 *   "CPX@" (the magic), uint32_t version, then objects: uint32_t type, and for the types
 *   with a variable size a uint32_t length; everything is padded to 4 bytes.
 *   dictionary: length, count, then count times { key string, object }
 * A large object is not in the message but in memory it points to (an out-of-line descriptor).
 */
#define XPC_MAGIC           0x40585043
#define XPC_TYPE_NULL       0x1000
#define XPC_TYPE_BOOL       0x2000
#define XPC_TYPE_INT64      0x3000
#define XPC_TYPE_UINT64     0x4000
#define XPC_TYPE_DOUBLE     0x5000
#define XPC_TYPE_DATE       0x7000
#define XPC_TYPE_DATA       0x8000
#define XPC_TYPE_STRING     0x9000
#define XPC_TYPE_UUID       0xa000
#define XPC_TYPE_FD         0xb000
#define XPC_TYPE_SHMEM      0xc000
#define XPC_TYPE_MACH_SEND  0xd000
#define XPC_TYPE_ARRAY      0xe000
#define XPC_TYPE_DICTIONARY 0xf000

/* Bounds on what is read of a message and on the text made of it */
#define MACOS_XPC_MAX_MESSAGE   0x4000
#define MACOS_XPC_MAX_TEXT      1024
#define MACOS_XPC_MAX_DEPTH     8

/* <mach/message.h> */
#define MACOS_MACH_MSGH_BITS_COMPLEX    0x80000000U
#define MACOS_MACH_USER_HEADER_SIZE     24
#define MACOS_MACH_MSG_OOL_DESCRIPTOR   1

static bool xpc_u32(const std::vector<uint8_t>& data, size_t& pos, uint32_t* value)
{
    if (pos + 4 > data.size())
        return false;
    memcpy(value, data.data() + pos, 4);
    pos += 4;
    return true;
}

static bool xpc_object(const std::vector<uint8_t>& data, size_t& pos, std::string& out, int depth);

/* int64, uint64, date and double: 8 bytes */
static bool xpc_number(const std::vector<uint8_t>& data, size_t& pos, std::string& out, uint32_t type)
{
    uint64_t value = 0;

    if (pos + 8 > data.size())
        return false;
    memcpy(&value, data.data() + pos, 8);
    pos += 8;

    if (type == XPC_TYPE_DOUBLE)
    {
        double number = 0;
        memcpy(&number, &value, 8);
        out += std::to_string(number);
    }
    else
        out += type == XPC_TYPE_INT64 ? std::to_string((int64_t)value) : std::to_string(value);
    return true;
}

/* string and data: a length, then the bytes */
static bool xpc_bytes(const std::vector<uint8_t>& data, size_t& pos, std::string& out, uint32_t type)
{
    uint32_t length = 0;

    if (!xpc_u32(data, pos, &length) || length > data.size() - pos)
        return false;

    if (type == XPC_TYPE_STRING)
    {
        out += "'";
        for (uint32_t i = 0; i < length && data[pos + i]; i++)
        {
            char c = (char)data[pos + i];
            out += (c >= 0x20 && c < 0x7f && c != '\'') ? c : '?';
        }
        out += "'";
    }
    else
        out += "<" + std::to_string(length) + " bytes>";

    pos += (length + 3) & ~3U;
    return true;
}

/* The key of a dictionary entry: a string padded to 4 bytes */
static bool xpc_key(const std::vector<uint8_t>& data, size_t& pos, std::string& out)
{
    size_t key = pos;
    while (pos < data.size() && data[pos])
        pos++;
    if (pos >= data.size())
        return false;

    out.append((const char*)data.data() + key, pos - key);
    out += ":";
    pos = (pos + 4) & ~(size_t)3;
    return true;
}

/* array and dictionary: a length, a count, then the objects, each after its key in a dictionary */
static bool xpc_container(const std::vector<uint8_t>& data, size_t& pos, std::string& out, uint32_t type, int depth)
{
    uint32_t length = 0;
    uint32_t count = 0;
    bool dictionary = type == XPC_TYPE_DICTIONARY;

    if (!xpc_u32(data, pos, &length) || !xpc_u32(data, pos, &count) || count > 4096)
        return false;

    out += dictionary ? "{" : "[";
    for (uint32_t i = 0; i < count; i++)
    {
        if (i)
            out += ",";
        if (dictionary && !xpc_key(data, pos, out))
            return false;
        if (!xpc_object(data, pos, out, depth + 1))
            return false;
    }
    out += dictionary ? "}" : "]";
    return true;
}

/* The objects of a fixed size, or whose value is elsewhere */
static bool xpc_small(const std::vector<uint8_t>& data, size_t& pos, std::string& out, uint32_t type)
{
    uint32_t value = 0;

    switch (type)
    {
        case XPC_TYPE_NULL:
            out += "null";
            return true;
        case XPC_TYPE_BOOL:
            if (!xpc_u32(data, pos, &value))
                return false;
            out += value ? "true" : "false";
            return true;
        case XPC_TYPE_UUID:
            if (pos + 16 > data.size())
                return false;
            out += "<uuid>";
            pos += 16;
            return true;
        case XPC_TYPE_FD:
        case XPC_TYPE_MACH_SEND:
            // The descriptor or the port travels in the descriptors of the message
            out += type == XPC_TYPE_FD ? "<fd>" : "<port>";
            return true;
        case XPC_TYPE_SHMEM:
            if (!xpc_u32(data, pos, &value))
                return false;
            out += "<shmem>";
            return true;
        default:
            // A type this does not know, whose size is unknown: stop here
            out += "<type " + std::to_string(type >> 12) + ">";
            return false;
    }
}

static bool xpc_object(const std::vector<uint8_t>& data, size_t& pos, std::string& out, int depth)
{
    uint32_t type = 0;

    if (depth > MACOS_XPC_MAX_DEPTH || out.size() > MACOS_XPC_MAX_TEXT || !xpc_u32(data, pos, &type))
        return false;

    switch (type)
    {
        case XPC_TYPE_INT64:
        case XPC_TYPE_UINT64:
        case XPC_TYPE_DATE:
        case XPC_TYPE_DOUBLE:
            return xpc_number(data, pos, out, type);
        case XPC_TYPE_STRING:
        case XPC_TYPE_DATA:
            return xpc_bytes(data, pos, out, type);
        case XPC_TYPE_ARRAY:
        case XPC_TYPE_DICTIONARY:
            return xpc_container(data, pos, out, type, depth);
        default:
            return xpc_small(data, pos, out, type);
    }
}

/* The text of the XPC object at the start of `data`, as far as it can be read; empty if it is not XPC. */
static std::string xpc_text(const std::vector<uint8_t>& data)
{
    std::string out;
    size_t pos = 0;
    uint32_t magic = 0;
    uint32_t version = 0;

    if (!xpc_u32(data, pos, &magic) || magic != XPC_MAGIC || !xpc_u32(data, pos, &version))
        return out;

    if (!xpc_object(data, pos, out, 0))
        out += "...";
    if (out.size() > MACOS_XPC_MAX_TEXT)
    {
        out.resize(MACOS_XPC_MAX_TEXT);
        out += "...";
    }
    return out;
}

/*
 * The XPC object of a message being sent: read from the sender's buffer, or from the memory
 * the first out-of-line descriptor points to.
 *   mach_msg_header_t (24 bytes for a 64-bit process) [ uint32_t descriptor count, descriptors ] body
 *   port descriptor: 12 bytes; the others: 16 bytes, with the type in the 12th byte of each;
 *   mach_msg_ool_descriptor64_t { uint64_t address; uint32_t flags and type; uint32_t size; }
 */
std::string macos_syscalls::xpc_payload(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t message, uint32_t bits, uint32_t send_size)
{
    std::vector<uint8_t> data(std::min<uint32_t>(send_size, MACOS_XPC_MAX_MESSAGE));
    size_t pos = MACOS_MACH_USER_HEADER_SIZE;
    addr_t ool_address = 0;
    uint32_t ool_size = 0;

    if (data.size() <= pos + 8)
        return std::string();

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = message
    );

    if (VMI_FAILURE == vmi_read(vmi, &ctx, data.size(), data.data(), nullptr))
        return std::string();

    if (bits & MACOS_MACH_MSGH_BITS_COMPLEX)
    {
        uint32_t count = 0;
        if (!xpc_u32(data, pos, &count) || count > 256)
            return std::string();

        for (uint32_t i = 0; i < count; i++)
        {
            if (pos + 12 > data.size())
                return std::string();

            uint8_t type = data[pos + 11];
            if (type == MACOS_MACH_MSG_OOL_DESCRIPTOR && pos + 16 <= data.size() && !ool_address)
            {
                memcpy(&ool_address, data.data() + pos, 8);
                memcpy(&ool_size, data.data() + pos + 12, 4);
            }
            pos += type ? 16 : 12;
        }
    }

    std::string text;
    if (pos < data.size())
        text = xpc_text(std::vector<uint8_t>(data.begin() + pos, data.end()));

    if (text.empty() && ool_address && ool_size > 8)
    {
        std::vector<uint8_t> ool(std::min<uint32_t>(ool_size, MACOS_XPC_MAX_MESSAGE));
        ctx.addr = ool_address;
        if (VMI_SUCCESS == vmi_read(vmi, &ctx, ool.size(), ool.data(), nullptr))
            text = xpc_text(ool);
    }

    return text;
}

static const char* mach_msg_operation(bool send, bool receive)
{
    if (send)
        return receive ? "send|receive" : "send";
    return receive ? "receive" : "none";
}

/*
 * With MACH64_MSG_VECTOR the first argument is an array, of send_size elements, of
 *   mach_msg_vector_t { uint64_t msgv_data; uint64_t msgv_rcv_addr; uint32_t msgv_send_size; uint32_t msgv_rcv_size; }
 * whose first element is the message itself. *size is 0 when the array cannot be read.
 */
static void first_vector_element(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* message, uint32_t* size)
{
    uint64_t vector[3] = { 0 };
    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = *message
    );

    if (VMI_SUCCESS == vmi_read(vmi, &ctx, sizeof(vector), vector, nullptr))
    {
        *message = vector[0];
        *size = (uint32_t)(vector[2] & 0xffffffff);
    }
    else
        *size = 0;
}

/*
 * mach_msg2_trap() gets the header of the message in registers, two 32-bit fields per argument:
 *   data, options, msgh_bits | send_size << 32, msgh_remote_port | msgh_local_port << 32,
 *   msgh_voucher_port | msgh_id << 32, desc_count | rcv_name << 32, rcv_size | priority << 32, timeout
 * msgh_id tells what is asked: for the messages the kernel answers itself it is the number of
 * a MIG routine, whose name comes from the kernel's table of them.
 */
void macos_syscalls::decode_mach_msg2(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::vector<uint64_t>& values)
{
    uint64_t options = values[1];
    uint32_t send_size = values[2] >> 32;
    uint32_t remote_port = values[3] & 0xffffffff;
    uint32_t local_port = values[3] >> 32;
    int32_t msgh_id = (int32_t)(values[4] >> 32);
    uint32_t rcv_name = values[5] >> 32;
    bool send = options & MACOS_MACH64_SEND_MSG;
    bool receive = options & MACOS_MACH64_RCV_MSG;

    this->fmt_args.push_back(keyval("Operation", fmt::Rstr(std::string(mach_msg_operation(send, receive)))));

    if (send)
    {
        this->fmt_args.push_back(keyval("MsgId", fmt::Nval((uint64_t)(uint32_t)msgh_id)));
        this->fmt_args.push_back(keyval("SendSize", fmt::Nval((uint64_t)send_size)));
        this->fmt_args.push_back(keyval("RemotePort", fmt::Xval((uint64_t)remote_port)));
        this->fmt_args.push_back(keyval("LocalPort", fmt::Xval((uint64_t)local_port)));

        vmi_pid_t pid = 0;
        std::string process;
        if (this->port_receiver(drakvuf, info, remote_port, &pid, &process))
        {
            this->fmt_args.push_back(keyval("DestPID", fmt::Nval((uint64_t)pid)));
            this->fmt_args.push_back(keyval("DestProcess", fmt::Estr(process)));

            // Only the kernel's own ports speak the kernel's MIG subsystems
            auto routine = this->mig_routines.find(msgh_id);
            if (!pid && routine != this->mig_routines.end())
                this->fmt_args.push_back(keyval("Routine", fmt::Estr(routine->second)));
        }

        // What is said, when it is XPC: only processes speak it, the kernel does not
        if (pid || process.empty())
        {
            addr_t message = values[0];
            uint32_t message_size = send_size;

            if (options & MACOS_MACH64_MSG_VECTOR)
                first_vector_element(drakvuf, info, &message, &message_size);

            std::string xpc = this->xpc_payload(drakvuf, info, message, (uint32_t)(values[2] & 0xffffffff), message_size);
            if (!xpc.empty())
                this->fmt_args.push_back(keyval("XPC", fmt::Estr(xpc)));
        }
    }

    if (receive)
        this->fmt_args.push_back(keyval("ReceivePort", fmt::Xval((uint64_t)rcv_name)));
}

/*
 * The MIG routines of the kernel: mig_buckets[] holds, for each message number, the function
 * that unpacks the message and calls the routine. MIG names it _X<routine>.
 *   typedef struct { mach_msg_id_t num; int kobjidx; mig_kern_routine_t kroutine; ... } mig_hash_t;
 */
void macos_syscalls::load_mig_routines(drakvuf_t drakvuf, const std::unordered_map<addr_t, std::string>& names)
{
    addr_t table = 0;
    addr_t num_offset = 0;
    addr_t routine_offset = 0;
    size_t entry_size = 0;
    size_t count = 0;

    if (!drakvuf_get_kernel_symbol_va(drakvuf, "mig_buckets", &table) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "mig_hash_t", "num", &num_offset) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "mig_hash_t", "kroutine", &routine_offset) ||
        !drakvuf_get_kernel_struct_size(drakvuf, "mig_hash_t", &entry_size))
    {
        PRINT_DEBUG("[SYSCALLS] The profile lacks mig_buckets or mig_hash_t\n");
        return;
    }

    auto vmi = vmi_lock_guard(drakvuf);

    // The number of entries is the length of the array, which the profile has as the symbol's type
    json_object* json = vmi_get_kernel_json(vmi);
    json_object* symbols = nullptr;
    json_object* symbol = nullptr;
    json_object* type = nullptr;
    json_object* jcount = nullptr;
    if (json_object_object_get_ex(json, "symbols", &symbols) && json_object_object_get_ex(symbols, "mig_buckets", &symbol) &&
        json_object_object_get_ex(symbol, "type", &type) && json_object_object_get_ex(type, "count", &jcount))
        count = json_object_get_uint64(jcount);

    if (!count || count > 0x10000)
        return;

    for (size_t i = 0; i < count; i++)
    {
        uint32_t num = 0;
        addr_t routine = 0;
        if (VMI_FAILURE == vmi_read_32_va(vmi, table + i * entry_size + num_offset, 0, &num) || !num)
            continue;
        if (VMI_FAILURE == vmi_read_addr_va(vmi, table + i * entry_size + routine_offset, 0, &routine))
            continue;

        auto it = names.find(routine);
        if (it == names.end())
            continue;

        this->mig_routines.emplace((int32_t)num, it->second.compare(0, 2, "_X") ? it->second : it->second.substr(2));
    }

    PRINT_DEBUG("[SYSCALLS] %zu MIG routines named\n", this->mig_routines.size());
}

void macos_syscalls::load_port_offsets(drakvuf_t drakvuf)
{
    addr_t space_addr = 0;

    this->port_offsets_ok =
        drakvuf_get_kernel_struct_size(drakvuf, "proc", &this->proc_size) &&
        drakvuf_get_kernel_struct_size(drakvuf, "ipc_entry", &this->ipc_entry_size) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "task", "itk_space", &this->task_itk_space) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "task", "bsd_info_ro", &this->task_bsd_info_ro) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "ipc_space", "is_table", &this->ipc_space_is_table) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "ipc_space", "is_task", &this->ipc_space_is_task) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "ipc_entry", "ie_object", &this->ipc_entry_ie_object) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "ipc_port", "ip_receiver", &this->ipc_port_ip_receiver) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "proc_ro", "pr_proc", &this->proc_ro_pr_proc) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "proc_ro", "pr_task", &this->proc_ro_pr_task);

    if (!this->port_offsets_ok)
    {
        PRINT_DEBUG("[SYSCALLS] The profile lacks the structures of Mach ports: receivers will not be named\n");
        return;
    }

    if (drakvuf_get_kernel_symbol_va(drakvuf, "ipc_space_kernel", &space_addr))
    {
        auto vmi = vmi_lock_guard(drakvuf);
        if (VMI_FAILURE == vmi_read_addr_va(vmi, space_addr, 0, &this->ipc_space_kernel))
            this->ipc_space_kernel = 0;
    }
}

event_response_t macos_syscalls::syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_syscall_data>(info);
    std::vector<uint64_t> values(params->args.size(), 0);

    if (!values.empty())
    {
        // The arguments are in kernel memory of the calling thread, which the current page table maps
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = params->mach ? info->regs->rdi : info->regs->rsi
        );

        if (VMI_FAILURE == vmi_read(vmi, &ctx, values.size() * sizeof(uint64_t), values.data(), nullptr))
        {
            PRINT_DEBUG("[SYSCALLS] Failed to read the arguments of %s\n", info->trap->name);
            values.assign(values.size(), 0);
        }
    }

    this->fmt_args.clear();
    for (size_t i = 0; i < values.size(); i++)
    {
        const auto& arg = params->args[i];
        uint64_t value = arg.size < 8 ? values[i] & ((1ULL << (arg.size * 8)) - 1) : values[i];

        if (arg.is_path && value)
        {
            char* cstr = drakvuf_read_ascii_str(drakvuf, info, value);
            if (cstr)
            {
                std::string str = cstr;
                g_free(cstr);
                this->fmt_args.push_back(keyval(arg.name.c_str(), fmt::Estr(str)));
                continue;
            }
        }
        this->fmt_args.push_back(keyval(arg.name.c_str(), fmt::Xval(value)));
    }

    if (params->mach_msg2 && values.size() >= 7)
        this->decode_mach_msg2(drakvuf, info, values);

    fmt::print(this->m_output_format, "syscall", drakvuf, info,
        keyval("Module", fmt::Qstr(std::move(info->trap->breakpoint.module))),
        keyval("vCPU", fmt::Nval(info->vcpu)),
        keyval("CR3", fmt::Xval(info->regs->cr3)),
        keyval("Syscall", fmt::Nval((uint64_t)(params->num))),
        keyval("NArgs", fmt::Nval(params->args.size())),
        keyval("Type", fmt::Estr(std::string(params->mach ? macos_mach_table.type : macos_bsd_table.type))),
        this->fmt_args
    );

    // Without its thread a return cannot be told from another one's
    if (this->disable_sysret || !info->proc_data.tid)
        return VMI_EVENT_RESPONSE_NONE;

    if (macos_never_returns.count(info->trap->name))
    {
        this->pending.erase(((uint64_t)info->proc_data.pid << 32) | info->proc_data.tid);
        return VMI_EVENT_RESPONSE_NONE;
    }

    // Where the handler returns: the address its caller pushed, found at the top of the stack on entry
    addr_t return_address = drakvuf_get_function_return_address(drakvuf, info);
    if (return_address && !this->is_resumed(info, return_address) && this->watch_return(drakvuf, info, return_address))
        this->expect_return(info, params, return_address);

    return VMI_EVENT_RESPONSE_NONE;
}

bool macos_syscalls::register_hook(const std::string& name, uint16_t number, bool mach, bool wide_result, std::vector<macos_syscall_arg> args)
{
    auto hook = createSyscallHook<macos_syscall_data>(name, &macos_syscalls::syscall_cb, name);
    if (!hook)
    {
        PRINT_DEBUG("[SYSCALLS] Failed to register %s\n", name.c_str());
        return false;
    }

    auto params = libhook::GetTrapParams<macos_syscall_data>(hook->trap_);
    params->num = number;
    params->mach = mach;
    params->wide_result = wide_result;
    params->mach_msg2 = mach && name == "mach_msg2_trap";
    params->args = std::move(args);

    // Several slots can share a handler; the first number seen is the one reported.
    this->hooks.emplace(hook->trap_->breakpoint.addr, std::move(hook));
    return true;
}

/* The handlers are in __TEXT, which starts at _mh_execute_header: one slide for all. */
static void load_text_symbols(json_object* symbols, addr_t slide, std::unordered_map<addr_t, std::string>& names)
{
    json_object_object_foreach(symbols, symbol, value)
    {
        json_object* address = nullptr;
        if (json_object_object_get_ex(value, "address", &address))
            names.emplace(json_object_get_uint64(address) + slide, symbol);
    }
}

/* The handler and the argument count of a table entry: sy_narg is an int16_t, mach_trap_arg_count an unsigned char */
static bool read_table_entry(vmi_instance_t vmi, bool mach, addr_t handler_addr, addr_t narg_addr, addr_t* handler, uint16_t* narg)
{
    uint8_t narg8 = 0;

    if (VMI_FAILURE == vmi_read_addr_va(vmi, handler_addr, 0, handler))
        return false;

    if (!mach)
        return VMI_SUCCESS == vmi_read_16_va(vmi, narg_addr, 0, narg);

    if (VMI_FAILURE == vmi_read_8_va(vmi, narg_addr, 0, &narg8))
        return false;
    *narg = narg8;
    return true;
}

bool macos_syscalls::trap_table_entries(drakvuf_t drakvuf, bool mach)
{
    const macos_table& layout = mach ? macos_mach_table : macos_bsd_table;
    addr_t table = 0;
    addr_t count_addr = 0;
    addr_t text = 0;
    addr_t text_in_binary = 0;
    addr_t handler_offset = 0;
    addr_t narg_offset = 0;
    addr_t return_type_offset = 0;
    size_t entry_size = 0;

    if (!drakvuf_get_kernel_symbol_va(drakvuf, layout.table, &table) ||
        !drakvuf_get_kernel_symbol_va(drakvuf, layout.count, &count_addr) ||
        !drakvuf_get_kernel_symbol_va(drakvuf, "_mh_execute_header", &text) ||
        !drakvuf_get_kernel_symbol_rva(drakvuf, "_mh_execute_header", &text_in_binary) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, layout.entry, layout.handler, &handler_offset) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, layout.entry, layout.narg, &narg_offset) ||
        !drakvuf_get_kernel_struct_size(drakvuf, layout.entry, &entry_size))
    {
        PRINT_DEBUG("[SYSCALLS] The profile lacks %s, %s or struct %s\n", layout.table, layout.count, layout.entry);
        return false;
    }

    // Without it the results are read as ints
    bool has_return_type = !mach && drakvuf_get_kernel_struct_member_rva(drakvuf, layout.entry, "sy_return_type", &return_type_offset);

    struct table_entry
    {
        uint16_t number;
        bool wide_result;
        std::string name;
        std::vector<macos_syscall_arg> args;
    };
    std::vector<table_entry> entries;

    {
        auto vmi = vmi_lock_guard(drakvuf);
        json_object* json = vmi_get_kernel_json(vmi);
        json_object* symbols = nullptr;
        uint32_t count = 0;

        std::unordered_map<addr_t, std::string>& names = this->text_symbols;
        if (names.empty() && json_object_object_get_ex(json, "symbols", &symbols))
            load_text_symbols(symbols, text - text_in_binary, names);

        if (VMI_FAILURE == vmi_read_32_va(vmi, count_addr, 0, &count) || !count || count > 4096)
        {
            PRINT_DEBUG("[SYSCALLS] Implausible %s: %u\n", layout.count, count);
            return false;
        }

        for (uint32_t number = 0; number < count; number++)
        {
            addr_t entry = table + number * entry_size;
            addr_t handler = 0;
            uint16_t narg = 0;

            if (!read_table_entry(vmi, mach, entry + handler_offset, entry + narg_offset, &handler, &narg))
                continue;

            auto it = names.find(handler);
            if (it == names.end() || macos_not_a_syscall.count(it->second))
                continue;
            if (!this->filter.empty() && !this->filter.count(it->second))
                continue;

            uint32_t return_type = 0;
            if (has_return_type && VMI_FAILURE == vmi_read_32_va(vmi, entry + return_type_offset, 0, &return_type))
                return_type = 0;

            entries.push_back({ static_cast<uint16_t>(number), return_type >= MACOS_SYSCALL_RET_OFF_T, it->second, this->get_arguments(json, it->second, std::min<int16_t>(narg, 16)) });
        }
    }

    [[maybe_unused]] size_t before = this->hooks.size();
    bool check = !entries.empty() || !this->filter.empty();
    for (auto& entry : entries)
    {
        if (!this->register_hook(entry.name, entry.number, mach, entry.wide_result, std::move(entry.args)))
            check = false;
    }

    PRINT_DEBUG("[SYSCALLS] %zu %s system calls trapped\n", this->hooks.size() - before, layout.type);
    return check;
}

macos_syscalls::macos_syscalls(drakvuf_t drakvuf, const syscalls_config* config, output_format_t output)
    : syscalls_base(drakvuf, config, output)
    , port_offsets_ok(), proc_size(), ipc_entry_size(), task_itk_space(), task_bsd_info_ro(), ipc_space_is_table()
    , ipc_space_is_task(), ipc_entry_ie_object(), ipc_port_ip_receiver(), proc_ro_pr_proc(), proc_ro_pr_task()
    , ipc_space_kernel()
{
    if (!this->trap_table_entries(drakvuf, false))
        PRINT_DEBUG("[SYSCALLS] Failed to set breakpoints on some BSD system calls.\n");

    if (!this->trap_table_entries(drakvuf, true))
        PRINT_DEBUG("[SYSCALLS] Failed to set breakpoints on some Mach traps.\n");

    if (!this->disable_sysret && !this->hooks.empty())
    {
        for (int mach = 0; mach < 2; mach++)
        {
            const char* name = mach ? "thread_syscall_return" : "unix_syscall_return";
            auto hook = createSyscallHook<macos_syscall_data>(name, &macos_syscalls::continued_cb, name);
            if (!hook)
            {
                fprintf(stderr, "[SYSCALLS] Failed to hook %s: the returns of the calls that wait will be missing or wrong\n", name);
                continue;
            }
            libhook::GetTrapParams<macos_syscall_data>(hook->trap_)->mach = mach;
            this->continuation_hooks.push_back(std::move(hook));
        }
    }

    // What is needed to make sense of the Mach messages, when mach_msg2_trap is traced
    for (const auto& hook : this->hooks)
    {
        if (libhook::GetTrapParams<macos_syscall_data>(hook.second->trap_)->mach_msg2)
        {
            this->load_mig_routines(drakvuf, this->text_symbols);
            this->load_port_offsets(drakvuf);
            break;
        }
    }
    this->text_symbols.clear();
}
