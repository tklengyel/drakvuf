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
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

#include "plugins/output_format.h"
#include "apimon.h"
#include "macos.h"

/* How many processes are tried to find a function and set its breakpoint */
#define MACOS_APIMON_MAX_PROCESSES 64

/* The calls whose return is waited for: above that, a call is reported without its result */
#define MACOS_APIMON_MAX_PENDING 4096

static void process_visitor(drakvuf_t drakvuf, addr_t process, void* ctx)
{
    static_cast<std::vector<addr_t>*>(ctx)->push_back(process);
}

void macos_apimon::print_call(drakvuf_trap_info_t* info, const macos_api_hook* hook, const std::vector<std::string>& arguments,
    addr_t called_from, const uint64_t* return_value)
{
    std::vector<fmt::Rstr<std::string>> fmt_args;
    for (const auto& argument : arguments)
        fmt_args.push_back(fmt::Rstr(argument));

    std::optional<fmt::Xval<uint64_t>> ret;
    if (return_value)
        ret = fmt::Xval(*return_value);

    // The event is named after the function, wherever it is reported from
    const char* trap_name = info->trap->name;
    info->trap->name = hook->entry.function_name.c_str();
    fmt::print(m_output_format, "apimon", drakvuf, info,
        keyval("Event", fmt::Rstr("api_called")),
        keyval("Module", fmt::Estr(hook->entry.dll_name)),
        keyval("CalledFrom", fmt::Xval(called_from)),
        keyval("ReturnValue", ret),
        keyval("Arguments", fmt_args)
    );
    info->trap->name = trap_name;
}

event_response_t macos_apimon::return_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_api_result>(info);
    // The same place is returned to from other depths of the stack when a function calls itself
    if (!params->verifyResultCallParams(drakvuf, info) || info->regs->rsp != params->stack)
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t return_value = info->regs->rax;
    this->print_call(info, params->hook, params->arguments, info->regs->rip, &return_value);

    auto id = params->id;
    this->ret_hooks.erase(id);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_apimon::exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /* void proc_exit(proc_t p): the calls its threads were ended in do not return, and are reported without a result */
    vmi_pid_t pid = -1;
    addr_t process = drakvuf_get_function_argument(drakvuf, info, 1);
    if (!drakvuf_get_process_pid(drakvuf, process, &pid) || pid < 0)
        return VMI_EVENT_RESPONSE_NONE;

    // The identifier of a hook begins with the PID: see make_hook_id()
    auto first = this->ret_hooks.lower_bound({ (uint64_t)pid << 32, 0 });
    auto last = this->ret_hooks.lower_bound({ ((uint64_t)pid + 1) << 32, 0 });
    while (first != last)
    {
        // exec() gives the PID to another proc
        auto call = first++;
        if (libhook::GetTrapParams<macos_api_result>(call->second->trap_)->process == process)
            this->drop_call(info, call);
    }
    return VMI_EVENT_RESPONSE_NONE;
}

void macos_apimon::drop_call(drakvuf_trap_info_t* info, pending_calls::iterator call)
{
    auto params = libhook::GetTrapParams<macos_api_result>(call->second->trap_);
    const proc_data_t current = info->proc_data;
    info->proc_data.name = params->process_name.c_str();
    info->proc_data.tid = (uint32_t)call->first.first;
    this->print_call(info, params->hook, params->arguments, params->called_from, nullptr);
    info->proc_data = current;
    this->ret_hooks.erase(call);
}

bool macos_apimon::find_place(drakvuf_trap_info_t* info, const macos_api_hook* hook, addr_t stack, addr_t called_from, std::pair<uint64_t, addr_t>& id)
{
    /*
     * A function that ends by jumping to another one leaves it its place in the stack: the low bits tell
     * them apart. Any other call that began there was left without a return, by longjmp() or an exception.
     */
    id = make_hook_id(info, stack & ~7ULL);
    bool found = false;
    for (addr_t place = id.second; place < (stack & ~7ULL) + 8; place++)
    {
        auto call = this->ret_hooks.find({ id.first, place });
        if (call != this->ret_hooks.end())
        {
            auto params = libhook::GetTrapParams<macos_api_result>(call->second->trap_);
            if (params->called_from == called_from && params->hook != hook)
                continue;
            this->drop_call(info, call);
        }
        if (!found)
            id.second = place;
        found = true;
    }
    return found;
}

event_response_t macos_apimon::call_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto hook = static_cast<macos_api_hook*>(info->trap->data);
    auto plugin = hook->plugin;

    // The breakpoint is on memory the kernel can also reach: only calls from user mode count
    if ((info->regs->cs_sel & 3) != 3)
        return VMI_EVENT_RESPONSE_NONE;

    // The arguments are read now: what they point to may be gone when the function returns
    std::vector<std::string> arguments;
    int number = 1;
    for (const auto& printer : hook->entry.argument_printers)
        arguments.push_back(printer->print(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, number++)));

    addr_t called_from = drakvuf_get_function_return_address(drakvuf, info);

    if (plugin->ret_hooks.size() >= MACOS_APIMON_MAX_PENDING && !plugin->told_full)
    {
        fprintf(stderr, "[APIMON] %d calls have not returned: the next ones are reported without their result\n", MACOS_APIMON_MAX_PENDING);
        plugin->told_full = true;
    }

    // The call is reported when it returns, with its result, unless the hooks file says it has none
    const addr_t stack = info->regs->rsp + sizeof(addr_t);
    std::pair<uint64_t, addr_t> id;
    if (!hook->entry.no_retval && called_from && plugin->ret_hooks.size() < MACOS_APIMON_MAX_PENDING &&
        plugin->find_place(info, hook, stack, called_from, id))
    {
        auto ret_hook = plugin->createReturnHook<macos_api_result>(info, &macos_apimon::return_cb, hook->entry.function_name.c_str());
        if (ret_hook)
        {
            auto params = libhook::GetTrapParams<macos_api_result>(ret_hook->trap_);
            params->setResultCallParams(drakvuf, info);
            params->hook = hook;
            params->arguments = std::move(arguments);

            params->stack = stack;
            params->called_from = called_from;
            params->process = info->proc_data.base_addr;
            params->process_name = info->proc_data.name ?: "";
            params->id = id;
            plugin->ret_hooks[id] = std::move(ret_hook);
            return VMI_EVENT_RESPONSE_NONE;
        }
    }

    plugin->print_call(info, hook, arguments, called_from, nullptr);
    return VMI_EVENT_RESPONSE_NONE;
}

bool macos_apimon::set_hook(macos_api_hook* hook, const std::vector<addr_t>& processes)
{
    size_t tried = 0;

    for (addr_t process : processes)
    {
        if (tried++ >= MACOS_APIMON_MAX_PROCESSES)
            break;

        addr_t dtb = 0;
        addr_t va = drakvuf_exportsym_to_va(drakvuf, process, hook->entry.dll_name.c_str(), hook->entry.function_name.c_str());
        if (!va || !drakvuf_get_process_dtb(drakvuf, process, &dtb))
            continue;

        hook->trap = {};
        hook->trap.type = BREAKPOINT;
        hook->trap.name = hook->entry.function_name.c_str();
        hook->trap.cb = &macos_apimon::call_cb;
        hook->trap.data = hook;
        hook->trap.breakpoint.lookup_type = LOOKUP_DTB;
        hook->trap.breakpoint.dtb = dtb;
        hook->trap.breakpoint.addr_type = ADDR_VA;
        hook->trap.breakpoint.addr = va;
        hook->trap.ttl = UNLIMITED_TTL;

        // The page of the function may not be in memory in this process: another may have it
        if (drakvuf_add_trap(drakvuf, &hook->trap))
        {
            PRINT_DEBUG("[APIMON] %s!%s traced at 0x%" PRIx64 "\n", hook->entry.dll_name.c_str(), hook->entry.function_name.c_str(), va);
            return true;
        }
    }

    return false;
}

void macos_apimon::read_hooks_file(const apimon_config* config)
{
    std::ifstream ifs(config->dll_hooks_list, std::ifstream::in);
    if (!ifs)
    {
        std::cerr << "Cannot open the hooks file " << config->dll_hooks_list << "\n";
        throw -1;
    }

    PrinterConfig printer_config{};
    printer_config.print_no_addr = config->print_no_addr;

    std::string line;
    for (size_t line_no = 1; std::getline(ifs, line); line_no++)
    {
        if (line.empty() || line[0] == '#')
            continue;

        auto hook = std::make_unique<macos_api_hook>();
        try
        {
            std::stringstream ss(line);
            hook->entry = parse_entry(ss, printer_config);
        }
        catch (const std::runtime_error& exc)
        {
            std::cerr << "Invalid entry on line " << line_no << " of the hooks file: " << exc.what() << "\n";
            throw -1;
        }

        hook->plugin = this;
        if (hook->entry.actions.log)
            this->hooks.push_back(std::move(hook));
    }
}

macos_apimon::macos_apimon(drakvuf_t drakvuf, const apimon_config* config, output_format_t output)
    : pluginex(drakvuf, output)
{
    if (!config->dll_hooks_list)
    {
        PRINT_DEBUG("[APIMON] No hooks file given: nothing to trace\n");
        return;
    }

    // The whole file first: nothing may be thrown once a breakpoint points to this object
    this->read_hooks_file(config);

    std::vector<addr_t> processes;
    drakvuf_enumerate_processes(drakvuf, process_visitor, &processes);

    auto not_found = [&](const std::unique_ptr<macos_api_hook>& hook)
    {
        if (this->set_hook(hook.get(), processes))
            return false;
        fprintf(stderr, "[APIMON] %s!%s was not found in any process\n", hook->entry.dll_name.c_str(), hook->entry.function_name.c_str());
        return true;
    };
    this->hooks.erase(std::remove_if(this->hooks.begin(), this->hooks.end(), not_found), this->hooks.end());

    if (this->hooks.empty())
        return;

    this->exit_hook = createSyscallHook("proc_exit", &macos_apimon::exit_cb);
    if (!this->exit_hook)
        fprintf(stderr, "[APIMON] Failed to hook proc_exit: the calls a process ends in will not be reported\n");
}

macos_apimon::~macos_apimon()
{
    for (auto& hook : this->hooks)
        drakvuf_remove_trap(this->drakvuf, &hook->trap, nullptr);
}
