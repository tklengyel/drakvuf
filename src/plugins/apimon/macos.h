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

#ifndef APIMON_MACOS_H
#define APIMON_MACOS_H

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <libusermode/userhook.hpp>
#include "plugins/plugins_ex.h"

struct apimon_config;
class macos_apimon;

/* A function of a user library that is traced */
struct macos_api_hook
{
    plugin_target_config_entry_t entry;
    drakvuf_trap_t trap;
    macos_apimon* plugin;
};

/* A call that has not returned yet */
struct macos_api_result : PluginResult
{
    macos_api_result()
        : PluginResult()
        , hook()
        , arguments()
        , id()
        , stack()
        , called_from()
        , process()
    {
    }

    const macos_api_hook* hook;
    std::vector<std::string> arguments;
    std::pair<uint64_t, addr_t> id; // in ret_hooks
    addr_t stack;                   // the stack pointer once the function has returned
    addr_t called_from;
    addr_t process;
    std::string process_name; // the program may have been replaced since
};

/*
 * Calls to functions of user libraries in a macOS guest. The hooks file has the format of
 * the other guests' (library,function,log,argument types...), a library being named by its
 * path or by its file name:
 *   libsystem_c.dylib,fopen,log,lpstr,lpstr
 * Each function is found through the export tables of a running process and gets a
 * breakpoint. Nearly every library is in the dyld shared cache, mapped at the same address
 * from the same memory in every process: one breakpoint there traces all of them. A function
 * of a library outside the cache is traced only in the processes that share its pages.
 * A call is reported when it returns, with its arguments as they were on entry and its
 * result; on entry, without a result, for the functions the hooks file marks as not returning.
 */
class macos_apimon : public pluginex
{
public:
    std::vector<std::unique_ptr<macos_api_hook>> hooks;

    // By thread and place in its stack
    using pending_calls = std::map<std::pair<uint64_t, addr_t>, std::unique_ptr<libhook::ReturnHook>>;
    pending_calls ret_hooks;
    bool told_full = false;

    std::unique_ptr<libhook::SyscallHook> exit_hook;

    event_response_t exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    static event_response_t call_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t return_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    void print_call(drakvuf_trap_info_t* info, const macos_api_hook* hook, const std::vector<std::string>& arguments,
        addr_t called_from, const uint64_t* return_value);
    void read_hooks_file(const apimon_config* config);
    void drop_call(drakvuf_trap_info_t* info, pending_calls::iterator call);
    bool find_place(drakvuf_trap_info_t* info, const macos_api_hook* hook, addr_t stack, addr_t called_from, std::pair<uint64_t, addr_t>& id);
    bool set_hook(macos_api_hook* hook, const std::vector<addr_t>& processes);

    macos_apimon(drakvuf_t drakvuf, const apimon_config* config, output_format_t output);
    macos_apimon(const macos_apimon&) = delete;
    macos_apimon& operator=(const macos_apimon&) = delete;
    ~macos_apimon();
};

#endif // APIMON_MACOS_H
