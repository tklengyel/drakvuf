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

#ifndef PROCMON_MACOS_H
#define PROCMON_MACOS_H

#include <map>
#include <memory>
#include <string>
#include <unordered_map>

#include "plugins/plugins_ex.h"
#include "helpers/macos_process.h"
#include "linux.h"  // struct procmon_config

struct macos_exec_data : PluginResult
{
    macos_exec_data()
        : PluginResult()
        , image_path()
        , command_line()
        , is_exec()
    {
    }

    std::string image_path;
    std::string command_line;
    bool is_exec;           // execve(), and not posix_spawn()
};

struct macos_fork_data : PluginResult
{
    macos_fork_data()
        : PluginResult()
        , retval()
    {
    }

    addr_t retval;          // the handler's int32_t retval[2]; retval[0] is the child's PID
};

struct macos_fork1_data : PluginResult
{
    macos_fork1_data()
        : PluginResult()
        , child_thread()
    {
    }

    addr_t child_thread;    // where fork1() stores the first thread of the child
};

struct macos_child
{
    int pid;
    addr_t process;
};

/*
 * Process creation and termination on xnu:
 *   posix_spawn, __mac_execve          a program is started (execve() goes through __mac_execve())
 *   fork                               a process is duplicated
 *   fork1                              which child a posix_spawn() made
 *   exit_with_reason                   a process ends: exit(), a fatal signal, a memory-pressure kill
 *   proc_exit                          a process ends because its last thread has ended itself
 *   psignal_internal                   a signal is posted to a process or to a thread
 */
class macos_procmon : public pluginex
{
public:
    /* Hooks */
    std::unique_ptr<libhook::SyscallHook> spawn_hook;
    std::unique_ptr<libhook::SyscallHook> mac_execve_hook;
    std::unique_ptr<libhook::SyscallHook> fork_hook;
    std::unique_ptr<libhook::SyscallHook> fork1_hook;
    std::unique_ptr<libhook::SyscallHook> exit_hook;
    std::unique_ptr<libhook::SyscallHook> proc_exit_hook;
    std::unique_ptr<libhook::SyscallHook> signal_hook;

    /* Return hooks */
    std::map<std::pair<uint64_t, addr_t>, std::unique_ptr<libhook::ReturnHook>> ret_hooks;

    /* The child of the posix_spawn() a thread is in */
    std::map<std::pair<vmi_pid_t, uint32_t>, macos_child> spawned;

    bool child_is_known;    // whether the map above is filled

    /* Procs that exit_with_reason() has been called for, until proc_exit(), and their PIDs */
    std::unordered_map<addr_t, vmi_pid_t> ending;

    macos_process_end process_end;

    /* thread->t_tro->tro_proc: the process of a thread */
    addr_t thread_t_tro;
    addr_t thread_ro_tro_proc;

    /* Callbacks */
    event_response_t spawn_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t exec_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t fork_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t fork1_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t proc_exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t signal_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    /* Return callbacks */
    event_response_t exec_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t fork_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t fork1_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    /* Helpers */
    bool read_arguments(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t* values, size_t count);
    std::string read_string(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr);
    std::string read_string_array(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr);
    void track_exec(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t path, addr_t argv, bool is_exec);
    addr_t process_of_thread(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t thread);
    void print_exit(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t process, uint32_t status);

    macos_procmon(drakvuf_t drakvuf, const procmon_config* config, output_format_t output);
    macos_procmon(const macos_procmon&) = delete;
    macos_procmon& operator=(const macos_procmon&) = delete;
};

#endif // PROCMON_MACOS_H
