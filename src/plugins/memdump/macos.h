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

#ifndef MEMDUMP_MACOS_H
#define MEMDUMP_MACOS_H

#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "plugins/plugins_ex.h"

class memdump;
struct memdump_config;

/* A bit-field of a kernel structure, as the profile describes it */
struct macos_memdump_bitfield
{
    addr_t offset;
    unsigned int position;
    unsigned int length;
    bool found;
};

/* An entry of the memory map of a task */
struct macos_memdump_region
{
    addr_t start;
    addr_t end;
    uint32_t protection;
    bool is_sub_map;
};

/* The process a memory map or a thread belongs to */
struct macos_memdump_target
{
    addr_t process;
    addr_t map;
    addr_t dtb;
    vmi_pid_t pid;
};

/* What was read of a memory region: the bytes not in memory are zeroes and counted; failure says why it is not to be saved */
struct macos_memdump_bytes
{
    std::vector<uint8_t> data;
    uint64_t missing;
    const char* failure;
};

/* A change of protection the kernel was asked for: [start, end) is not all executable yet */
struct macos_memdump_change : public PluginResult
{
    macos_memdump_target target;
    addr_t start;
    addr_t end;
    bool is_copy;               // VM_PROT_COPY: what follows was read before the change
    bool is_macho;
    macos_memdump_bytes bytes;
};

/* What is known of a dump: its size is less than the one of the region when that is above the bound */
struct macos_memdump_record
{
    addr_t address;
    uint64_t size;
    uint64_t region_size;
    uint64_t missing;
    const char* reason;
    int number;
    const macos_memdump_target* target;
    addr_t target_address;
    std::string file;
};

/*
 * Memory worth saving on xnu, with the heuristics the plugin has on Windows. All of them are
 * taken where the kernel does the work, whatever the system call or the Mach message that
 * asked for it:
 *
 *   vm_map_protect()                   mprotect(), mach_vm_protect() and vm_protect() end here.
 *                                      A range that was not executable and becomes so is saved:
 *                                      that is how code that was just unpacked is made runnable.
 *                                      It is saved when the call returns, if the kernel agreed:
 *                                      before, the process can still write something else in it.
 *   vm_map_copy_overwrite()            mach_vm_write() is this call and nothing else, and
 *                                      mach_vm_copy() ends in it. The bytes a process writes in
 *                                      the memory of another one are saved.
 *   thread_create_running_internal2()  A thread created in another process, with its registers.
 *   thread_set_state_internal()        The registers of a thread of another process replaced.
 *                                      For both, the executable region the new instruction
 *                                      pointer is in is saved, from the process it belongs to.
 *
 * What a process does to itself with the last three is its own business and is not reported,
 * and neither is anything in the dyld shared cache, which every process maps. A process is
 * told from another by its PID: an exec gives a program a new proc and a new task. The kernel
 * also sets the registers of the first thread of a program, in the name of the process that
 * starts it: the new process is in exec then, and what is done to it meanwhile is not reported.
 *
 * Memory is saved when it becomes executable: what a process maps or makes both writable and
 * executable, and fills afterwards, is not.
 *
 * The names of the dump files, their metadata and the output are those of the Windows plugin.
 * What a dump does not hold is told: RegionSize is the size of a region larger than a dump,
 * MissingBytes what was not in memory, zeroes in the file, and Message says why there is no file.
 * The memory is read through the page tables of the process: what it has not used since it was
 * given it, such as what another process has just written there, counts as not in memory.
 */
class macos_memdump : public pluginex
{
public:
    macos_memdump(drakvuf_t drakvuf, memdump* parent, const memdump_config* config, output_format_t output);
    macos_memdump(const macos_memdump&) = delete;
    macos_memdump& operator=(const macos_memdump&) = delete;

    virtual bool stop_impl() override;

private:
    std::unique_ptr<libhook::SyscallHook> protect_hook;
    std::unique_ptr<libhook::SyscallHook> write_hook;
    std::unique_ptr<libhook::SyscallHook> copy_hook;
    std::unique_ptr<libhook::SyscallHook> copy32_hook;
    std::unique_ptr<libhook::SyscallHook> create_thread_hook;
    std::unique_ptr<libhook::SyscallHook> set_thread_hook;
    std::map<std::pair<uint64_t, addr_t>, std::unique_ptr<libhook::ReturnHook>> return_hooks;

    memdump* const parent; // has the dump folder, the count of dumps and the output format
    uint64_t total_size;   // of the files written so far
    uint64_t total_read;   // the same bytes may be read again and again, for one file
    std::unordered_map<std::string, std::string> saved;    // these files, and the whole SHA-256 of each
    std::unordered_set<uint64_t> copying;                  // the threads that are in mach_vm_copy()

    /* Which of its last two arguments is the protection vm_map_protect() is asked for */
    int protect_prot_argument;

    /* Offsets from the profile */
    size_t proc_size;
    addr_t proc_p_lflag;
    addr_t task_map;
    addr_t vm_map_hdr;
    addr_t vm_map_header_links;
    addr_t vm_map_links_next;
    addr_t vm_map_links_start;
    addr_t vm_map_links_end;
    addr_t vm_map_copy_type;
    addr_t vm_map_copy_offset;
    addr_t vm_map_copy_size;
    addr_t vm_map_copy_c_u;
    addr_t thread_t_tro;
    addr_t thread_ro_tro_task;
    macos_memdump_bitfield entry_protection;
    macos_memdump_bitfield entry_is_sub_map;

    void read_offsets(drakvuf_t drakvuf);

    bool target_of_process(drakvuf_trap_info_t* info, addr_t process, macos_memdump_target* target);
    bool target_of_map(drakvuf_trap_info_t* info, addr_t map, macos_memdump_target* target);
    template<typename Visitor>
    bool visit_map(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, Visitor visitor);
    bool find_region(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, addr_t address, macos_memdump_region* region);
    bool gains_execute(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, addr_t* start, addr_t end);
    bool copy_source(drakvuf_trap_info_t* info, addr_t copy, uint64_t* source, uint64_t* size);
    macos_memdump_bytes read_memory(addr_t dtb, addr_t address, uint64_t size);
    const char* save_file(const std::vector<uint8_t>& data, addr_t address, std::string& name);
    const char* write_file(const std::vector<uint8_t>& data, const std::string& temporary, const std::string& path);
    bool save_metadata(drakvuf_trap_info_t* info, const macos_memdump_record& record);
    void dump(drakvuf_trap_info_t* info, addr_t dtb, addr_t address, uint64_t size, const char* reason,
        const macos_memdump_target* target, addr_t target_address, bool is_write, const macos_memdump_bytes* taken = nullptr);
    void dump_thread_code(drakvuf_trap_info_t* info, addr_t task, const char* reason);

    event_response_t protect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t protect_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t copy_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t copy_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t write_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t create_thread_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t set_thread_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
};

#endif // MEMDUMP_MACOS_H
