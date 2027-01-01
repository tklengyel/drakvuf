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

#ifndef FILEEXTRACTOR_MACOS_H
#define FILEEXTRACTOR_MACOS_H

#include <memory>
#include <string>
#include <vector>

#include "plugins/plugins_ex.h"
#include "plugins/helpers/exclude_matcher.h"
#include "private.h"

/* A flag of a kernel structure: the bit `position` of the 32 bits at `offset` */
struct macos_flag
{
    addr_t offset;
    uint32_t position;
};

/* A page of a file that is in memory */
struct macos_cached_page
{
    uint64_t offset;    // in the file
    uint64_t frame;     // physical page number
};

struct macos_extracted_file
{
    std::string name;
    uint64_t size;          // of the file
    uint64_t extracted;     // bytes of it that were in memory, and are in the dump
    std::string sha256;     // of the dump, when the whole file was in memory
    int idx;
};

/*
 * The files a macOS guest removes, with their content.
 *
 * VNOP_REMOVE() is what unlink() and its variants end in, for APFS and HFS+: the event is the
 * removal of a name, before the filesystem has agreed to it. The file is still whole then. Its
 * content is taken from the page cache, with no call made in the guest: the vnode has a
 * ubc_info, which has the size of the file and the VM object that caches it, and the object has
 * the list of its pages that are in memory, each with its offset in the file and its physical
 * page. What a process wrote and then removes is there, unless it wrote around the cache
 * (F_NOCACHE). A part that was never read or written since the file was last evicted from
 * memory is not: the dump has zeroes in its place, and the event says how many bytes were
 * found (Extracted) out of the size of the file (Size). A file that rename() replaces, or that
 * is emptied first, is not taken.
 *
 * As on Windows, nothing is done without --dump-folder, each file goes to file.<n>.mm with
 * its description in file.<n>.metadata, and the options to bound the size of the files
 * taken, of those hashed, and to exclude names apply. Without the first a file of more than
 * 64 MB is not taken: its pages are read with the guest paused. What is taken in all is
 * bounded too.
 */
class macos_fileextractor : public pluginex
{
public:
    const char* dump_folder;
    uint64_t hash_size;
    uint64_t extract_size;
    const exclude_matcher exclude;
    int sequence_number;
    uint64_t total_size;    // of the content taken so far
    size_t files;           // extracted so far
    bool is_full;           // one did not fit in what they may take

    std::unique_ptr<libhook::SyscallHook> remove_hook;

    /* Offsets from the profile */
    addr_t componentname_cn_nameptr;
    addr_t componentname_cn_namelen;
    addr_t vnode_v_type;
    addr_t vnode_v_un;
    addr_t ubc_info_ui_control;
    addr_t ubc_info_ui_size;
    addr_t vm_object_memq;
    addr_t vm_object_resident_page_count;
    addr_t vm_object_paging_offset;
    addr_t vm_page_vmp_listq;
    addr_t vm_page_vmp_object;
    addr_t vm_page_vmp_offset;
    addr_t vm_page_vmp_phys_page;
    macos_flag vm_page_vmp_absent;
    macos_flag vm_page_vmp_error;
    size_t vm_page_size;

    /* How the kernel packs a pointer to a page, or to the object of a page, in 32 bits */
    addr_t vm_pages;
    uint64_t packing_base;
    uint32_t packing_shift;

    event_response_t remove_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    std::string removed_path(drakvuf_trap_info_t* info, addr_t directory, addr_t component);

    bool read_kernel(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size);
    addr_t read_pointer(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr);
    addr_t unpack_page(uint32_t packed) const;
    std::vector<macos_cached_page> cached_pages(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t object, uint64_t size);
    const char* extract(drakvuf_trap_info_t* info, addr_t vp, macos_extracted_file& file);
    const char* read_file(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t vp, FILE* fp, macos_extracted_file& file);
    bool save_file(vmi_instance_t vmi, FILE* fp, const std::vector<macos_cached_page>& pages, macos_extracted_file& file);
    bool save_metadata(drakvuf_trap_info_t* info, const macos_extracted_file& file);
    void print_file(drakvuf_trap_info_t* info, const macos_extracted_file& file);
    void print_failure(drakvuf_trap_info_t* info, const std::string& filename, const char* message);
    bool read_packing();

    macos_fileextractor(drakvuf_t drakvuf, const fileextractor_config* config, output_format_t output);
    macos_fileextractor(const macos_fileextractor&) = delete;
    macos_fileextractor& operator=(const macos_fileextractor&) = delete;

    virtual bool stop_impl() override;
};

#endif // FILEEXTRACTOR_MACOS_H
