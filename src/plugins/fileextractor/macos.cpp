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
#include <inttypes.h>
#include <iomanip>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#include <libdrakvuf/libdrakvuf.h>
#include <libvmi/libvmi.h>

#include "plugins/output_format.h"
#include "macos.h"

/* The most bytes of a file name: NAME_MAX characters of <sys/syslimits.h>, in UTF-8 */
#define MACOS_NAME_MAX 1024

/* <sys/vnode.h>: enum vtype, a regular file */
#define MACOS_VREG 1

#define MACOS_PAGE_SIZE 4096ULL

/* A packed pointer with this bit is an index in the vm_pages array */
#define MACOS_PACKED_FROM_ARRAY 0x80000000U

/* The largest file that is taken when --fileextractor-max-size-extract does not say: its pages are read with the guest paused */
#define MACOS_MAX_FILE_SIZE (64ULL << 20)

/*
 * What all the files of an analysis may take on the disk. The same file can be removed as often
 * as it has names, and each time all of it is read with the guest paused.
 */
#define MACOS_MAX_TOTAL_SIZE (4ULL << 30)
#define MACOS_MAX_FILES 0x10000

static std::string dump_file_name(const char* dump_folder, int idx, const char* extension)
{
    std::stringstream file;
    file << dump_folder << "/file." << std::setw(6) << std::setfill('0') << idx << "." << extension;
    return file.str();
}

/* The hooked function runs in the kernel: the page table of the trap maps what it is given */
bool macos_fileextractor::read_kernel(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size)
{
    if (!addr)
        return false;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, value, nullptr);
}

addr_t macos_fileextractor::read_pointer(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr)
{
    addr_t value = 0;
    return this->read_kernel(vmi, info, addr, &value, sizeof(value)) ? value : 0;
}

/*
 * VM_PAGE_UNPACK_PTR(): a page of the array the kernel allocates at boot is named by its
 * index, anything else (a page created later, the head of a queue) by its distance from a
 * base address, in units of 64 bytes.
 */
addr_t macos_fileextractor::unpack_page(uint32_t packed) const
{
    if (!packed)
        return 0;
    if (packed & MACOS_PACKED_FROM_ARRAY)
        return this->vm_pages + (uint64_t)(packed & ~MACOS_PACKED_FROM_ARRAY) * this->vm_page_size;
    return ((uint64_t)packed << this->packing_shift) + this->packing_base;
}

/*
 * The pages of a VM object that are in memory and hold data of the first `size` bytes.
 *   struct vm_object { vm_page_queue_head_t memq; ... unsigned int resident_page_count; ... }
 *   struct vm_page { ... vm_page_queue_chain_t vmp_listq; ... vmp_object; vmp_offset; ... vmp_phys_page; }
 * memq is the head of a circular list linked through vmp_listq, of packed pointers. The walk
 * is bounded by the count the object gives, and stops at a page that is not of this object:
 * the list was changing.
 */
std::vector<macos_cached_page> macos_fileextractor::cached_pages(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t object, uint64_t size)
{
    std::vector<macos_cached_page> pages;
    uint32_t resident = 0;
    uint32_t next = 0;
    uint64_t paging_offset = 0;
    addr_t head = object + this->vm_object_memq;
    uint32_t packed_object = (uint32_t)((object - this->packing_base) >> this->packing_shift);

    if (!this->read_kernel(vmi, info, object + this->vm_object_resident_page_count, &resident, sizeof(resident)) ||
        !this->read_kernel(vmi, info, object + this->vm_object_paging_offset, &paging_offset, sizeof(paging_offset)) ||
        !this->read_kernel(vmi, info, head, &next, sizeof(next)))
        return pages;

    // A page of the object for each page of the file, and some behind its end: a count above that is not one
    resident = std::min<uint64_t>(resident, 2 * (size / MACOS_PAGE_SIZE + 1));

    for (uint32_t i = 0; i < resident; i++)
    {
        addr_t page = this->unpack_page(next);
        uint32_t owner = 0;
        uint32_t flags = 0;
        uint32_t frame = 0;
        uint64_t offset = 0;

        if (!page || page == head)
            break;
        if (!this->read_kernel(vmi, info, page + this->vm_page_vmp_object, &owner, sizeof(owner)) || owner != packed_object ||
            !this->read_kernel(vmi, info, page + this->vm_page_vmp_offset, &offset, sizeof(offset)) ||
            !this->read_kernel(vmi, info, page + this->vm_page_vmp_phys_page, &frame, sizeof(frame)) ||
            !this->read_kernel(vmi, info, page + this->vm_page_vmp_absent.offset, &flags, sizeof(flags)) ||
            !this->read_kernel(vmi, info, page + this->vm_page_vmp_listq, &next, sizeof(next)))
            break;

        // A page that is being read from the disk, or could not be, holds nothing yet
        bool absent = (flags >> this->vm_page_vmp_absent.position) & 1;
        if (this->vm_page_vmp_error.offset == this->vm_page_vmp_absent.offset)
            absent = absent || ((flags >> this->vm_page_vmp_error.position) & 1);

        // The object caches the file from paging_offset on, which is 0 for a file
        if (!absent && offset >= paging_offset && offset - paging_offset < size)
            pages.push_back({ offset - paging_offset, frame });
    }

    std::sort(pages.begin(), pages.end(), [](const macos_cached_page& a, const macos_cached_page& b)
    {
        return a.offset < b.offset;
    });

    return pages;
}

/* The file as it is in memory: the pages at their place, zeroes where there is none. Called with the guest paused. */
bool macos_fileextractor::save_file(vmi_instance_t vmi, FILE* fp, const std::vector<macos_cached_page>& pages, macos_extracted_file& file)
{
    uint8_t buffer[MACOS_PAGE_SIZE];
    uint64_t expected = 0;

    for (const auto& page : pages)
    {
        // Twice the same offset, or a page not aligned: not a list that can be trusted
        if (page.offset < expected || (page.offset & (MACOS_PAGE_SIZE - 1)))
            continue;

        size_t len = std::min<uint64_t>(MACOS_PAGE_SIZE, file.size - page.offset);
        if (VMI_FAILURE == vmi_read_pa(vmi, page.frame * MACOS_PAGE_SIZE, len, buffer, nullptr))
            continue;

        if (fseeko(fp, page.offset, SEEK_SET) || fwrite(buffer, 1, len, fp) != len)
            return false;

        expected = page.offset + len;
        file.extracted += len;
    }

    return true;
}

/* The SHA-256 of a dump file, empty if it cannot be read again */
static std::string hash_file(FILE* fp)
{
    GChecksum* checksum = g_checksum_new(G_CHECKSUM_SHA256);
    std::vector<uint8_t> buffer(1 << 20);
    std::string hash;
    size_t len = 0;

    rewind(fp);
    while ((len = fread(buffer.data(), 1, buffer.size(), fp)) > 0)
        g_checksum_update(checksum, buffer.data(), len);

    if (!ferror(fp))
        hash = g_checksum_get_string(checksum);
    g_checksum_free(checksum);
    return hash;
}

bool macos_fileextractor::save_metadata(drakvuf_trap_info_t* info, const macos_extracted_file& file)
{
    umask(S_IWGRP | S_IWOTH);
    FILE* fp = fopen(dump_file_name(this->dump_folder, file.idx, "metadata").c_str(), "w");
    if (!fp)
        return false;

    json_object* jobj = json_object_new_object();
    if (!jobj)
    {
        fclose(fp);
        return false;
    }

    json_object_object_add(jobj, "FileName", json_object_new_string(file.name.c_str()));
    json_object_object_add(jobj, "FileSize", json_object_new_int64(file.size));
    json_object_object_add(jobj, "ExtractedSize", json_object_new_int64(file.extracted));
    if (!file.sha256.empty())
        json_object_object_add(jobj, "FileHash", json_object_new_string(file.sha256.c_str()));
    json_object_object_add(jobj, "SequenceNumber", json_object_new_int(file.idx));
    json_object_object_add(jobj, "PID", json_object_new_int64(info->proc_data.pid));
    json_object_object_add(jobj, "PPID", json_object_new_int64(info->proc_data.ppid));
    json_object_object_add(jobj, "ProcessName", json_object_new_string(info->proc_data.name ? info->proc_data.name : ""));

    bool written = fprintf(fp, "%s\n", json_object_get_string(jobj)) > 0;
    written = !fclose(fp) && written;

    json_object_put(jobj);
    return written;
}

void macos_fileextractor::print_file(drakvuf_trap_info_t* info, const macos_extracted_file& file)
{
    std::optional<fmt::Qstr<std::string>> file_sha256;
    if (!file.sha256.empty())
        file_sha256 = file.sha256;

    fmt::print(this->m_output_format, "fileextractor", drakvuf, info,
        keyval("FileName", fmt::Estr(file.name)),
        keyval("Size", fmt::Nval(file.size)),
        keyval("FileHash", file_sha256),
        keyval("SeqNum", fmt::Nval(file.idx)),
        keyval("Reason", fmt::Qstr("DeleteFile")),
        keyval("Extracted", fmt::Nval(file.extracted))
    );
}

void macos_fileextractor::print_failure(drakvuf_trap_info_t* info, const std::string& filename, const char* message)
{
    fmt::print(this->m_output_format, "fileextractor_fail", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr(message))
    );
}

/*
 * The size of the file of a vnode and its pages in memory, written in fp: nullptr when it is done, otherwise what went wrong.
 *   vp->v_un.vu_ubcinfo: struct ubc_info { ... vm_object* ui_control; ... off_t ui_size; ... }
 */
const char* macos_fileextractor::read_file(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t vp, FILE* fp, macos_extracted_file& file)
{
    int64_t size = 0;
    addr_t ubc_info = this->read_pointer(vmi, info, vp + this->vnode_v_un);
    addr_t object = ubc_info ? this->read_pointer(vmi, info, ubc_info + this->ubc_info_ui_control) : 0;

    if (!ubc_info || !this->read_kernel(vmi, info, ubc_info + this->ubc_info_ui_size, &size, sizeof(size)) || size < 0)
        return "Failed to get file size";

    file.size = size;
    if (file.size > (this->extract_size ? this->extract_size : MACOS_MAX_FILE_SIZE))
        return "Too big file";

    std::vector<macos_cached_page> pages;
    if (object)
        pages = this->cached_pages(vmi, info, object, file.size);
    if (this->total_size + pages.size() * MACOS_PAGE_SIZE > MACOS_MAX_TOTAL_SIZE)
    {
        this->is_full = true;
        return "The extracted files reached their total size";
    }

    return this->save_file(vmi, fp, pages, file) ? nullptr : "Failed to write backing file";
}

/* The content of the file of a vnode, to its dump file: nullptr when it is done, otherwise what went wrong */
const char* macos_fileextractor::extract(drakvuf_trap_info_t* info, addr_t vp, macos_extracted_file& file)
{
    // Nothing more is read, with the guest waiting, once a file did not fit
    if (this->is_full)
        return "The extracted files reached their total size";
    if (this->files == MACOS_MAX_FILES)
        return "Too many extracted files";

    file.idx = ++this->sequence_number;
    std::string path = dump_file_name(this->dump_folder, file.idx, "mm");

    umask(S_IWGRP | S_IWOTH);
    FILE* fp = fopen(path.c_str(), "w+");
    if (!fp)
        return "Failed to open backing file";

    const char* failure = nullptr;
    {
        auto vmi = vmi_lock_guard(drakvuf);

        // The guest stays where it is while the list of pages is read, and the pages after it, which are written on the way
        drakvuf_pause(drakvuf);
        failure = this->read_file(vmi, info, vp, fp, file);
        drakvuf_resume(drakvuf);
    }

    // A file that ends with pages that are not in memory still has its size
    if (!failure && (fflush(fp) || ftruncate(fileno(fp), file.size)))
        failure = "Failed to write backing file";

    // The hash is the one of the file when no page is missing
    if (!failure && file.extracted == file.size && (!this->hash_size || file.size <= this->hash_size))
        file.sha256 = hash_file(fp);

    fclose(fp);
    if (failure)
        unlink(path.c_str());
    else
    {
        this->total_size += file.extracted;
        this->files++;
    }
    return failure;
}

/*
 * The path that is removed: the one of its directory and the last name of the path the kernel
 * looked up. The name the vnode has would be any of them for a file with several links.
 */
std::string macos_fileextractor::removed_path(drakvuf_trap_info_t* info, addr_t directory, addr_t component)
{
    std::string path;
    char* parent = drakvuf_get_filepath_from_dentry(drakvuf, directory);
    if (parent)
        path = parent;
    g_free(parent);

    char name[MACOS_NAME_MAX] = { 0 };
    addr_t address = 0;
    int32_t size = 0;

    auto vmi = vmi_lock_guard(drakvuf);
    if (this->read_kernel(vmi, info, component + this->componentname_cn_nameptr, &address, sizeof(address)) &&
        this->read_kernel(vmi, info, component + this->componentname_cn_namelen, &size, sizeof(size)) &&
        size > 0 && size <= MACOS_NAME_MAX && this->read_kernel(vmi, info, address, name, size))
    {
        if (path.empty() || path.back() != '/')
            path += '/';
        path.append(name, strnlen(name, size));
    }
    return path;
}

event_response_t macos_fileextractor::remove_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_REMOVE(vnode_t dvp, vnode_t vp, struct componentname *cnp, int flags, vfs_context_t ctx)
    */
    addr_t vp = drakvuf_get_function_argument(drakvuf, info, 2);
    macos_extracted_file file = {};
    uint8_t type = 0;

    {
        auto vmi = vmi_lock_guard(drakvuf);
        if (!this->read_kernel(vmi, info, vp + this->vnode_v_type, &type, sizeof(type)) || type != MACOS_VREG)
            return VMI_EVENT_RESPONSE_NONE;
    }

    file.name = this->removed_path(info, drakvuf_get_function_argument(drakvuf, info, 1), drakvuf_get_function_argument(drakvuf, info, 3));

    if (this->exclude.match(file.name))
    {
        fmt::print(this->m_output_format, "fileextractor_skip", drakvuf, info,
            keyval("FileName", fmt::Estr(file.name)),
            keyval("Message", fmt::Qstr("Excluded by filter"))
        );
        return VMI_EVENT_RESPONSE_NONE;
    }

    const char* failure = this->extract(info, vp, file);
    if (failure)
    {
        this->print_failure(info, file.name, failure);
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (!this->save_metadata(info, file))
    {
        unlink(dump_file_name(this->dump_folder, file.idx, "metadata").c_str());
        unlink(dump_file_name(this->dump_folder, file.idx, "mm").c_str());
        this->print_failure(info, file.name, "Failed to write the metadata");
        return VMI_EVENT_RESPONSE_NONE;
    }
    this->print_file(info, file);

    return VMI_EVENT_RESPONSE_NONE;
}

/* Where a flag is: its member of the structure is a bit field of the profile */
static bool find_flag(json_object* types, const char* structure, const char* member, macos_flag* flag)
{
    json_object* jstruct = nullptr;
    json_object* fields = nullptr;
    json_object* field = nullptr;
    json_object* offset = nullptr;
    json_object* type = nullptr;
    json_object* position = nullptr;

    if (!json_object_object_get_ex(types, structure, &jstruct) || !json_object_object_get_ex(jstruct, "fields", &fields) ||
        !json_object_object_get_ex(fields, member, &field) || !json_object_object_get_ex(field, "offset", &offset) ||
        !json_object_object_get_ex(field, "type", &type) || !json_object_object_get_ex(type, "bit_position", &position))
        return false;

    flag->offset = json_object_get_uint64(offset);
    flag->position = json_object_get_int(position);
    return flag->position < 32;
}

/*
 * vm_page_packing_params says how a pointer to a page is packed: { vmpp_base, vmpp_bits, vmpp_shift,
 * vmpp_base_relative }. On x86_64 it is relative to a base, the only form handled here.
 */
bool macos_fileextractor::read_packing()
{
    addr_t params = 0;
    addr_t pages = 0;
    addr_t base = 0;
    addr_t shift = 0;
    addr_t relative = 0;
    uint8_t value = 0;

    if (!drakvuf_get_kernel_symbol_va(drakvuf, "vm_page_packing_params", &params) ||
        !drakvuf_get_kernel_symbol_va(drakvuf, "vm_pages", &pages) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_packing_params_t", "vmpp_base", &base) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_packing_params_t", "vmpp_shift", &shift) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_packing_params_t", "vmpp_base_relative", &relative))
        return false;

    auto vmi = vmi_lock_guard(drakvuf);
    if (VMI_FAILURE == vmi_read_addr_va(vmi, pages, 0, &this->vm_pages) || !this->vm_pages ||
        VMI_FAILURE == vmi_read_64_va(vmi, params + base, 0, &this->packing_base) ||
        VMI_FAILURE == vmi_read_8_va(vmi, params + relative, 0, &value) || !value ||
        VMI_FAILURE == vmi_read_8_va(vmi, params + shift, 0, &value) || value > 12)
        return false;

    this->packing_shift = value;
    return true;
}

macos_fileextractor::macos_fileextractor(drakvuf_t drakvuf, const fileextractor_config* config, output_format_t output)
    : pluginex(drakvuf, output)
    , dump_folder(config->dump_folder)
    , hash_size(config->hash_size * 1024 * 1024)
    , extract_size(config->extract_size * 1024 * 1024)
    , exclude{config->exclude_file, "[FILEEXTRACTOR]"}
    , sequence_number(), total_size(), files(), is_full()
    , componentname_cn_nameptr(), componentname_cn_namelen(), vnode_v_type(), vnode_v_un(), ubc_info_ui_control(), ubc_info_ui_size(), vm_object_memq(), vm_object_resident_page_count()
    , vm_object_paging_offset(), vm_page_vmp_listq(), vm_page_vmp_object(), vm_page_vmp_offset(), vm_page_vmp_phys_page()
    , vm_page_vmp_absent(), vm_page_vmp_error(), vm_page_size(), vm_pages(), packing_base(), packing_shift()
{
    if (!this->dump_folder)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] No dump folder specified\n");
        return;
    }

    const struct
    {
        const char* structure;
        const char* member;
        addr_t* offset;
    } members[] =
    {
        { "componentname", "cn_nameptr", &this->componentname_cn_nameptr },
        { "componentname", "cn_namelen", &this->componentname_cn_namelen },
        { "vnode", "v_type", &this->vnode_v_type },
        { "vnode", "v_un", &this->vnode_v_un },
        { "ubc_info", "ui_control", &this->ubc_info_ui_control },
        { "ubc_info", "ui_size", &this->ubc_info_ui_size },
        { "vm_object", "memq", &this->vm_object_memq },
        { "vm_object", "resident_page_count", &this->vm_object_resident_page_count },
        { "vm_object", "paging_offset", &this->vm_object_paging_offset },
        { "vm_page", "vmp_listq", &this->vm_page_vmp_listq },
        { "vm_page", "vmp_object", &this->vm_page_vmp_object },
        { "vm_page", "vmp_offset", &this->vm_page_vmp_offset },
        { "vm_page", "vmp_phys_page", &this->vm_page_vmp_phys_page },
    };

    for (const auto& member : members)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, member.structure, member.member, member.offset))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] The profile lacks %s.%s\n", member.structure, member.member);
            throw -1;
        }
    }

    {
        auto vmi = vmi_lock_guard(drakvuf);
        json_object* types = nullptr;
        if (!json_object_object_get_ex(vmi_get_kernel_json(vmi), "user_types", &types) ||
            !find_flag(types, "vm_page", "vmp_absent", &this->vm_page_vmp_absent) ||
            !find_flag(types, "vm_page", "vmp_error", &this->vm_page_vmp_error))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] The profile lacks the flags of vm_page\n");
            throw -1;
        }
    }

    if (!drakvuf_get_kernel_struct_size(drakvuf, "vm_page", &this->vm_page_size) || !this->read_packing())
    {
        PRINT_DEBUG("[FILEEXTRACTOR] The way the kernel names its pages is not the one this plugin knows\n");
        throw -1;
    }

    this->remove_hook = createSyscallHook("VNOP_REMOVE", &macos_fileextractor::remove_cb);
    if (!this->remove_hook)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] Failed to hook VNOP_REMOVE\n");
        throw -1;
    }
}

bool macos_fileextractor::stop_impl()
{
    this->remove_hook.reset();
    return pluginex::stop_impl();
}
