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
#include <cstdio>
#include <inttypes.h>
#include <string>
#include <unistd.h>

#include <libdrakvuf/libdrakvuf.h>
#include <libvmi/libvmi.h>

#include "plugins/output_format.h"
#include "memdump.h"
#include "macos.h"

/* VM_MIN_KERNEL_ADDRESS of x86_64 xnu: every kernel pointer is above it, and the memory of a process is below 2^47. */
#define MACOS_MIN_KERNEL_ADDRESS    0xffffff8000000000ULL
#define MACOS_MAX_USER_ADDRESS      0x00007fffffffffffULL

/* <mach/vm_prot.h> */
#define MACOS_VM_PROT_EXECUTE       0x04
#define MACOS_VM_PROT_COPY          0x10

/* <sys/proc_internal.h>, proc.p_lflag: the process is in exec, or is being created */
#define MACOS_P_LINTRANSIT          0x40

/* vm_map_copy.type: the bytes are still in the map they come from; otherwise they are in a buffer of the kernel */
#define MACOS_VM_MAP_COPY_ENTRY_LIST 1

/*
 * <mach/i386/thread_status.h>: the flavors of thread state that hold the registers of a 64-bit thread.
 * x86_THREAD_STATE is a header, the flavor and the count of what follows, then that state.
 */
#define MACOS_X86_THREAD_STATE64        4
#define MACOS_X86_THREAD_STATE          7
#define MACOS_X86_THREAD_FULL_STATE64   23
#define MACOS_X86_THREAD_STATE64_RIP    (16 * sizeof(uint64_t)) // behind rax-rdx, rdi, rsi, rbp, rsp and r8-r15

/* <mach-o/loader.h> */
#define MACHO_MH_MAGIC      0xfeedface
#define MACHO_MH_MAGIC_64   0xfeedfacf

/* Bounds: the entries of a map, the size of a dump, and what all the dumps of an analysis may take on the disk */
#define MACOS_MAX_MAP_ENTRIES   0x10000
#define MACOS_MAX_DUMP_SIZE     (32ULL << 20)
#define MACOS_MAX_TOTAL_SIZE    (4ULL << 30)
#define MACOS_MAX_DUMPS         0x10000

/* The bytes read in all, each time with the guest waiting: the same ones make one file, and may be read again and again */
#define MACOS_MAX_TOTAL_READ    (16ULL << 30)

/* struct vm_map_links { prev; next; start; end; }, the first member of an entry */
#define MACOS_MAP_LINKS         4

static bool read_kernel(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    return addr >= MACOS_MIN_KERNEL_ADDRESS && VMI_SUCCESS == vmi_read(vmi, &ctx, size, value, nullptr);
}

static addr_t read_pointer(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t addr)
{
    addr_t value = 0;
    return read_kernel(vmi, info, addr, &value, sizeof(value)) ? value : 0;
}

static uint64_t read_bitfield(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t base, const macos_memdump_bitfield& field)
{
    uint64_t value = 0;
    if (!field.found || !read_kernel(vmi, info, base + field.offset, &value, sizeof(value)))
        return 0;
    return (value >> field.position) & ((1ULL << field.length) - 1);
}

/* Where a member is in a structure, looking through the anonymous structures and unions it may be nested in. */
static bool find_bitfield(json_object* types, const char* structure, const char* member, addr_t base, int depth, macos_memdump_bitfield* field)
{
    json_object* jstruct = nullptr;
    json_object* fields = nullptr;

    if (depth > 4 || !json_object_object_get_ex(types, structure, &jstruct) || !json_object_object_get_ex(jstruct, "fields", &fields))
        return false;

    json_object_object_foreach(fields, name, value)
    {
        json_object* offset = nullptr;
        json_object* type = nullptr;
        json_object* item = nullptr;
        if (!json_object_object_get_ex(value, "offset", &offset) || !json_object_object_get_ex(value, "type", &type))
            continue;

        if (!strcmp(name, member))
        {
            json_object* length = nullptr;
            if (!json_object_object_get_ex(type, "bit_position", &item) || !json_object_object_get_ex(type, "bit_length", &length))
                return false;

            field->offset = base + json_object_get_uint64(offset);
            field->position = json_object_get_int(item);
            field->length = json_object_get_int(length);
            field->found = true;
            return true;
        }

        if (!strncmp(name, "unnamed_field_", 14) && json_object_object_get_ex(type, "name", &item) &&
            find_bitfield(types, json_object_get_string(item), member, base + json_object_get_uint64(offset), depth + 1, field))
            return true;
    }

    return false;
}

/* The instruction pointer a thread state gives a 64-bit thread, 0 if the state does not set it */
static addr_t thread_state_pc(vmi_instance_t vmi, drakvuf_trap_info_t* info, uint32_t flavor, addr_t state, uint32_t count)
{
    if (flavor == MACOS_X86_THREAD_STATE)
    {
        uint32_t header[2] = { 0 };
        if (count < 2 || !read_kernel(vmi, info, state, header, sizeof(header)))
            return 0;
        flavor = header[0];
        state += sizeof(header);
        count -= 2;
    }

    // The count of a state is in 32-bit words
    uint64_t pc = 0;
    if ((flavor != MACOS_X86_THREAD_STATE64 && flavor != MACOS_X86_THREAD_FULL_STATE64) ||
        count * sizeof(uint32_t) < MACOS_X86_THREAD_STATE64_RIP + sizeof(pc) ||
        !read_kernel(vmi, info, state + MACOS_X86_THREAD_STATE64_RIP, &pc, sizeof(pc)))
        return 0;

    return pc;
}

static bool is_macho(uint32_t magic)
{
    return magic == MACHO_MH_MAGIC_64 || magic == MACHO_MH_MAGIC;
}

static bool starts_with_macho(vmi_instance_t vmi, addr_t dtb, addr_t address)
{
    uint32_t magic = 0;
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = dtb,
        .addr = address
    );

    vmi_v2pcache_flush(vmi, dtb);
    return VMI_SUCCESS == vmi_read_32(vmi, &ctx, &magic) && is_macho(magic);
}

/* The map, the page tables and the PID of a process. The task is allocated right behind its proc. */
bool macos_memdump::target_of_process(drakvuf_trap_info_t* info, addr_t process, macos_memdump_target* target)
{
    auto vmi = vmi_lock_guard(drakvuf);

    target->process = process;
    target->map = read_pointer(vmi, info, process + this->proc_size + this->task_map);
    return target->map && drakvuf_get_process_pid(drakvuf, process, &target->pid) &&
        drakvuf_get_process_dtb(drakvuf, process, &target->dtb);
}

/* The process a map is the memory of. A map has no pointer back to its task on every version of xnu: the processes are asked. */
bool macos_memdump::target_of_map(drakvuf_trap_info_t* info, addr_t map, macos_memdump_target* target)
{
    // The usual case: the process that runs works on its own memory
    if (this->target_of_process(info, info->proc_data.base_addr, target) && target->map == map)
        return true;

    struct search
    {
        macos_memdump* plugin;
        drakvuf_trap_info_t* info;
        addr_t map;
        addr_t process;
    } wanted = { this, info, map, 0 };

    drakvuf_enumerate_processes(drakvuf, [](drakvuf_t drakvuf, addr_t process, void* ctx)
    {
        auto s = static_cast<search*>(ctx);
        auto vmi = vmi_lock_guard(drakvuf);
        if (!s->process && read_pointer(vmi, s->info, process + s->plugin->proc_size + s->plugin->task_map) == s->map)
            s->process = process;
    }, &wanted);

    return wanted.process && this->target_of_process(info, wanted.process, target);
}

/*
 * The entries of a map, in the order of the addresses, until the visitor returns false.
 * map->hdr.links is the head of a circular list of vm_map_entry, each [links.start, links.end).
 * Returns false when the list could not be followed to where the visitor wanted: it has more
 * entries than are read, which a process can arrange, or one that cannot be read.
 */
template<typename Visitor>
bool macos_memdump::visit_map(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, Visitor visitor)
{
    addr_t head = map + this->vm_map_hdr + this->vm_map_header_links;
    addr_t entry = read_pointer(vmi, info, head + this->vm_map_links_next);

    for (uint32_t i = 0; i < MACOS_MAX_MAP_ENTRIES && entry; i++)
    {
        if (entry == head)
            return true;

        uint64_t links[MACOS_MAP_LINKS] = { 0 };
        if (!read_kernel(vmi, info, entry, links, sizeof(links)))
            return false;

        macos_memdump_region region = {};
        region.start = links[this->vm_map_links_start / sizeof(links[0])];
        region.end = links[this->vm_map_links_end / sizeof(links[0])];
        if (!visitor(entry, region))
            return true;

        entry = links[this->vm_map_links_next / sizeof(links[0])];
    }

    return false;
}

/* The entry of a map an address is in */
bool macos_memdump::find_region(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, addr_t address, macos_memdump_region* region)
{
    bool found = false;

    this->visit_map(vmi, info, map, [&](addr_t entry, const macos_memdump_region& current)
    {
        if (address >= current.end)
            return true;

        if (address >= current.start)
        {
            *region = current;
            region->protection = read_bitfield(vmi, info, entry, this->entry_protection);
            region->is_sub_map = read_bitfield(vmi, info, entry, this->entry_is_sub_map);
            found = true;
        }
        return false;
    });

    return found;
}

/*
 * Whether [*start, end) of a map has memory of the process that is not executable yet: *start
 * becomes where that memory starts, as what is before it was executable already. The map is
 * read once, however many entries the range has: the process chooses how many there are, and
 * waits here. A map that cannot be read to the end of the range may hide anything: it counts.
 */
bool macos_memdump::gains_execute(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t map, addr_t* start, addr_t end)
{
    bool gains = false;
    addr_t next = *start;

    bool complete = this->visit_map(vmi, info, map, [&](addr_t entry, const macos_memdump_region& current)
    {
        if (next >= current.end)
            return true;
        // The kernel refuses a range with a hole
        if (next < current.start)
            return false;

        gains = !read_bitfield(vmi, info, entry, this->entry_is_sub_map) &&
            !(read_bitfield(vmi, info, entry, this->entry_protection) & MACOS_VM_PROT_EXECUTE);
        if (!gains)
            next = current.end;
        return !gains && next < end;
    });

    if (gains)
        *start = next;
    return gains || !complete;
}

/*
 * [address, address + size) of the address space of dtb. A page that is not in the page tables is
 * zeroes in the result and is counted: it has not been touched since it was mapped, it has been
 * paged out, or the process has already given it away.
 */
macos_memdump_bytes macos_memdump::read_memory(addr_t dtb, addr_t address, uint64_t size)
{
    macos_memdump_bytes bytes = {};

    // Nothing is read, with the guest waiting, when it cannot be saved
    if (!this->parent->memdump_dir)
        return bytes;
    if (this->total_size >= MACOS_MAX_TOTAL_SIZE)
        bytes.failure = "Not saved: the dumps reached their total size";
    if (this->total_read >= MACOS_MAX_TOTAL_READ)
        bytes.failure = "Not saved: too much memory was read";
    if (this->parent->dumps_count >= MACOS_MAX_DUMPS)
        bytes.failure = "Not saved: too many dumps";
    if (bytes.failure)
        return bytes;

    size = std::min<uint64_t>(size, MACOS_MAX_DUMP_SIZE);
    bytes.data.resize(size);
    this->total_read += size;
    auto vmi = vmi_lock_guard(drakvuf);

    // The other threads of the process must not change what is read
    drakvuf_pause(drakvuf);

    // The pages of an address change when they are copied on write: no translation LibVMI remembers is to be trusted
    vmi_v2pcache_flush(vmi, dtb);

    for (size_t done = 0; done < size;)
    {
        size_t chunk = std::min<size_t>(size - done, VMI_PS_4KB - ((address + done) & (VMI_PS_4KB - 1)));
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = dtb,
            .addr = address + done
        );

        if (VMI_SUCCESS != vmi_read(vmi, &ctx, chunk, bytes.data.data() + done, nullptr))
            bytes.missing += chunk;
        done += chunk;
    }

    drakvuf_resume(drakvuf);
    if (bytes.missing == size)
        bytes.failure = "Not saved: not in memory";
    return bytes;
}

/*
 * Writes a dump in the folder, under the name the Windows plugin gives: the address and the start
 * of the SHA-256. The same bytes at the same address are one file, whatever the number of events.
 * Returns what went wrong, or nullptr.
 */
const char* macos_memdump::save_file(const std::vector<uint8_t>& data, addr_t address, std::string& name)
{
    std::string folder = std::string(this->parent->memdump_dir) + "/";
    std::string temporary = folder + "dump.tmp";

    char* checksum = g_compute_checksum_for_data(G_CHECKSUM_SHA256, data.data(), data.size());
    char file[64] = { 0 };
    snprintf(file, sizeof(file), "%" PRIx64 "_%.16s", address, checksum);
    auto [dump, first] = this->saved.emplace(file, checksum);
    bool same = dump->second == checksum;
    g_free(checksum);

    if (!first)
    {
        // The name has a part of the checksum only, and two contents with that part in common can be made
        if (!same)
            return "Not saved: another dump has this name";
        name = file;
        return nullptr;
    }

    const char* failure = this->write_file(data, temporary, folder + file);
    if (failure)
        this->saved.erase(dump);
    else
        name = file;
    return failure;
}

const char* macos_memdump::write_file(const std::vector<uint8_t>& data, const std::string& temporary, const std::string& path)
{
    if (this->total_size + data.size() > MACOS_MAX_TOTAL_SIZE)
        return "Not saved: the dumps reached their total size";

    FILE* fp = fopen(temporary.c_str(), "w");
    if (!fp)
        return "Not saved: cannot write in the folder";

    bool written = fwrite(data.data(), 1, data.size(), fp) == data.size();
    written = !fclose(fp) && written;
    if (!written || rename(temporary.c_str(), path.c_str()))
    {
        unlink(temporary.c_str());
        return "Not saved: the file could not be written";
    }

    this->total_size += data.size();
    return nullptr;
}

/* The metadata of a dump, with the keys the Windows plugin gives them */
bool macos_memdump::save_metadata(drakvuf_trap_info_t* info, const macos_memdump_record& record)
{
    char path[32] = { 0 };
    snprintf(path, sizeof(path), "/memdump.%06d.metadata", record.number);

    FILE* fp = fopen((std::string(this->parent->memdump_dir) + path).c_str(), "w");
    if (!fp)
        return false;

    json_object* jobj = json_object_new_object();
    json_object_object_add(jobj, "Method", json_object_new_string(info->trap->name));
    json_object_object_add(jobj, "DumpReason", json_object_new_string(record.reason));
    json_object_object_add(jobj, "DumpAddress", json_object_new_string_fmt("0x%" PRIx64, record.address));
    json_object_object_add(jobj, "DumpSize", json_object_new_string_fmt("0x%" PRIx64, record.size));
    if (record.region_size > record.size)
        json_object_object_add(jobj, "RegionSize", json_object_new_string_fmt("0x%" PRIx64, record.region_size));
    if (record.missing)
        json_object_object_add(jobj, "MissingBytes", json_object_new_string_fmt("0x%" PRIx64, record.missing));
    json_object_object_add(jobj, "PID", json_object_new_int(info->proc_data.pid));
    json_object_object_add(jobj, "PPID", json_object_new_int(info->proc_data.ppid));
    json_object_object_add(jobj, "ProcessName", json_object_new_string(info->proc_data.name ?: ""));

    if (record.target)
    {
        char* name = drakvuf_get_process_name(drakvuf, record.target->process, true);
        json_object_object_add(jobj, "TargetPID", json_object_new_int(record.target->pid));
        json_object_object_add(jobj, "TargetProcessName", json_object_new_string(name ?: "<UNKNOWN>"));
        json_object_object_add(jobj, "TargetBaseAddress", json_object_new_string_fmt("0x%" PRIx64, record.target_address));
        g_free(name);
    }

    json_object_object_add(jobj, "DataFileName", json_object_new_string(record.file.c_str()));
    json_object_object_add(jobj, "SequenceNumber", json_object_new_int(record.number));

    bool written = fprintf(fp, "%s\n", json_object_get_string(jobj)) > 0;
    written = !fclose(fp) && written;
    json_object_put(jobj);
    return written;
}

/*
 * Saves [address, address + size) of the address space of dtb, within the bound of a dump, and
 * reports it: the event is given even when nothing could be saved, with the reason.
 * target is the process the event is about when it is not the one that runs, and target_address
 * where in it; a write is at that address and not at the one of the dump, and is_write says so.
 * taken is what was read already, when the memory is no longer there to be read.
 */
void macos_memdump::dump(drakvuf_trap_info_t* info, addr_t dtb, addr_t address, uint64_t size, const char* reason,
    const macos_memdump_target* target, addr_t target_address, bool is_write, const macos_memdump_bytes* taken)
{
    macos_memdump_bytes bytes = taken ? *taken : this->read_memory(dtb, address, size);
    macos_memdump_record record = {};
    record.address = address;
    record.region_size = size;
    record.size = std::min<uint64_t>(size, MACOS_MAX_DUMP_SIZE);
    record.reason = reason;
    record.number = ++this->parent->dumps_count;
    record.target = target;
    record.target_address = target_address;
    record.file = "(not configured)";

    record.missing = bytes.missing;

    const char* failure = bytes.failure;
    if (this->parent->memdump_dir)
    {
        record.file.clear();
        if (!failure)
            failure = this->save_file(bytes.data, address, record.file);
        if (!failure && !this->save_metadata(info, record))
            failure = "The metadata could not be written";
    }

    std::optional<fmt::Nval<vmi_pid_t>> target_pid;
    std::optional<fmt::Xval<addr_t>> write_address;
    std::optional<fmt::Xval<uint64_t>> region_size;
    std::optional<fmt::Xval<uint64_t>> missing;
    std::optional<fmt::Qstr<const char*>> message;

    if (target)
        target_pid = fmt::Nval(target->pid);
    if (is_write)
        write_address = fmt::Xval(target_address, false);
    if (record.region_size > record.size)
        region_size = fmt::Xval(record.region_size);
    if (record.missing)
        missing = fmt::Xval(record.missing);
    if (failure)
        message = fmt::Qstr(failure);

    fmt::print(this->parent->m_output_format, "memdump", drakvuf, info,
        keyval("DumpReason", fmt::Qstr(reason)),
        keyval("DumpPID", fmt::Nval(info->proc_data.pid)),
        keyval("DumpAddr", fmt::Xval(address, false)),
        keyval("DumpSize", fmt::Xval(record.size)),
        keyval("DumpFilename", fmt::Qstr(record.file)),
        keyval("DumpsCount", fmt::Nval(record.number)),
        keyval("TargetPID", target_pid),
        keyval("WriteAddr", write_address),
        keyval("RegionSize", region_size),
        keyval("MissingBytes", missing),
        keyval("Message", message)
    );
}

event_response_t macos_memdump::protect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    kern_return_t vm_map_protect(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, vm_prot_t new_prot, boolean_t set_max)

    and, on the kernels that check the arguments of the VM calls (they have the type vm_prot_ut):

    kern_return_t vm_map_protect(vm_map_t map, vm_map_offset_ut start, vm_map_offset_ut end, boolean_t set_max, vm_prot_ut new_prot)

    set_max lowers what the range may ever be given: it makes nothing executable.
    */
    addr_t map = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t start = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t end = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t new_prot = drakvuf_get_function_argument(drakvuf, info, this->protect_prot_argument);
    uint32_t set_max = drakvuf_get_function_argument(drakvuf, info, 9 - this->protect_prot_argument);

    if (!(new_prot & MACOS_VM_PROT_EXECUTE) || set_max || start >= end || end > MACOS_MAX_USER_ADDRESS)
        return VMI_EVENT_RESPONSE_NONE;

    // The protection is one of whole pages, and some versions of xnu get here with what the caller asked for
    start &= ~(VMI_PS_4KB - 1ULL);
    end = (end + VMI_PS_4KB - 1) & ~(VMI_PS_4KB - 1ULL);

    macos_memdump_target target;
    if (!this->target_of_map(info, map, &target))
        return VMI_EVENT_RESPONSE_NONE;

    // Memory that is executable already was reported when it became so, or is code the system mapped from a file
    {
        auto vmi = vmi_lock_guard(drakvuf);
        drakvuf_pause(drakvuf);
        bool gains = this->gains_execute(vmi, info, map, &start, end);
        drakvuf_resume(drakvuf);
        if (!gains)
            return VMI_EVENT_RESPONSE_NONE;
    }

    // The process can still write in the range, and the kernel may refuse: what it is given is saved once it has it
    auto hook = this->createReturnHook<macos_memdump_change>(info, &macos_memdump::protect_ret_cb, info->trap->name);
    if (!hook)
    {
        PRINT_DEBUG("[MEMDUMP] Failed to wait for the return of vm_map_protect\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    auto params = libhook::GetTrapParams<macos_memdump_change>(hook->trap_);
    params->setResultCallParams(drakvuf, info);
    params->target = target;
    params->start = start;
    params->end = end;

    // This one puts a copy of the memory in its place, whose pages are in no page table until they are used
    params->is_copy = new_prot & MACOS_VM_PROT_COPY;
    if (params->is_copy)
    {
        {
            auto vmi = vmi_lock_guard(drakvuf);
            params->is_macho = starts_with_macho(vmi, target.dtb, start);
        }
        params->bytes = this->read_memory(target.dtb, start, end - start);
    }

    this->return_hooks[make_hook_id(info, params->target_rsp)] = std::move(hook);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_memdump::protect_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_memdump_change>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    if (!(uint32_t)info->regs->rax)
    {
        const auto& target = params->target;
        bool other = target.pid != info->proc_data.pid;
        bool macho = params->is_macho;
        if (!params->is_copy)
        {
            auto vmi = vmi_lock_guard(drakvuf);
            macho = starts_with_macho(vmi, target.dtb, params->start);
        }

        this->dump(info, target.dtb, params->start, params->end - params->start,
            macho ? "Possible binary detected" : "Memory made executable", other ? &target : nullptr, params->start, false, params->is_copy ? &params->bytes : nullptr);
    }

    this->return_hooks.erase(make_hook_id(info, params->target_rsp));
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_memdump::copy_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // The servers of mach_vm_copy() and of its 32-bit form, which the compiler puts inside: what is written meanwhile comes from the target itself
    auto hook = this->createReturnHook<PluginResult>(info, &macos_memdump::copy_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = libhook::GetTrapParams<PluginResult>(hook->trap_);
    params->setResultCallParams(drakvuf, info);

    auto id = make_hook_id(info, params->target_rsp);
    this->copying.insert(id.first);
    this->return_hooks[id] = std::move(hook);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_memdump::copy_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<PluginResult>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    auto id = make_hook_id(info, params->target_rsp);
    this->copying.erase(id.first);
    this->return_hooks.erase(id);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_memdump::write_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    kern_return_t vm_map_copy_overwrite(vm_map_t dst_map, vm_map_address_t dst_addr, vm_map_copy_t copy,
        vm_map_size_t copy_size, boolean_t interruptible)

    The copy is what the kernel took out of the message of the sender, or out of the target itself
    for mach_vm_copy(). Up to a few pages are in a buffer of the kernel. A larger one is a list of
    entries that share the pages they come from, copy->offset being the address they have there: the
    kernel may put them in the map of the target without touching its page tables, so that the bytes
    are read where they come from. What the sender no longer has there, as it may give its pages away
    with the message, is missing. What another of its threads wrote there since the kernel took the
    copy, a short time before, is not what the target gets.
    */
    addr_t map = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t address = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t copy = drakvuf_get_function_argument(drakvuf, info, 3);
    bool from_target = this->copying.count(make_hook_id(info, 0).first);

    macos_memdump_target target;
    if (address > MACOS_MAX_USER_ADDRESS)
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t source = 0;
    uint64_t size = 0;
    macos_memdump_bytes bytes = {};

    // The guest waits from here, so that the sender has little time to change what is read
    drakvuf_pause(drakvuf);
    bool other = this->target_of_map(info, map, &target) && target.pid != info->proc_data.pid;
    if (other && this->copy_source(info, copy, &source, &size))
        bytes = this->read_memory(from_target && source <= MACOS_MAX_USER_ADDRESS ? target.dtb : info->regs->cr3, source, size);
    drakvuf_resume(drakvuf);

    if (source)
        this->dump(info, info->regs->cr3, source, size, from_target ? "mach_vm_copy called" : "mach_vm_write called", &target, address, true, &bytes);

    return VMI_EVENT_RESPONSE_NONE;
}

/* Where the bytes of a struct vm_map_copy are: in a buffer of the kernel, or still in the process they come from */
bool macos_memdump::copy_source(drakvuf_trap_info_t* info, addr_t copy, uint64_t* source, uint64_t* size)
{
    uint16_t type = 0;
    auto vmi = vmi_lock_guard(drakvuf);

    if (!read_kernel(vmi, info, copy + this->vm_map_copy_type, &type, sizeof(type)) ||
        !read_kernel(vmi, info, copy + this->vm_map_copy_size, size, sizeof(*size)) || !*size)
        return false;

    *source = read_pointer(vmi, info, copy + (type == MACOS_VM_MAP_COPY_ENTRY_LIST ? this->vm_map_copy_offset : this->vm_map_copy_c_u));
    return *source;
}

/*
 * A thread of a process is given registers by another process: flavor, state and count are the
 * second, third and fourth arguments of both calls. The executable region the instruction
 * pointer is in is saved, from the page of that pointer when the region is larger than a dump.
 */
void macos_memdump::dump_thread_code(drakvuf_trap_info_t* info, addr_t task, const char* reason)
{
    // The task is allocated right behind its proc
    addr_t process = task - this->proc_size;
    macos_memdump_target target;
    macos_memdump_region region = {};

    if (task < MACOS_MIN_KERNEL_ADDRESS || !this->target_of_process(info, process, &target) || target.pid == info->proc_data.pid)
        return;

    addr_t start = 0;
    addr_t pc = 0;
    {
        auto vmi = vmi_lock_guard(drakvuf);
        uint32_t lflag = 0;

        // The first thread of a program is given its registers by the kernel, on behalf of the process that starts it
        if (!read_kernel(vmi, info, process + this->proc_p_lflag, &lflag, sizeof(lflag)) || (lflag & MACOS_P_LINTRANSIT))
            return;

        pc = thread_state_pc(vmi, info, drakvuf_get_function_argument(drakvuf, info, 2), drakvuf_get_function_argument(drakvuf, info, 3),
                drakvuf_get_function_argument(drakvuf, info, 4));
        if (!pc || pc > MACOS_MAX_USER_ADDRESS)
            return;

        drakvuf_pause(drakvuf);
        bool found = this->find_region(vmi, info, target.map, pc, &region);
        drakvuf_resume(drakvuf);

        if (!found || region.is_sub_map || !(region.protection & MACOS_VM_PROT_EXECUTE))
            return;

        start = pc - region.start < MACOS_MAX_DUMP_SIZE ? region.start : pc & ~(VMI_PS_4KB - 1ULL);
    }

    this->dump(info, target.dtb, start, region.end - start, reason, &target, pc, false);
}

event_response_t macos_memdump::create_thread_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    kern_return_t thread_create_running_internal2(task_t task, int flavor, thread_state_t new_state,
        mach_msg_type_number_t new_state_count, thread_t *new_thread, boolean_t from_user)
    */
    this->dump_thread_code(info, drakvuf_get_function_argument(drakvuf, info, 1), "CreateRemoteThread heuristic");
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_memdump::set_thread_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    kern_return_t thread_set_state_internal(thread_t thread, int flavor, thread_state_t state,
        mach_msg_type_number_t state_count, ...)

    thread->t_tro->tro_task is the task of the thread.
    */
    addr_t task = 0;
    {
        auto vmi = vmi_lock_guard(drakvuf);
        addr_t thread_ro = read_pointer(vmi, info, drakvuf_get_function_argument(drakvuf, info, 1) + this->thread_t_tro);
        task = read_pointer(vmi, info, thread_ro + this->thread_ro_tro_task);
    }

    this->dump_thread_code(info, task, "SetThreadContext heuristic");
    return VMI_EVENT_RESPONSE_NONE;
}

void macos_memdump::read_offsets(drakvuf_t drakvuf)
{
    const struct
    {
        const char* structure;
        const char* member;
        addr_t* offset;
    } members[] =
    {
        { "proc", "p_lflag", &this->proc_p_lflag },
        { "task", "map", &this->task_map },
        { "_vm_map", "hdr", &this->vm_map_hdr },
        { "vm_map_header", "links", &this->vm_map_header_links },
        { "vm_map_links", "next", &this->vm_map_links_next },
        { "vm_map_links", "start", &this->vm_map_links_start },
        { "vm_map_links", "end", &this->vm_map_links_end },
        { "vm_map_copy", "type", &this->vm_map_copy_type },
        { "vm_map_copy", "offset", &this->vm_map_copy_offset },
        { "vm_map_copy", "size", &this->vm_map_copy_size },
        { "vm_map_copy", "c_u", &this->vm_map_copy_c_u },
        { "thread", "t_tro", &this->thread_t_tro },
        { "thread_ro", "tro_task", &this->thread_ro_tro_task },
    };

    for (const auto& member : members)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, member.structure, member.member, member.offset))
        {
            PRINT_DEBUG("[MEMDUMP] The profile lacks %s.%s\n", member.structure, member.member);
            throw -1;
        }
    }

    // An entry starts with its links, which are read at once
    if (std::max({ this->vm_map_links_next, this->vm_map_links_start, this->vm_map_links_end }) >= MACOS_MAP_LINKS * sizeof(uint64_t))
    {
        PRINT_DEBUG("[MEMDUMP] struct vm_map_links is not the one this plugin knows\n");
        throw -1;
    }

    auto vmi = vmi_lock_guard(drakvuf);
    json_object* types = nullptr;
    size_t size = 0;

    if (!drakvuf_get_kernel_struct_size(drakvuf, "proc", &this->proc_size) ||
        !json_object_object_get_ex(vmi_get_kernel_json(vmi), "user_types", &types) ||
        !find_bitfield(types, "vm_map_entry", "protection", 0, 0, &this->entry_protection))
    {
        PRINT_DEBUG("[MEMDUMP] The profile lacks the size of proc or vm_map_entry.protection\n");
        throw -1;
    }

    // Without it nothing tells the dyld shared cache from the memory of the process
    if (!find_bitfield(types, "vm_map_entry", "is_sub_map", 0, 0, &this->entry_is_sub_map))
        PRINT_DEBUG("[MEMDUMP] The profile lacks vm_map_entry.is_sub_map\n");

    if (drakvuf_get_kernel_struct_size(drakvuf, "vm_prot_ut", &size))
        this->protect_prot_argument = 5;
}

macos_memdump::macos_memdump(drakvuf_t drakvuf, memdump* parent, const memdump_config* config, output_format_t output)
    : pluginex(drakvuf, output)
    , parent(parent), total_size(), total_read(), protect_prot_argument(4)
    , proc_size(), proc_p_lflag(), task_map(), vm_map_hdr(), vm_map_header_links()
    , vm_map_links_next(), vm_map_links_start(), vm_map_links_end()
    , vm_map_copy_type(), vm_map_copy_offset(), vm_map_copy_size(), vm_map_copy_c_u()
    , thread_t_tro(), thread_ro_tro_task(), entry_protection(), entry_is_sub_map()
{
    this->read_offsets(drakvuf);

    const struct
    {
        bool disabled;
        const char* function;
        event_response_t (macos_memdump::*callback)(drakvuf_t, drakvuf_trap_info_t*);
        std::unique_ptr<libhook::SyscallHook>* hook;
    } hooks[] =
    {
        { config->memdump_disable_protect_vm, "vm_map_protect", &macos_memdump::protect_cb, &this->protect_hook },
        { config->memdump_disable_write_vm, "vm_map_copy_overwrite", &macos_memdump::write_cb, &this->write_hook },
        { config->memdump_disable_write_vm, "_Xmach_vm_copy", &macos_memdump::copy_cb, &this->copy_hook },
        { config->memdump_disable_write_vm, "_Xvm32_vm_copy", &macos_memdump::copy_cb, &this->copy32_hook },
        { config->memdump_disable_create_thread, "thread_create_running_internal2", &macos_memdump::create_thread_cb, &this->create_thread_hook },
        { config->memdump_disable_set_thread, "thread_set_state_internal", &macos_memdump::set_thread_cb, &this->set_thread_hook },
    };

    for (const auto& hook : hooks)
    {
        if (hook.disabled)
            continue;

        // The 32-bit call is not in every version of xnu
        *hook.hook = createSyscallHook(hook.function, hook.callback);
        if (!*hook.hook && hook.hook != &this->copy32_hook)
        {
            PRINT_DEBUG("[MEMDUMP] Failed to hook %s\n", hook.function);
            throw -1;
        }
    }
}

bool macos_memdump::stop_impl()
{
    this->protect_hook.reset();
    this->write_hook.reset();
    this->copy_hook.reset();
    this->copy32_hook.reset();
    this->create_thread_hook.reset();
    this->set_thread_hook.reset();
    this->return_hooks.clear();

    return pluginex::stop_impl();
}
