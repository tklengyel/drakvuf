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
#include <fcntl.h>
#include <inttypes.h>
#include <sys/stat.h>

#include <libdrakvuf/libdrakvuf.h>

#include "plugins/output_format.h"
#include "plugins/plugin_utils.h"
#include "macos.h"

using namespace std::string_literals;

/* <mach-o/loader.h> */
#define MACHO_MH_MAGIC_64       0xfeedfacf
#define MACHO_CPU_TYPE_X86_64   0x01000007
#define MACHO_CPU_SUBTYPE_ALL   3
#define MACHO_MH_CORE           4
#define MACHO_LC_SEGMENT_64     0x19

struct macho_header_64
{
    uint32_t magic;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};

struct macho_segment_command_64
{
    uint32_t cmd;
    uint32_t cmdsize;
    char segname[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
    uint32_t nsects;
    uint32_t flags;
};

/* Bounds: entries of a map, page tables read and runs of a dump, and its size (what is in memory of one process) */
#define MACOS_MAX_MAP_ENTRIES   0x100000
#define MACOS_MAX_LOOKUPS       0x40000
#define MACOS_MAX_RUNS          0x40000
#define MACOS_MAX_DUMP_SIZE     (4ULL << 30)
/* The addresses of a process stop here: the ones above are not canonical, or belong to the kernel */
#define MACOS_USER_END          (1ULL << 47)

/* x86_64 paging: an entry maps something when bit 0 is set, and is a large page when bit 7 is */
#define PTE_PRESENT     0x1ULL
#define PTE_LARGE       0x80ULL
#define PTE_FRAME       0x000ffffffffff000ULL
#define SIZE_4KB        (1ULL << 12)
#define SIZE_2MB        (1ULL << 21)
#define SIZE_1GB        (1ULL << 30)
#define PTES_PER_TABLE  512

static void process_visitor(drakvuf_t drakvuf, addr_t process, void* ctx)
{
    vmi_pid_t pid = 0;
    if (drakvuf_get_process_pid(drakvuf, process, &pid))
        static_cast<std::set<vmi_pid_t>*>(ctx)->insert(pid);
}

/* Where a member is in a structure, looking through the anonymous structures and unions it may be nested in. */
bool macos_procdump::find_bitfield(json_object* types, const char* structure, const char* member, addr_t base, int depth, macos_bitfield* field)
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
            field->offset = base + json_object_get_uint64(offset);
            field->position = json_object_object_get_ex(type, "bit_position", &item) ? json_object_get_int(item) : 0;
            field->length = json_object_object_get_ex(type, "bit_length", &item) ? json_object_get_int(item) : 64;
            field->found = true;
            return true;
        }

        if (!strncmp(name, "unnamed_field_", 14) && json_object_object_get_ex(type, "name", &item) &&
            this->find_bitfield(types, json_object_get_string(item), member, base + json_object_get_uint64(offset), depth + 1, field))
            return true;
    }

    return false;
}

static void add_run(std::vector<macos_memory_run>& runs, addr_t start, uint64_t size, uint32_t protection)
{
    if (!runs.empty() && runs.back().start + runs.back().size == start && runs.back().protection == protection)
        runs.back().size += size;
    else
        runs.push_back({ start, size, protection });
}

/*
 * The pages of [start, end) that are in memory, as runs. The page tables are walked by hand so
 * that a table that is absent skips all it would map: a region can reserve gigabytes and use
 * a few pages of them. The guest is stopped meanwhile and chooses the region and the tables, so
 * the walks of a dump are counted: each goes to the end of a last table, or of the region.
 */
void macos_procdump::add_present_runs(vmi_instance_t vmi, addr_t dtb, addr_t start, addr_t end, uint32_t protection,
    std::vector<macos_memory_run>& runs, uint32_t& lookups)
{
    addr_t va = start & ~(SIZE_4KB - 1);
    end = (std::min<addr_t>(end, MACOS_USER_END) + SIZE_4KB - 1) & ~(SIZE_4KB - 1);

    while (va < end && runs.size() < MACOS_MAX_RUNS && lookups < MACOS_MAX_LOOKUPS)
    {
        lookups++;
        uint64_t entry = 0;
        addr_t table = dtb & PTE_FRAME;
        bool present = true;

        // PML4, PDPT, PD: 9 bits of the address each, from bit 39 down
        int shift = 39;
        for (; shift > 12; shift -= 9)
        {
            present = VMI_SUCCESS == vmi_read_pa(vmi, table + ((va >> shift) & 0x1ff) * 8, sizeof(entry), &entry, nullptr) && (entry & PTE_PRESENT);
            if (!present || (shift < 39 && (entry & PTE_LARGE)))
                break;
            table = entry & PTE_FRAME;
        }

        // What the entry maps, or the last table
        uint64_t span = shift > 12 ? 1ULL << shift : SIZE_2MB;
        addr_t next = std::min<addr_t>((va & ~(span - 1)) + span, end);

        if (shift > 12)
        {
            if (present)
                add_run(runs, va, next - va, protection);
            va = next;
            continue;
        }

        uint64_t entries[PTES_PER_TABLE];
        if (VMI_FAILURE == vmi_read_pa(vmi, table, sizeof(entries), entries, nullptr))
            memset(entries, 0, sizeof(entries));
        for (; va < next; va += SIZE_4KB)
        {
            if (entries[(va >> 12) & 0x1ff] & PTE_PRESENT)
                add_run(runs, va, SIZE_4KB, protection);
        }
    }
}

/*
 * task->map->hdr.links is the head of a circular list of vm_map_entry, each [links.start, links.end).
 * *truncated is set when its end was not reached: a bound was met, or an entry could not be read.
 */
std::vector<macos_memory_run> macos_procdump::memory_runs(vmi_instance_t vmi, addr_t process_base, addr_t dtb, bool* truncated)
{
    std::vector<macos_memory_run> runs;
    addr_t map = 0;
    uint32_t nentries = 0;
    uint32_t lookups = 0;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = dtb
    );

    // The task is allocated right behind its proc
    ctx.addr = process_base + this->proc_size + this->task_map;
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &map) || !map)
        return runs;

    // Until the whole list has been gone through
    *truncated = true;

    addr_t head = map + this->vm_map_hdr + this->vm_map_header_links;
    ctx.addr = map + this->vm_map_hdr + this->vm_map_header_nentries;
    if (VMI_FAILURE == vmi_read_32(vmi, &ctx, &nentries))
        return runs;

    addr_t entry = 0;
    ctx.addr = head + this->vm_map_links_next;
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &entry))
        return runs;

    const uint32_t most = std::min<uint32_t>(nentries, MACOS_MAX_MAP_ENTRIES);
    uint32_t seen = 0;
    for (; seen < most && entry && entry != head && lookups < MACOS_MAX_LOOKUPS && runs.size() < MACOS_MAX_RUNS; seen++)
    {
        uint64_t start = 0;
        uint64_t end = 0;
        uint64_t bits = 0;
        uint64_t sub_map = 0;

        ctx.addr = entry + this->vm_map_links_start;
        if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &start))
            break;
        ctx.addr = entry + this->vm_map_links_end;
        if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &end))
            break;
        ctx.addr = entry + this->entry_protection.offset;
        if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &bits))
            break;

        uint32_t protection = (bits >> this->entry_protection.position) & ((1U << this->entry_protection.length) - 1);

        if (this->entry_is_sub_map.found)
        {
            ctx.addr = entry + this->entry_is_sub_map.offset;
            if (VMI_SUCCESS == vmi_read_64(vmi, &ctx, &sub_map))
                sub_map = (sub_map >> this->entry_is_sub_map.position) & 1;
        }

        // A region with no access rights holds nothing (the null page, guard pages)
        if (protection && !sub_map && end > start)
            this->add_present_runs(vmi, dtb, start, end, protection, runs, lookups);

        ctx.addr = entry + this->vm_map_links_next;
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &entry))
            break;
    }

    *truncated = entry != head || lookups >= MACOS_MAX_LOOKUPS || runs.size() >= MACOS_MAX_RUNS;
    return runs;
}

void macos_procdump::print_result(addr_t process_base, const proc_data_t& data, bool on_exit, uint64_t idx, uint64_t size, const char* status)
{
    // The dump is not made from a trap of its own: fill what the output needs
    drakvuf_trap_info_t info = {};
    drakvuf_trap_t trap = {};
    addr_t cr3 = 0;
    drakvuf_get_process_dtb(drakvuf, process_base, &cr3);
    x86_registers_t regs
    {
        .cr3 = cr3
    };

    info.regs = &regs;
    info.timestamp = g_get_real_time();
    info.trap = &trap;
    info.proc_data = data;

    fmt::print(m_output_format, "procdump", drakvuf, &info,
        keyval("TargetPID", fmt::Nval(data.pid)),
        keyval("TargetName", fmt::Estr(data.name ? data.name : "")),
        keyval("DumpReason", on_exit ? fmt::Estr("TerminateProcess") : fmt::Estr("FinishAnalysis")),
        keyval("DumpSize", fmt::Nval(size)),
        keyval("SN", fmt::Nval(idx)),
        keyval("Status", fmt::Estr(status))
    );
}

/* Keep the dump within bounds: what is above is dropped. Returns whether something was. */
static bool keep_within_bounds(std::vector<macos_memory_run>& runs)
{
    bool dropped = false;
    uint64_t left = MACOS_MAX_DUMP_SIZE;
    size_t kept = 0;
    for (; kept < runs.size() && left; kept++)
    {
        dropped = runs[kept].size > left;
        runs[kept].size = std::min(runs[kept].size, left);
        left -= runs[kept].size;
    }

    dropped = dropped || kept < runs.size();
    runs.resize(kept);
    return dropped;
}

/* Header and load commands, padded to a page so that every segment is page-aligned in the file */
static std::vector<uint8_t> core_head(const std::vector<macos_memory_run>& runs)
{
    uint64_t commands_size = runs.size() * sizeof(macho_segment_command_64);
    uint64_t data_offset = (sizeof(macho_header_64) + commands_size + SIZE_4KB - 1) & ~(SIZE_4KB - 1);
    std::vector<uint8_t> head(data_offset, 0);

    macho_header_64 header = {};
    header.magic = MACHO_MH_MAGIC_64;
    header.cputype = MACHO_CPU_TYPE_X86_64;
    header.cpusubtype = MACHO_CPU_SUBTYPE_ALL;
    header.filetype = MACHO_MH_CORE;
    header.ncmds = runs.size();
    header.sizeofcmds = commands_size;
    memcpy(head.data(), &header, sizeof(header));

    uint64_t file_offset = data_offset;
    for (size_t i = 0; i < runs.size(); i++)
    {
        macho_segment_command_64 segment = {};
        segment.cmd = MACHO_LC_SEGMENT_64;
        segment.cmdsize = sizeof(segment);
        segment.vmaddr = runs[i].start;
        segment.vmsize = runs[i].size;
        segment.fileoff = file_offset;
        segment.filesize = runs[i].size;
        segment.maxprot = runs[i].protection;
        segment.initprot = runs[i].protection;
        memcpy(head.data() + sizeof(header) + i * sizeof(segment), &segment, sizeof(segment));
        file_offset += runs[i].size;
    }

    return head;
}

/* The pages of every run, in order; a page that cannot be read is written as zeroes */
static bool write_runs(vmi_instance_t vmi, addr_t dtb, const std::vector<macos_memory_run>& runs, procdump2_ns::ProcdumpWriter& writer)
{
    uint8_t page[SIZE_4KB];

    for (const auto& run : runs)
    {
        for (uint64_t offset = 0; offset < run.size; offset += SIZE_4KB)
        {
            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = dtb,
                .addr = run.start + offset
            );

            if (VMI_FAILURE == vmi_read(vmi, &ctx, SIZE_4KB, page, nullptr))
                memset(page, 0, SIZE_4KB);
            if (!writer.append(page, SIZE_4KB))
                return false;
        }
    }
    return true;
}

/* The process as a Mach-O core file: nullptr when it is written, otherwise what went wrong */
static const char* write_core(vmi_instance_t vmi, addr_t dtb, const std::vector<macos_memory_run>& runs,
    const std::string& path, dump_compression_t compression, uint64_t* dump_size)
{
    if (runs.empty())
        return "Failed to read process memory";

    std::unique_ptr<procdump2_ns::ProcdumpWriter> writer;
    try
    {
        writer = procdump2_ns::ProcdumpWriterFactory::build(path, compression);
    }
    catch (int)
    {
        // The writers throw when the file cannot be created, e.g. the dump directory does not exist
        fprintf(stderr, "[PROCDUMP] Failed to create %s\n", path.c_str());
        return "Failed to create the dump file";
    }

    if (!writer)
        return "Failed to read process memory";

    std::vector<uint8_t> head = core_head(runs);
    bool ok = writer->append(head.data(), head.size()) && write_runs(vmi, dtb, runs, *writer);

    ok = writer->finish() && ok;
    *dump_size = writer->data_size();
    if (ok)
        return nullptr;

    // A full disk, for instance: half a dump is of no use and takes the room of the next ones
    writer.reset();
    std::error_code ignored;
    std::filesystem::remove(path, ignored);
    return "Failed to read process memory";
}

static void write_metadata(const std::filesystem::path& path, const proc_data_t& data, uint64_t dump_size,
    dump_compression_t compression, const std::string& data_file_name, uint64_t idx, const char* status)
{
    umask(S_IWGRP | S_IWOTH);
    FILE* fp = fopen(path.c_str(), "w");
    if (!fp)
        return;

    json_object* jobj = json_object_new_object();
    json_object_object_add(jobj, "DumpSize", json_object_new_string_fmt("0x%" PRIx64, dump_size));
    json_object_object_add(jobj, "PID", json_object_new_int(data.pid));
    json_object_object_add(jobj, "PPID", json_object_new_int(data.ppid));
    json_object_object_add(jobj, "ProcessName", json_object_new_string(data.name ? data.name : ""));
    json_object_object_add(jobj, "TargetPID", json_object_new_int(data.pid));
    json_object_object_add(jobj, "TargetName", json_object_new_string(data.name ? data.name : ""));
    json_object_object_add(jobj, "Compression", json_object_new_string(dump_compression_name(compression)));
    json_object_object_add(jobj, "Status", json_object_new_string(status));
    json_object_object_add(jobj, "DataFileName", json_object_new_string(data_file_name.data()));
    json_object_object_add(jobj, "SequenceNumber", json_object_new_int(idx));
    fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);
    json_object_put(jobj);
}

/* Stops the guest for as long as it lives */
struct guest_pause
{
    explicit guest_pause(drakvuf_t drakvuf_) : drakvuf(drakvuf_)
    {
        drakvuf_pause(drakvuf);
    }
    guest_pause(const guest_pause&) = delete;
    guest_pause& operator=(const guest_pause&) = delete;
    ~guest_pause()
    {
        drakvuf_resume(drakvuf);
    }

    drakvuf_t drakvuf;
};

void macos_procdump::dump_process(addr_t process_base, bool on_exit)
{
    /*
     * The whole guest waits, not only the processor that runs the process: the others would
     * go on, ask it for an answer (to flush its TLB), and panic when none comes. Nor do the
     * regions change while they are read.
     */
    guest_pause paused(drakvuf);
    proc_data_t data = {};
    addr_t dtb = 0;

    if (!drakvuf_get_process_data(drakvuf, process_base, &data))
    {
        PRINT_DEBUG("[PROCDUMP] Failed to get data of process 0x%" PRIx64 "\n", process_base);
        return;
    }

    if (data.name && exclude.match(data.name))
    {
        this->print_result(process_base, data, on_exit, 0, 0, "Excluded by filter");
        g_free(const_cast<char*>(data.name));
        return;
    }

    if (begin_stop_at && timeout && g_get_real_time() / G_USEC_PER_SEC - begin_stop_at > timeout)
    {
        this->print_result(process_base, data, on_exit, 0, 0, "Timeout");
        g_free(const_cast<char*>(data.name));
        return;
    }

    uint64_t idx = procdumps_count++;
    std::string data_file_name = "procdump."s + std::to_string(idx);
    uint64_t dump_size = 0;
    bool truncated = false;
    const char* failure = "Failed to read process memory";

    if (drakvuf_get_process_dtb(drakvuf, process_base, &dtb))
    {
        auto vmi = vmi_lock_guard(drakvuf);

        // The pages of an address change when they are copied on write: no translation LibVMI remembers is to be trusted
        vmi_v2pcache_flush(vmi, dtb);
        auto runs = this->memory_runs(vmi, process_base, dtb, &truncated);
        truncated = keep_within_bounds(runs) || truncated;
        failure = write_core(vmi, dtb, runs, (procdump_dir / data_file_name).string(), dump_compression, &dump_size);
    }

    const char* status = failure ? failure : (truncated ? "Truncated" : "Success");

    if (!failure)
    {
        write_metadata(procdump_dir / (data_file_name + ".metadata"s), data, dump_size, dump_compression, data_file_name, idx, status);
        this->finished.insert({ data.pid, process_base });
    }

    this->print_result(process_base, data, on_exit, idx, dump_size, status);
    g_free(const_cast<char*>(data.name));
}

void macos_procdump::dump_ending_process(drakvuf_trap_info_t* info, addr_t process)
{
    vmi_pid_t pid = info->proc_data.pid;
    if (process != info->proc_data.base_addr)
        drakvuf_get_process_pid(drakvuf, process, &pid);

    if (process && !this->finished.count({ pid, process }))
        this->dump_process(process, true);
}

event_response_t macos_procdump::exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int exit_with_reason(proc_t p, int rv, int *retval, boolean_t thread_can_terminate, boolean_t perf_notify,
        int jetsam_flags, struct os_reason *exit_reason)

    exit(), a fatal signal, a memory-pressure kill: the memory of the process is still whole.
    The child of a posix_spawn() that fails has none.
    */
    addr_t process = drakvuf_get_function_argument(drakvuf, info, 1);
    if (process && this->process_end.never_ran(drakvuf, info, process))
        return VMI_EVENT_RESPONSE_NONE;

    this->dump_ending_process(info, process ?: info->proc_data.base_addr);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_procdump::proc_exit_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    void proc_exit(proc_t p)

    The last thread of the process has ended. Here too the memory is still whole.
    */
    addr_t process = drakvuf_get_function_argument(drakvuf, info, 1);
    if (process && this->process_end.ends_unannounced(drakvuf, info, process))
        this->dump_ending_process(info, process);
    return VMI_EVENT_RESPONSE_NONE;
}

macos_procdump::macos_procdump(drakvuf_t drakvuf, const procdump2_config* config, output_format_t output)
    : pluginex(drakvuf, output)
    , procdump_dir{config->procdump_dir ?: ""}
    , dump_compression{config->dump_compression}
    , exclude{config->exclude_file, "[PROCDUMP]"}
    , timeout{config->timeout}
    , dump_process_on_finish{config->dump_process_on_finish}
    , dump_new_processes_on_finish{config->dump_new_processes_on_finish}
    , proc_size(), task_map(), vm_map_hdr(), vm_map_header_links(), vm_map_header_nentries()
    , vm_map_links_next(), vm_map_links_start(), vm_map_links_end(), entry_protection(), entry_is_sub_map()
{
    if (procdump_dir.empty())
    {
        PRINT_DEBUG("[PROCDUMP] No dump folder specified\n");
        return;
    }

    if (!drakvuf_get_kernel_struct_size(drakvuf, "proc", &this->proc_size) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "task", "map", &this->task_map) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "_vm_map", "hdr", &this->vm_map_hdr) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_map_header", "links", &this->vm_map_header_links) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_map_header", "nentries", &this->vm_map_header_nentries) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_map_links", "next", &this->vm_map_links_next) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_map_links", "start", &this->vm_map_links_start) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "vm_map_links", "end", &this->vm_map_links_end))
    {
        PRINT_DEBUG("[PROCDUMP] The profile lacks the structures of the memory map of a task\n");
        throw -1;
    }

    {
        auto vmi = vmi_lock_guard(drakvuf);
        json_object* types = nullptr;
        if (!json_object_object_get_ex(vmi_get_kernel_json(vmi), "user_types", &types) ||
            !this->find_bitfield(types, "vm_map_entry", "protection", 0, 0, &this->entry_protection))
        {
            PRINT_DEBUG("[PROCDUMP] The profile lacks vm_map_entry.protection\n");
            throw -1;
        }

        // Without it the shared cache would be dumped with every process
        if (!this->find_bitfield(types, "vm_map_entry", "is_sub_map", 0, 0, &this->entry_is_sub_map))
            PRINT_DEBUG("[PROCDUMP] The profile lacks vm_map_entry.is_sub_map: nested maps will be dumped too\n");
    }

    drakvuf_enumerate_processes(drakvuf, process_visitor, &this->running_at_start);

    exit_hook = createSyscallHook("exit_with_reason", &macos_procdump::exit_cb);
    if (!exit_hook)
    {
        PRINT_DEBUG("[PROCDUMP] Failed to hook exit_with_reason\n");
        throw -1;
    }

    if (this->process_end.init(drakvuf))
        proc_exit_hook = createSyscallHook("proc_exit", &macos_procdump::proc_exit_cb);
    if (!proc_exit_hook)
        PRINT_DEBUG("[PROCDUMP] Failed to hook proc_exit: a process ended by its last thread will not be dumped\n");
}

bool macos_procdump::stop_impl()
{
    if (procdump_dir.empty())
        return true;

    if (!begin_stop_at)
        begin_stop_at = g_get_real_time() / G_USEC_PER_SEC;

    std::set<vmi_pid_t> wanted;
    if (dump_new_processes_on_finish)
    {
        std::set<vmi_pid_t> running;
        drakvuf_enumerate_processes(drakvuf, process_visitor, &running);
        for (auto pid : running)
        {
            if (!this->running_at_start.count(pid))
                wanted.insert(pid);
        }
    }
    if (dump_process_on_finish && *dump_process_on_finish > 0)
        wanted.insert(*dump_process_on_finish);

    for (auto pid : wanted)
    {
        // Between the two the process could end, and its proc be another one's
        guest_pause paused(drakvuf);
        addr_t process = 0;
        if (drakvuf_find_process(drakvuf, pid, nullptr, &process) && !this->finished.count({ pid, process }))
            this->dump_process(process, false);
    }

    return true;
}
