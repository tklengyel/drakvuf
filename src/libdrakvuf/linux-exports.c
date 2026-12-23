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

#include <stdlib.h>
#include <sys/prctl.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <sys/mman.h>
#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <glib.h>
#include <libvmi/libvmi.h>
#include <libvmi/peparse.h>

#include "private.h"
#include "linux-exports.h"
#include "linux-offsets.h"

#define ELF_HEADER	        0x464c457f
#define PAGE_SHIFT          	12
#define VM_READ		        0x00000001
#define VM_WRITE	        0x00000002
#define VM_EXEC		        0x00000004
#define VM_SHARED	        0x00000008
#define R_X86_64_GLOB_DAT	0x00000006

#define MAX_VMA_ENTRIES       65536
#define MAX_DYNAMIC_ENTRIES   4096
#define MAX_DYNSYM_ENTRIES    65536
#define MIN_ELF64_SYMENT_SIZE 0x18

static bool vma_should_continue(GHashTable* visited, addr_t vm_next, size_t* steps)
{
    if (!vm_next || ++(*steps) >= MAX_VMA_ENTRIES)
        return false;
    return g_hash_table_add(visited, GSIZE_TO_POINTER(vm_next));
}

static char* read_vma_libname(drakvuf_t drakvuf, vmi_instance_t vmi, access_context_t* ctx, addr_t mmap)
{
    addr_t file_address;
    ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_FILE];
    if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &file_address))
        return NULL;

    addr_t path_dentry;
    ctx->addr = file_address + drakvuf->offsets[FILE_F_PATH] + drakvuf->offsets[PATH_DENTRY];
    if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &path_dentry))
        return NULL;

    addr_t libname_addr;
    ctx->addr = path_dentry + drakvuf->offsets[DENTRY_D_NAME] + drakvuf->offsets[QSTR_NAME];
    if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &libname_addr))
        return NULL;

    ctx->addr = libname_addr;
    return vmi_read_str(vmi, ctx);
}

static addr_t find_lib_text_segment(drakvuf_t drakvuf, vmi_instance_t vmi, access_context_t* ctx, addr_t mmap, const char* lib)
{
    if (!mmap)
        return 0;

    g_autoptr(GHashTable) visited = g_hash_table_new(g_direct_hash, g_direct_equal);
    g_hash_table_add(visited, GSIZE_TO_POINTER(mmap));
    size_t steps = 0;
    addr_t vm_next = 0;
    addr_t text_segment_address = 0;

    do
    {
        addr_t vm_start, vm_end;
        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_START];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_start))
            return -1;

        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_END];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_end))
            return -1;

        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_NEXT];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_next))
            return -1;

        g_autofree char* libname = read_vma_libname(drakvuf, vmi, ctx, mmap);
        if (libname && strncmp(libname, lib, strlen(lib)) == 0)
        {
            ctx->addr = vm_start;
            uint32_t elf_header;
            if (VMI_SUCCESS == vmi_read_32(vmi, ctx, &elf_header) && elf_header == ELF_HEADER)
                text_segment_address = vm_start;
        }

        mmap = vm_next;
    } while (vma_should_continue(visited, vm_next, &steps));

    return text_segment_address;
}

static bool parse_dynamic_table(vmi_instance_t vmi, access_context_t* ctx,
    addr_t* dynstr_offset, addr_t* dynsym_offset,
    addr_t* dynstr_size, addr_t* dynsym_entry_size)
{
    addr_t word = 0, ptr = 0;
    for (size_t i = 0; i < MAX_DYNAMIC_ENTRIES; i++)
    {
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &word))
            return false;
        ctx->addr += 0x8;

        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &ptr))
            return false;
        ctx->addr += 0x8;

        if (word == 0x5) // .strtab section offset
            *dynstr_offset = ptr;
        if (word == 0x6) // .symtab section offset
            *dynsym_offset = ptr;
        if (word == 0xa) // size of .strtab section
            *dynstr_size = ptr;
        if (word == 0xb) // size of an entry in .symtab section
        {
            if (ptr < MIN_ELF64_SYMENT_SIZE)
                return false;
            *dynsym_entry_size = ptr;
        }

        if (word == 0x0 || ptr == 0x0)
            return true;
    }

    return false;
}

static addr_t find_dynsym_symbol(drakvuf_t drakvuf, vmi_instance_t vmi, access_context_t* ctx,
    addr_t text_segment_address, addr_t dynsym_offset, addr_t dynsym_entry_size, uint32_t symbol_offset)
{
    if (dynsym_entry_size < MIN_ELF64_SYMENT_SIZE)
        return -1;

    addr_t offset = dynsym_offset;
    for (size_t i = 0; i < MAX_DYNSYM_ENTRIES; i++)
    {
        uint32_t key;
        ctx->addr = offset + drakvuf->offsets[ELF64SYM_NAME];
        if (VMI_FAILURE == vmi_read_32(vmi, ctx, &key))
            return -1;

        addr_t value = 0;
        ctx->addr = offset + drakvuf->offsets[ELF64SYM_VALUE];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &value))
            return -1;

        if (key == symbol_offset)
            return text_segment_address + value;

        if (offset > UINT64_MAX - dynsym_entry_size)
            return -1;
        offset += dynsym_entry_size;
    }

    return -1;
}

static addr_t find_lib_vma_start(drakvuf_t drakvuf, vmi_instance_t vmi, access_context_t* ctx, addr_t mmap, const char* lib)
{
    if (!mmap)
        return -1;

    g_autoptr(GHashTable) visited = g_hash_table_new(g_direct_hash, g_direct_equal);
    g_hash_table_add(visited, GSIZE_TO_POINTER(mmap));
    size_t steps = 0;
    addr_t vm_next = 0;

    do
    {
        addr_t vm_start, vm_end;
        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_START];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_start))
            return -1;

        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_END];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_end))
            return -1;

        ctx->addr = mmap + drakvuf->offsets[VM_AREA_STRUCT_NEXT];
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &vm_next))
            return -1;

        g_autofree char* libname = read_vma_libname(drakvuf, vmi, ctx, mmap);
        if (libname && strncmp(libname, lib, strlen(lib)) == 0)
            return vm_start;

        mmap = vm_next;
    } while (vma_should_continue(visited, vm_next, &steps));

    return -1;
}

addr_t linux_eprocess_sym2va(drakvuf_t drakvuf, addr_t eprocess_base, const char* lib, const char* sym)
{
    vmi_instance_t vmi = drakvuf->vmi;

    vmi_pid_t pid;
    if (!drakvuf_get_process_pid(drakvuf, eprocess_base, &pid))
        return -1;

    addr_t mm_struct_address;
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .addr = eprocess_base + drakvuf->offsets[TASK_STRUCT_MMSTRUCT],
        .pid = pid
    );
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &mm_struct_address) || !mm_struct_address)
    {
        ctx.addr = eprocess_base + drakvuf->offsets[TASK_STRUCT_ACTIVE_MMSTRUCT];
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &mm_struct_address))
            return -1;
    }

    addr_t mmap;
    ctx.addr = mm_struct_address + drakvuf->offsets[MM_STRUCT_MMAP];
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &mmap))
        return -1;

    addr_t text_segment_address = find_lib_text_segment(drakvuf, vmi, &ctx, mmap, lib);
    if (text_segment_address == 0 || text_segment_address == (addr_t)-1)
        return -1;

    // Parsing ELF header

    addr_t program_header_offset;
    ctx.addr = text_segment_address + drakvuf->offsets[ELF64HDR_PHOFF];
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &program_header_offset))
        return -1;

    uint16_t num_of_program_headers;
    ctx.addr = text_segment_address + drakvuf->offsets[ELF64HDR_PHNUM];
    if (VMI_FAILURE == vmi_read_16(vmi, &ctx, &num_of_program_headers))
        return -1;

    uint16_t size_of_program_headers;
    ctx.addr = text_segment_address + drakvuf->offsets[ELF64HDR_PHENTSIZE];
    if (VMI_FAILURE == vmi_read_16(vmi, &ctx, &size_of_program_headers))
        return -1;

    // Extracting DYNAMIC SEGMENT offset program headers

    int counter = 0;
    uint32_t ph_type;
    addr_t dynamic_section_offset = 0, offset = 0, ph_vaddr;
    while (counter < num_of_program_headers)
    {
        ctx.addr = text_segment_address + offset + program_header_offset + drakvuf->offsets[ELF64PHDR_TYPE];
        if (VMI_FAILURE == vmi_read_32(vmi, &ctx, &ph_type))
            return -1;

        ctx.addr = text_segment_address + offset + program_header_offset + drakvuf->offsets[ELF64PHDR_VADDR];
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &ph_vaddr))
            return -1;

        if (ph_type == 2)
        {
            dynamic_section_offset = ph_vaddr;
            break;
        }
        offset += size_of_program_headers;
        counter++;
    }

    // Exracting address of dynsym and dynstr sections from Dynamic section table entries

    addr_t dynsym_offset = 0, dynstr_offset = 0;
    addr_t dynsym_entry_size = 0x18, dynstr_size = 0;
    // addr_t rela_section_offset =0, rela_section_size=0, rela_section_entry=0x18; // set defaults incase not defined

    ctx.addr = text_segment_address + dynamic_section_offset;

    if (!parse_dynamic_table(vmi, &ctx, &dynstr_offset, &dynsym_offset, &dynstr_size, &dynsym_entry_size))
        return -1;

    // TODO
    // Reading Relocatable files
    // Symbol mapping of relocated symbols is not yet done.
    // Offsets are found but mapping is to symbol name is not completed

    /* addr_t rela_addend, rela_info, rela_offset;
    offset = 0x0;
    while (offset < rela_section_size)
    {
        ctx.addr = rela_section_offset + offset + drakvuf->offsets[ELF64RELA_ADDEND];
        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &rela_addend))
            printf("rela_addend is: %lx\n", rela_addend);

        ctx.addr = rela_section_offset + offset + drakvuf->offsets[ELF64RELA_INFO];
        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &rela_info))
            printf("rela_info is: %lx\n", rela_info);
        rela_info = rela_info & 0xf;

        ctx.addr = rela_section_offset + offset + drakvuf->offsets[ELF64RELA_OFFSET];
        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &rela_offset))
            printf("rela_offset is: %lx\n\n", rela_offset);

        addr_t num;
        if (rela_info == R_X86_64_GLOB_DAT)
        {
            ctx.addr = rela_section_offset + offset + drakvuf->offsets[ELF64RELA_INFO] + 0x4;
            if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &num))
                printf("symbol offset is -> %ld\n", num);
            break;
        }
        offset+=rela_section_entry;
    }
    */

    // Reading symbol name mapping in dynstr table

    uint32_t symbol_offset = 1;
    bool sym_found = false;
    while (symbol_offset < dynstr_size)
    {
        char* symbol_name;
        ctx.addr = dynstr_offset + symbol_offset;
        symbol_name = vmi_read_str(vmi, &ctx);
        if (!symbol_name)
            return -1;
        addr_t symbol_size = strlen(symbol_name);
        if (strcmp(symbol_name, sym) == 0)
        {
            g_free(symbol_name);
            sym_found = true;
            break;
        }
        symbol_offset += symbol_size+1;
        g_free(symbol_name);
    }

    if (!sym_found)
        return -1;

    // Mapping symbol name to address in dynsym table

    return find_dynsym_symbol(drakvuf, vmi, &ctx, text_segment_address, dynsym_offset, dynsym_entry_size, symbol_offset);
}

addr_t get_lib_address(drakvuf_t drakvuf, addr_t eprocess_base, const char* lib)
{
    vmi_instance_t vmi = drakvuf->vmi;

    vmi_pid_t pid;
    if (!drakvuf_get_process_pid(drakvuf, eprocess_base, &pid))
        return -1;

    addr_t mm_struct_address;
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .addr = eprocess_base + drakvuf->offsets[TASK_STRUCT_MMSTRUCT],
        .pid = pid
    );

    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &mm_struct_address))
        return -1;

    addr_t mmap;
    ctx.addr = mm_struct_address + drakvuf->offsets[MM_STRUCT_MMAP];
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &mmap))
        return -1;

    return find_lib_vma_start(drakvuf, vmi, &ctx, mmap, lib);
}
