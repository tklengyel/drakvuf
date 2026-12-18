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

#include "private.h"
#include "win.h"
#include "win-offsets.h"
#include "win-offsets-map.h"
#include "win-wow-offsets.h"
#include "win-wow-offsets-map.h"

bool fill_wow_offsets(drakvuf_t drakvuf, size_t size, const char* names [][2]);

static void free_module_info(module_info_t* module_info)
{
    if (!module_info) return;
    if (module_info->base_name)
        vmi_free_unicode_str(module_info->base_name);
    if (module_info->full_name)
        vmi_free_unicode_str(module_info->full_name);
    g_slice_free(module_info_t, module_info);
}

/* Key wrapping LDR_DATA_TABLE_ENTRY.Flink target addresses, used to detect
 * cycles in the module list: a guest (e.g., via DKOM) can corrupt a link so
 * that it points back into the list without ever returning to the head,
 * which would otherwise make naive traversal spin forever. */
typedef struct module_list_addr_key
{
    addr_t addr;
} module_list_addr_key_t;

static gboolean module_list_addr_key_equal(gconstpointer a, gconstpointer b)
{
    const module_list_addr_key_t* ka = (const module_list_addr_key_t*)a;
    const module_list_addr_key_t* kb = (const module_list_addr_key_t*)b;
    return ka->addr == kb->addr;
}

static guint module_list_addr_key_hash(gconstpointer a)
{
    addr_t addr = ((const module_list_addr_key_t*)a)->addr;
    return (guint)(addr ^ (addr >> 32));
}

bool win_enumerate_module_info_ctx(drakvuf_t drakvuf, addr_t module_list_head, access_context_t* ctx, process_module_visitor_t visitor_func, void* visitor_ctx)
{
    vmi_instance_t vmi = drakvuf->vmi;
    addr_t next_module = module_list_head;

    /* Guard against corrupted module lists (e.g., links clobbered by DKOM into
     * a cycle that never returns to the list head) by tracking every entry we
     * walk past and stopping as soon as one is revisited. */
    GHashTable* visited_modules = g_hash_table_new_full(module_list_addr_key_hash, module_list_addr_key_equal, g_free, NULL);
    bool ret = true;

    /* walk the module list */
    while (1)
    {
        /* follow the next pointer */
        addr_t tmp_next = 0;
        ctx->addr = next_module;
        if (VMI_FAILURE == vmi_read_addr(vmi, ctx, &tmp_next))
        {
            ret = false;
            break;
        }

        /* if we are back at the list head, we are done */
        if (module_list_head == tmp_next || !tmp_next)
            break;

        module_list_addr_key_t* key = g_new(module_list_addr_key_t, 1);
        key->addr = tmp_next;
        if (!g_hash_table_add(visited_modules, key))
        {
            /* Already walked this entry: the list forms a cycle, stop walking */
            PRINT_DEBUG("Module list forms a cycle at 0x%lx, aborting enumeration\n", tmp_next);
            g_free(key);
            break;
        }

        ctx->addr = next_module + drakvuf->offsets[LDR_DATA_TABLE_ENTRY_DLLBASE];
        addr_t base_addr;
        if (vmi_read_addr(vmi, ctx, &base_addr) == VMI_SUCCESS)
        {
            uint32_t size = 0;
            ctx->addr = next_module + drakvuf->offsets[LDR_DATA_TABLE_ENTRY_SIZEOFIMAGE];
            if (vmi_read_32(vmi, ctx, &size) == VMI_SUCCESS)
            {
                ctx->addr = next_module + drakvuf->offsets[LDR_DATA_TABLE_ENTRY_BASEDLLNAME];
                unicode_string_t* base_name = drakvuf_read_unicode_common(drakvuf, ctx);

                if (base_name)
                {
                    PRINT_DEBUG("Found module %s at 0x%lx\n", base_name->contents, base_addr);

                    ctx->addr = next_module + drakvuf->offsets[LDR_DATA_TABLE_ENTRY_FULLDLLNAME];
                    unicode_string_t* full_name = drakvuf_read_unicode_common(drakvuf, ctx);

                    bool need_free = true;
                    bool need_stop = false;
                    bool success = true;
                    module_info_t* module_info = (module_info_t*)g_slice_alloc0( sizeof( module_info_t ) );
                    if (module_info)
                    {
                        module_info->base_addr = base_addr;
                        module_info->size      = size;
                        module_info->base_name = base_name;
                        module_info->full_name = full_name;

                        success = visitor_func(drakvuf, module_info, &need_free, &need_stop, visitor_ctx);

                        if (need_free)
                            free_module_info(module_info);
                    }
                    else
                    {
                        vmi_free_unicode_str(base_name);
                        if (full_name)
                            vmi_free_unicode_str(full_name);
                    }

                    if (need_stop)
                        break;

                    if (!success)
                    {
                        ret = false;
                        break;
                    }
                }
            }
        }

        next_module = tmp_next;
    }

    g_hash_table_destroy(visited_modules);

    return ret;
}

bool win_enumerate_module_info_ctx_wow(drakvuf_t drakvuf, addr_t module_list_head, access_context_t* ctx, process_module_visitor_t visitor_func, void* visitor_ctx)
{
    vmi_instance_t vmi = drakvuf->vmi;
    addr_t next_module = module_list_head;

    /* Guard against corrupted module lists (e.g., links clobbered by DKOM into
     * a cycle that never returns to the list head) by tracking every entry we
     * walk past and stopping as soon as one is revisited. */
    GHashTable* visited_modules = g_hash_table_new_full(module_list_addr_key_hash, module_list_addr_key_equal, g_free, NULL);
    bool ret = true;

    /* walk the module list */
    while (1)
    {
        /* follow the next pointer */
        uint32_t tmp_next = 0;
        ctx->addr = next_module;
        if (VMI_FAILURE == vmi_read_32(vmi, ctx, &tmp_next))
        {
            ret = false;
            break;
        }

        /* if we are back at the list head, we are done */
        if (module_list_head == tmp_next || !tmp_next)
            break;

        module_list_addr_key_t* key = g_new(module_list_addr_key_t, 1);
        key->addr = tmp_next;
        if (!g_hash_table_add(visited_modules, key))
        {
            /* Already walked this entry: the list forms a cycle, stop walking */
            PRINT_DEBUG("WOW64 module list forms a cycle at 0x%x, aborting enumeration\n", tmp_next);
            g_free(key);
            break;
        }

        ctx->addr = next_module + drakvuf->wow_offsets[WOW_LDR_DATA_TABLE_ENTRY_DLLBASE];
        uint32_t base_addr = 0;
        if (vmi_read_32(vmi, ctx, &base_addr) == VMI_SUCCESS)
        {
            uint32_t size = 0;
            ctx->addr = next_module + drakvuf->wow_offsets[WOW_LDR_DATA_TABLE_ENTRY_SIZEOFIMAGE];
            if (vmi_read_32(vmi, ctx, &size) == VMI_SUCCESS)
            {
                ctx->addr = next_module + drakvuf->wow_offsets[WOW_LDR_DATA_TABLE_ENTRY_BASEDLLNAME];
                unicode_string_t* base_name = drakvuf_read_unicode32_common(drakvuf, ctx);

                if (base_name)
                {
                    PRINT_DEBUG("Found WOW64 module %s at 0x%x\n", base_name->contents, base_addr);

                    ctx->addr = next_module + drakvuf->wow_offsets[WOW_LDR_DATA_TABLE_ENTRY_FULLDLLNAME];
                    unicode_string_t* full_name = drakvuf_read_unicode32_common(drakvuf, ctx);

                    bool need_free = true;
                    bool need_stop = false;
                    bool success = true;
                    module_info_t* module_info = (module_info_t*)g_slice_alloc0( sizeof( module_info_t ) );
                    if (module_info)
                    {
                        module_info->base_addr = base_addr;
                        module_info->size      = size;
                        module_info->base_name = base_name;
                        module_info->full_name = full_name;

                        success = visitor_func(drakvuf, module_info, &need_free, &need_stop, visitor_ctx);

                        if (need_free)
                            free_module_info(module_info);
                    }
                    else
                    {
                        vmi_free_unicode_str(base_name);
                        if (full_name)
                            vmi_free_unicode_str(full_name);
                    }

                    if (need_stop)
                        break;

                    if (!success)
                    {
                        ret = false;
                        break;
                    }
                }
            }
        }

        next_module = tmp_next;
    }

    g_hash_table_destroy(visited_modules);

    return ret;
}


struct find_module_visitor_ctx
{
    const char* module_name;
    module_info_t* ret;
};

static bool find_module_visitor(drakvuf_t drakvuf, module_info_t* module_info, bool* need_free, bool* need_stop, void* visitor_ctx)
{
    struct find_module_visitor_ctx* ctx = (struct find_module_visitor_ctx*)visitor_ctx;
    UNUSED(drakvuf);

    bool found = !strcasecmp((const char*)module_info->base_name->contents, ctx->module_name);

    if (found)
    {
        ctx->ret = module_info;
        if (need_free)
            *need_free = false;
    }

    if (need_stop && found)
        *need_stop = true;

    return true;
}

bool win_inject_traps_modules(drakvuf_t drakvuf, drakvuf_trap_t* trap, addr_t list_head, vmi_pid_t pid)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .pid = pid);

    struct find_module_visitor_ctx visitor_ctx = { .module_name = trap->breakpoint.module, .ret = NULL };
    if (!win_enumerate_module_info_ctx(drakvuf, list_head, &ctx, find_module_visitor, &visitor_ctx))
        return false;

    if (visitor_ctx.ret)
    {
        addr_t dllbase = visitor_ctx.ret->base_addr;
        free_module_info(visitor_ctx.ret);
        return inject_trap(drakvuf, trap, dllbase, pid);
    }

    return false;
}

addr_t win_kernel_symbol_to_va(drakvuf_t drakvuf, const char* func)
{
    addr_t rva;
    if (!drakvuf_get_kernel_symbol_rva(drakvuf, func, &rva))
    {
        PRINT_DEBUG("Failed to get RVA of nt!%s\n", func);
        return 0;
    }

    addr_t va = drakvuf_exportksym_to_va(drakvuf, 4, NULL, "ntoskrnl.exe", rva);
    if (!va)
    {
        PRINT_DEBUG("Failed to get VA of nt!%s\n", func);
        return 0;
    }

    return va;
}

bool win_get_module_base_addr_ctx(drakvuf_t drakvuf, addr_t module_list_head, access_context_t* ctx, const char* module_name, addr_t* base_addr_out)
{
    struct find_module_visitor_ctx visitor_ctx = { .module_name = module_name, .ret = NULL };
    if (!win_enumerate_module_info_ctx(drakvuf, module_list_head, ctx, find_module_visitor, &visitor_ctx))
        return false;

    if (visitor_ctx.ret)
    {
        if (base_addr_out)
            *base_addr_out = visitor_ctx.ret->base_addr;
        free_module_info(visitor_ctx.ret);
        return true;
    }

    PRINT_DEBUG("Failed to find %s in list starting at 0x%lx\n", module_name, module_list_head);
    return false;
}

bool win_get_module_base_addr(drakvuf_t drakvuf, addr_t module_list_head, const char* module_name, addr_t* base_addr_out)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .pid = 4
    );

    return win_get_module_base_addr_ctx(drakvuf, module_list_head, &ctx, module_name, base_addr_out);
}

module_info_t* win_get_module_info_ctx( drakvuf_t drakvuf, addr_t module_list_head, access_context_t* ctx, const char* module_name )
{
    struct find_module_visitor_ctx visitor_ctx = { .module_name = module_name, .ret = NULL };
    if (!win_enumerate_module_info_ctx(drakvuf, module_list_head, ctx, find_module_visitor, &visitor_ctx))
        return NULL;

    if (visitor_ctx.ret)
        return visitor_ctx.ret;

    PRINT_DEBUG("Failed to find %s in list starting at 0x%lx\n", module_name, module_list_head);

    return NULL;
}

module_info_t* win_get_module_info_ctx_wow( drakvuf_t drakvuf, addr_t module_list_head, access_context_t* ctx, const char* module_name )
{
    struct find_module_visitor_ctx visitor_ctx = { .module_name = module_name, .ret = NULL };
    if (!win_enumerate_module_info_ctx_wow(drakvuf, module_list_head, ctx, find_module_visitor, &visitor_ctx))
        return NULL;

    if (visitor_ctx.ret)
        return visitor_ctx.ret;

    PRINT_DEBUG("Failed to find %s in WoW64 list starting at 0x%lx\n", module_name, module_list_head);

    return NULL;
}

static bool find_kernbase(drakvuf_t drakvuf)
{
    addr_t sysproc_rva;
    addr_t sysproc;
    if ( VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, "PsInitialSystemProcess", &sysproc) )
    {
        printf("LibVMI failed to get us the VA of PsInitialSystemProcess!\n");
        return 0;
    }

    if ( VMI_FAILURE == vmi_get_symbol_addr_from_json(drakvuf->vmi, vmi_get_kernel_json(drakvuf->vmi), "PsInitialSystemProcess", &sysproc_rva) )
    {
        fprintf(stderr, "Failed to get PsInitialSystemProcess RVA from JSON profile!\n");
        return 0;
    }

    drakvuf->kernbase = sysproc - sysproc_rva;
    PRINT_DEBUG("Windows kernel base address is 0x%lx\n", drakvuf->kernbase);

    return 1;
}

unicode_string_t* win_get_object_name(drakvuf_t drakvuf, addr_t object)
{
    // Object header is always present before actual object.
    //
    size_t ptrsize = drakvuf_get_address_width(drakvuf);
    addr_t header  = object - drakvuf->sizes[OBJECT_HEADER] + ptrsize;

    if (vmi_get_winver(drakvuf->vmi) == VMI_OS_WINDOWS_VISTA)
    {
        uint8_t name_info_offset = 0;
        if (VMI_SUCCESS != vmi_read_8_va(drakvuf->vmi, header + drakvuf->offsets[OBJECT_HEADER_NAME_INFO_OFFSET], 0, &name_info_offset) || name_info_offset == 0)
            return NULL;

        return drakvuf_read_unicode_va(drakvuf, header - name_info_offset + drakvuf->offsets[OBJECT_HEADER_NAME_INFO_NAME], 0);
    }
    uint8_t infomask = 0, name_info_off = 0;

    if (VMI_SUCCESS != vmi_read_8_va(drakvuf->vmi, header + drakvuf->offsets[OBJECT_HEADER_INFOMASK], 0, &infomask))
        return NULL;
    // Get object name. Some objects are anonymous. See ObQueryNameInfo for more info.
    //
    if (infomask & 2)
    {
        if (VMI_SUCCESS != vmi_read_8_va(drakvuf->vmi, drakvuf->ob_infomask2off + (infomask & 3), 0, &name_info_off))
            return NULL;
        return drakvuf_read_unicode_va(drakvuf, header - name_info_off + drakvuf->offsets[OBJECT_HEADER_NAME_INFO_NAME], 0);
    }
    return NULL;
}

unicode_string_t* win_get_object_type_name(drakvuf_t drakvuf, addr_t object)
{
    // Object header is always present before actual object.
    //
    size_t ptrsize = drakvuf_get_address_width(drakvuf);
    addr_t header  = object - drakvuf->sizes[OBJECT_HEADER] + ptrsize;

    addr_t type = 0;

    if (vmi_get_winver(drakvuf->vmi) == VMI_OS_WINDOWS_VISTA)
    {
        // Vista: OBJECT_HEADER->Type is a direct pointer to OBJECT_TYPE
        if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, header + drakvuf->offsets[OBJECT_HEADER_TYPE], 0, &type))
            return NULL;
    }
    else
    {
        uint8_t index = 0;
        if (VMI_SUCCESS != vmi_read_8_va(drakvuf->vmi, header + drakvuf->offsets[OBJECT_HEADER_TYPEINDEX], 0, &index))
        {
            return NULL;
        }
        // https://medium.com/@ashabdalhalim/a-light-on-windows-10s-object-header-typeindex-value-e8f907e7073a
        // Due to security mitigations type_index is no longer equals to index in ObTypeIndexTable array on win 10
        // but calculated as following:
        if (vmi_get_winver(drakvuf->vmi) == VMI_OS_WINDOWS_10)
        {
            index = index ^ ((header >> 8) & 0xff) ^ drakvuf->ob_header_cookie;
        }

        if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, drakvuf->ob_type_table + index * ptrsize, 0, &type))
        {
            return NULL;
        }
    }
    return drakvuf_read_unicode_va(drakvuf, type + drakvuf->offsets[OBJECT_TYPE_NAME], 0);
}

// Vista: get the address of the OBJECT_TYPE of an object
addr_t win_get_object_type_address(drakvuf_t drakvuf, addr_t object)
{
    size_t ptrsize = drakvuf_get_address_width(drakvuf);
    addr_t header  = object - drakvuf->sizes[OBJECT_HEADER] + ptrsize;
    addr_t type = 0;

    // Vista: OBJECT_HEADER->Type is a direct pointer to OBJECT_TYPE
    if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, header + drakvuf->offsets[OBJECT_HEADER_TYPE], 0, &type))
        return 0;
    return type;
}

bool win_get_object_type_index(drakvuf_t drakvuf, access_context_t* object_header_ctx, uint8_t* index)
{
    addr_t object_header_addr = object_header_ctx->addr;

    if (VMI_SUCCESS != vmi_read_8(drakvuf->vmi, object_header_ctx, index))
    {
        return false;
    }

    // https://medium.com/@ashabdalhalim/a-light-on-windows-10s-object-header-typeindex-value-e8f907e7073a
    // Due to security mitigations type_index no longer equals to index in ObTypeIndexTable array on win 10
    // but is calculated as following:
    if (vmi_get_winver(drakvuf->vmi) == VMI_OS_WINDOWS_10)
    {
        *index = *index ^ ((object_header_addr >> 8) & 0xff) ^ drakvuf->ob_header_cookie;
    }

    return true;
}

static bool enumerate_directory(drakvuf_t drakvuf, addr_t directory, void (*visitor_func)(drakvuf_t drakvuf, const object_info_t* object_info, void* visitor_ctx), void* visitor_ctx)
{
    // There is only 37 _OBJECT_DIRECTORY_ENTRY entries in object directory:
    // 0: kd> dt nt!_OBJECT_DIRECTORY
    //    +0x000 HashBuckets      : [37] Ptr64 _OBJECT_DIRECTORY_ENTRY
    //    +0x128 Lock             : _EX_PUSH_LOCK
    //    ...
    for (int i = 0; i < 37; i++)
    {
        addr_t bucket = 0;
        if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, directory + drakvuf_get_address_width(drakvuf) * i, 0, &bucket) || !bucket)
            continue;

        while (true)
        {
            addr_t object = 0;
            if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, bucket + drakvuf->offsets[OBJECT_DIRECTORY_ENTRY_OBJECT], 0, &object) || !object)
                break;

            unicode_string_t* name = win_get_object_type_name(drakvuf, object);
            if (!name)
            {
                return false;
            }

            object_info_t object_info = { .base_addr = object, .name = name };
            visitor_func(drakvuf, &object_info, visitor_ctx);

            if (!strcmp((const char*)name->contents, "Directory"))
            {
                enumerate_directory(drakvuf, object, visitor_func, visitor_ctx);
            }
            vmi_free_unicode_str(name);

            if (VMI_SUCCESS != vmi_read_addr_va(drakvuf->vmi, bucket + drakvuf->offsets[OBJECT_DIRECTORY_ENTRY_CHAINLINK], 0, &bucket) || !bucket)
                break;
        }
    }
    return true;
}

bool win_enumerate_object_directory(drakvuf_t drakvuf, void (*visitor_func)(drakvuf_t drakvuf, const object_info_t* object_info, void* visitor_ctx), void* visitor_ctx)
{
    addr_t root_directory_object = 0;
    if (VMI_SUCCESS != vmi_read_addr_ksym(drakvuf->vmi, "ObpRootDirectoryObject", &root_directory_object))
    {
        return false;
    }
    return enumerate_directory(drakvuf, root_directory_object, visitor_func, visitor_ctx);
}

bool win_is_wow64(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // check if we're in kernel mode
    if ( (info->regs->cs_sel & 3) == 0)
        return 0;

    addr_t wow_ctx;
    addr_t ethread = drakvuf_get_current_thread(drakvuf, info);
    return drakvuf_get_wow_context(drakvuf, ethread, &wow_ctx);
}

addr_t win_get_function_argument(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t narg)
{
    return win_get_function_argument_ex(drakvuf, info, narg, CALLING_CONV_STDCALL);
}

addr_t win_get_function_argument_ex(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t narg, calling_convention_t x86_conv)
{
    if (narg == 0)
    {
        PRINT_DEBUG("Invalid argument number\n");
        return 0;
    }

    bool is32 = drakvuf_process_is32bit(drakvuf, info);
    if (!is32)
    {
        return win_get_function_argument_64(drakvuf, info, narg);
    }
    else
    {
        return win_get_function_argument_32(drakvuf, info, narg, x86_conv);
    }
}

addr_t win_get_function_argument_64(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t narg)
{
    // microsoft x64 calling convention
    switch (narg)
    {
        case 1:
            return info->regs->rcx;
        case 2:
            return info->regs->rdx;
        case 3:
            return info->regs->r8;
        case 4:
            return info->regs->r9;
    }
    // arguments 5+ are on the stack + 0x20 for shadow space
    // for some syscall arguments which take 32bits, the upper half of the data might be garbage
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = info->regs->rsp + 0x20 + (narg - 4) * 8
    );

    addr_t ret;
    if (VMI_FAILURE == drakvuf_read_addr(drakvuf, info, &ctx, &ret))
    {
        PRINT_DEBUG("x64 argument lookup failed narg %d\n", (int32_t)narg);
        return 0;
    }
    PRINT_DEBUG("x64 argument lookup narg %d, value %lx\n", (int32_t)narg, ret);
    return ret;
}

addr_t win_get_function_argument_32(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t narg, calling_convention_t x86_conv)
{
    // x86 calling conventions
    int32_t reg_args = 0;
    switch (x86_conv)
    {
        case CALLING_CONV_FASTCALL:
            reg_args = 2;
            if (narg == 1)
                return (uint32_t)info->regs->rcx;
            if (narg == 2)
                return (uint32_t)info->regs->rdx;
            break;
        case CALLING_CONV_THISCALL:
            reg_args = 1;
            if (narg == 1)
                return (uint32_t)info->regs->rcx;
            break;
        case CALLING_CONV_STDCALL:
            break;
        default:
            PRINT_DEBUG("Unknown calling convention\n");
            break;
    }

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = info->regs->rsp + (narg - reg_args) * 4
    );

    addr_t ret;
    if (VMI_FAILURE == drakvuf_read_addr(drakvuf, info, &ctx, &ret))
    {
        PRINT_DEBUG("x86 function argument lookup failed narg %d \n", (int32_t)narg);
        return 0;
    }
    PRINT_DEBUG("x86 argument lookup narg %d, value %lx \n", (int32_t)narg, ret);
    return ret;
}

addr_t win_get_function_return_address(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = info->regs->rsp
    );

    addr_t ret_addr;
    if (VMI_FAILURE == drakvuf_read_addr(drakvuf, info, &ctx, &ret_addr))
    {
        PRINT_DEBUG("Failed to read return address from the stack.\n");
        return 0;
    }

    return ret_addr;
}

bool fill_wow_offsets( drakvuf_t drakvuf, size_t size, const char* names [][2] )
{
    drakvuf->wow_offsets = (size_t*)g_try_malloc0(sizeof(addr_t) * size );

    if ( !drakvuf->wow_offsets )
        return 0;

    if ( !json_get_struct_members_array_rva(drakvuf, drakvuf->json_wow, names, size, drakvuf->wow_offsets) )
    {
        PRINT_DEBUG("Failed to find WoW64 offsets for array of structure names and subsymbols.\n");
    }

    return 1 ;
}

void win_set_return_context(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_info_t* info, vmi_pid_t* pid, uint32_t* tid, addr_t* rsp)
{
    *pid = info->attached_proc_data.pid;
    *tid = info->attached_proc_data.tid;
    *rsp = info->regs->rsp;
}

bool win_check_return_context(drakvuf_trap_info_t* info, vmi_pid_t pid, uint32_t tid, addr_t rsp)
{
    return (info->attached_proc_data.pid == pid)
        && (info->attached_proc_data.tid == tid)
        && (!rsp || info->regs->rsp >= rsp);
}

bool win_get_kernel_symbol_rva(drakvuf_t drakvuf, const char* function, addr_t* rva)
{
    json_object* kernel_json = vmi_get_kernel_json(drakvuf->vmi);
    return VMI_SUCCESS == vmi_get_symbol_addr_from_json(drakvuf->vmi, kernel_json, function, rva);
}

bool win_get_kernel_symbol_va(drakvuf_t drakvuf, const char* function, addr_t* va)
{
    json_object* kernel_json = vmi_get_kernel_json(drakvuf->vmi);
    if (VMI_FAILURE == vmi_get_symbol_addr_from_json(drakvuf->vmi, kernel_json, function, va))
        return false;

    *va += drakvuf_get_kernel_base(drakvuf);
    return true;
}

bool set_os_windows(drakvuf_t drakvuf)
{
    if ( !find_kernbase(drakvuf) )
        return 0;

    if ( !drakvuf->kpgd && VMI_FAILURE == vmi_get_offset(drakvuf->vmi, "kpgd", &drakvuf->kpgd) )
        return 0;

    // Get the offsets from the JSON profile
    fill_kernel_offsets(drakvuf, __WIN_OFFSETS_MAX, win_offset_names);
    fill_kernel_bitfields(drakvuf, __WIN_BITFIELDS_MAX, win_bitfields_names);

    drakvuf->sizes = (size_t*)g_try_malloc0(sizeof(size_t) * __WIN_SIZES_MAX);
    if ( !drakvuf->sizes )
        return 0;

    // Get the WoW64 offsets if WoW64 profile is provided...
    if ( drakvuf->json_wow )
    {
        if ( !fill_wow_offsets(drakvuf, __WIN_WOW_OFFSETS_MAX, win_wow_offset_names) )
            return 0;
        PRINT_DEBUG("Loaded WoW64 offsets...\n");
    }

    if (VMI_FAILURE == vmi_get_struct_size_from_json(drakvuf->vmi, vmi_get_kernel_json(drakvuf->vmi), "_HANDLE_TABLE_ENTRY", &drakvuf->sizes[HANDLE_TABLE_ENTRY] ) ||
        VMI_FAILURE == vmi_get_struct_size_from_json(drakvuf->vmi, vmi_get_kernel_json(drakvuf->vmi), "_OBJECT_HEADER",      &drakvuf->sizes[OBJECT_HEADER]))
    {
        return 0;
    }

    if (vmi_get_winver(drakvuf->vmi) != VMI_OS_WINDOWS_VISTA)
    {
        if (VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, "ObpInfoMaskToOffset", &drakvuf->ob_infomask2off) ||
            VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, "ObTypeIndexTable",    &drakvuf->ob_type_table))
        {
            return 0;
        }
    }

    if (vmi_get_winver(drakvuf->vmi) == VMI_OS_WINDOWS_10 && VMI_FAILURE == vmi_read_8_ksym(drakvuf->vmi, "ObHeaderCookie", &drakvuf->ob_header_cookie))
    {
        return 0;
    }

    drakvuf->osi.get_current_irql = win_get_current_irql;
    drakvuf->osi.get_current_thread = win_get_current_thread;
    drakvuf->osi.get_current_thread_teb = win_get_current_thread_teb;
    drakvuf->osi.get_current_thread_stackbase = win_get_current_thread_stackbase;
    drakvuf->osi.get_current_process = win_get_current_process;
    drakvuf->osi.get_current_attached_process = win_get_current_attached_process;
    drakvuf->osi.get_last_error = win_get_last_error;
    drakvuf->osi.get_process_name = win_get_process_name;
    drakvuf->osi.get_process_commandline = win_get_process_commandline;
    drakvuf->osi.get_process_commandline_by_pid = win_get_process_commandline_by_pid;
    drakvuf->osi.get_current_process_name = win_get_current_process_name;
    drakvuf->osi.get_process_userid = win_get_process_userid;
    drakvuf->osi.get_process_csdversion = win_get_process_csdversion;
    drakvuf->osi.get_process_dtb = win_get_process_dtb;
    drakvuf->osi.get_current_process_userid = win_get_current_process_userid;
    drakvuf->osi.get_current_thread_id = win_get_current_thread_id;
    drakvuf->osi.get_current_process_and_thread = win_get_current_process_and_thread;
    drakvuf->osi.get_thread_previous_mode = win_get_thread_previous_mode;
    drakvuf->osi.get_current_thread_previous_mode = win_get_current_thread_previous_mode;
    drakvuf->osi.get_module_base_addr = win_get_module_base_addr;
    drakvuf->osi.get_module_base_addr_ctx = win_get_module_base_addr_ctx;
    drakvuf->osi.is_process = win_is_eprocess;
    drakvuf->osi.is_process_suspended = win_is_process_suspended;
    drakvuf->osi.enum_threads = win_enum_threads;
    drakvuf->osi.is_thread = win_is_ethread;
    drakvuf->osi.get_module_list = win_get_module_list;
    drakvuf->osi.get_module_list_wow = win_get_module_list_wow;
    drakvuf->osi.find_process = win_find_eprocess;
    drakvuf->osi.inject_traps_modules = win_inject_traps_modules;
    drakvuf->osi.kernel_symbol_to_va = win_kernel_symbol_to_va;
    drakvuf->osi.exportksym_to_va = ksym2va;
    drakvuf->osi.exportsym_to_va = eprocess_sym2va;
    drakvuf->osi.get_process_pid = win_get_process_pid;
    drakvuf->osi.get_process_ppid = win_get_process_ppid;
    drakvuf->osi.get_process_data = win_get_process_data;
    drakvuf->osi.get_registry_keyhandle_path = win_reg_keyhandle_path;
    drakvuf->osi.get_filename_from_handle = win_get_filename_from_handle;
    drakvuf->osi.get_filename_from_object_attributes = win_get_filename_from_object_attributes;
    drakvuf->osi.is_wow64 = win_is_wow64;
    drakvuf->osi.get_function_argument = win_get_function_argument;
    drakvuf->osi.get_function_argument_ex = win_get_function_argument_ex;
    drakvuf->osi.get_function_return_address = win_get_function_return_address;
    drakvuf->osi.enumerate_processes = win_enumerate_processes;
    drakvuf->osi.enumerate_processes_with_module = win_enumerate_processes_with_module;
    drakvuf->osi.enumerate_drivers = win_enumerate_drivers;
    drakvuf->osi.enumerate_process_modules = win_enumerate_process_modules;
    drakvuf->osi.enumerate_object_directory = win_enumerate_object_directory;
    drakvuf->osi.is_crashreporter = win_is_crashreporter;
    drakvuf->osi.find_mmvad = win_find_mmvad;
    drakvuf->osi.traverse_mmvad = win_traverse_mmvad;
    drakvuf->osi.is_mmvad_commited = win_is_mmvad_commited;
    drakvuf->osi.mmvad_commit_charge = win_mmvad_commit_charge;
    drakvuf->osi.mmvad_type = win_mmvad_type;
    drakvuf->osi.mmvad_private_memory = win_mmvad_private_memory;
    drakvuf->osi.mmvad_protection = win_mmvad_protection;
    drakvuf->osi.get_pid_from_handle = win_get_pid_from_handle;
    drakvuf->osi.get_tid_from_handle = win_get_tid_from_handle;
    drakvuf->osi.get_wow_context = win_get_wow_context;
    drakvuf->osi.get_user_stack32 = win_get_user_stack32;
    drakvuf->osi.get_user_stack64 = win_get_user_stack64;
    drakvuf->osi.get_wow_peb = win_get_wow_peb;
    drakvuf->osi.set_return_context = win_set_return_context;
    drakvuf->osi.check_return_context = win_check_return_context;
    drakvuf->osi.get_rspbase = win_get_rspbase;
    drakvuf->osi.get_kernel_symbol_rva = win_get_kernel_symbol_rva;
    drakvuf->osi.get_kernel_symbol_va = win_get_kernel_symbol_va;
    drakvuf->osi.get_object_type_name = win_get_object_type_name;
    drakvuf->osi.get_object_name = win_get_object_name;
    drakvuf->osi.get_object_type_index = win_get_object_type_index;
    drakvuf->osi.get_user_rsp = win_get_user_rsp;
    drakvuf->osi.get_syscall_retaddr = win_get_syscall_retaddr;
    drakvuf->osi.get_syscall_return_point = win_get_syscall_return_point;

    return true;
}