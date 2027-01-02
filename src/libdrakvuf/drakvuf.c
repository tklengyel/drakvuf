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

#include <glib.h>
#include <string.h>
#include <sys/mman.h>
#include <json-c/json.h>
#include "../xen_helper/xen_helper.h"

#include "libdrakvuf.h"
#include "private.h"
#include "json-profile.h"
#include "macos.h"

#ifdef DRAKVUF_DEBUG
bool verbose = 0;
#endif


uint64_t drakvuf_get_limited_traps_ttl(drakvuf_t drakvuf)
{
    return drakvuf->limited_traps_ttl;
}

void drakvuf_set_lazy_disarm(drakvuf_t drakvuf, uint32_t hits)
{
    drakvuf->lazy_disarm_hits = hits;
}

void drakvuf_close(drakvuf_t drakvuf, const bool pause)
{
    if (!drakvuf)
        return;

    if (drakvuf->refused_changes)
        fprintf(stderr, "[LIBDRAKVUF] %" PRIu64 " change(s) refused in threads owned by an injection\n",
            drakvuf->refused_changes);
    if (drakvuf->register_collisions)
        fprintf(stderr, "[LIBDRAKVUF] %" PRIu64 " register change(s) refused: another callback of the event changed"
            " them first\n", drakvuf->register_collisions);
    if (drakvuf->chain_waits)
        fprintf(stderr, "[LIBDRAKVUF] the injection waited %" PRIu64 " time(s) for a thread in a plugin's chain of"
            " calls\n", drakvuf->chain_waits);
    if (drakvuf->chains_expired)
        fprintf(stderr, "[LIBDRAKVUF] %" PRIu64 " chain(s) of calls dropped: not ended (drakvuf_chain_end) within"
            " %d s of their last call\n", drakvuf->chains_expired, DRAKVUF_CHAIN_TTL_SEC);

    drakvuf_lock_and_get_vmi(drakvuf);

    if (drakvuf->vmi)
        close_vmi(drakvuf);

    g_free(drakvuf->event_fds);
    g_free(drakvuf->fd_info_lookup);
    GSList* loop = drakvuf->event_fd_info;
    while (loop)
    {
        g_free(loop->data);
        loop = loop->next;
    }
    loop = drakvuf->context_switch_intercept_processes;
    while (loop)
    {
        intercept_process_t* data = (intercept_process_t*)loop->data;
        g_free(data->name);
        g_free(data);
        loop = loop->next;
    }
    g_slist_free(drakvuf->context_switch_intercept_processes);
    g_slist_free(drakvuf->event_fd_info);

    if (drakvuf->xen)
    {
        if ( !pause )
            drakvuf_force_resume(drakvuf);

        xen_free_interface(drakvuf->xen);
    }

    if (drakvuf->json_wow)
    {
        json_object_put(drakvuf->json_wow);
        drakvuf->json_wow = NULL;
        g_free(drakvuf->wow_offsets);
    }

    g_slist_free(drakvuf->ignored_processes);
    drakvuf->ignored_processes = NULL;
    if (drakvuf->context_followed)
        g_hash_table_destroy(drakvuf->context_followed);
    drakvuf->context_followed = NULL;
    if (drakvuf->context_followed_ids)
        g_hash_table_destroy(drakvuf->context_followed_ids);
    drakvuf->context_followed_ids = NULL;
    if (drakvuf->context_threads)
        g_hash_table_destroy(drakvuf->context_threads);
    drakvuf->context_threads = NULL;

    if (drakvuf->macos_path_cache)
        g_hash_table_destroy(drakvuf->macos_path_cache);
    drakvuf->macos_path_cache = NULL;
    g_free(drakvuf->offsets);
    drakvuf->offsets = NULL;
    g_free(drakvuf->bitfields);
    drakvuf->bitfields = NULL;
    g_free(drakvuf->sizes);
    drakvuf->sizes = NULL;
    g_free(drakvuf->dom_name);
    drakvuf->dom_name = NULL;
    g_free(drakvuf->json_kernel_path);
    drakvuf->json_kernel_path = NULL;
    g_free(drakvuf->json_wow_path);
    drakvuf->json_wow_path = NULL;

    drakvuf_release_vmi(drakvuf);
    g_rec_mutex_clear(&drakvuf->vmi_lock);
    g_free(drakvuf);
}

bool drakvuf_init(
    drakvuf_t* out_drakvuf,
    const char* domain,
    const char* json_kernel_path,
    const char* json_wow_path,
    bool libvmi_conf,
    addr_t kpgd,
    bool fast_singlestep,
    uint64_t limited_traps_ttl,
    GSList* ignored_processes,
    bool get_userid,
    bool enable_active_callback_check
)
{
    *out_drakvuf = NULL;

    if ( !domain )
    {
        g_slist_free(ignored_processes);
        return 0;
    }

    drakvuf_t drakvuf = (drakvuf_t)g_try_malloc0(sizeof(struct drakvuf));
    if ( !drakvuf )
    {
        g_slist_free(ignored_processes);
        return 0;
    }

    drakvuf->get_userid = get_userid;
    drakvuf->limited_traps_ttl = limited_traps_ttl;
    drakvuf->context_switch_intercept_processes = NULL;
    drakvuf->enable_cr3_based_interception = false;
    drakvuf->libvmi_conf = libvmi_conf;
    drakvuf->kpgd = kpgd;
    drakvuf->enable_active_callback_check = enable_active_callback_check;
    drakvuf->ignored_processes = ignored_processes;

    if ( json_kernel_path )
        drakvuf->json_kernel_path = g_strdup(json_kernel_path);

    if ( json_wow_path )
    {
        drakvuf->json_wow = json_object_from_file(json_wow_path);
        drakvuf->json_wow_path = g_strdup(json_wow_path);
    }
    else
        PRINT_DEBUG("drakvuf_init: Rekall WoW64 profile not used\n");

    g_rec_mutex_init(&drakvuf->vmi_lock);

    if ( !xen_init_interface(&drakvuf->xen) )
        goto err;

    /* register the main VMI event callback */
    drakvuf_event_fd_add(drakvuf, xen_get_evtchn_fd(drakvuf->xen), drakvuf_vmi_event_callback, drakvuf);
    PRINT_DEBUG("drakvuf_init: adding event_fd done\n");

    if ( !xen_get_dom_info(drakvuf->xen, domain, &drakvuf->domID, &drakvuf->dom_name) )
    {
        fprintf(stderr, "Failed to get domain info\n");
        goto err;
    }

    xen_pause(drakvuf->xen, drakvuf->domID);

    if (!init_vmi(drakvuf, fast_singlestep))
        goto err;

    /*
     * Intentionally ignore drakvuf_init_os() failure here: if the guest is still
     * booting (or OS-less, e.g. XTF), drakvuf->os remains VMI_OS_UNKNOWN so the
     * caller can attach VMI hooks and retry drakvuf_init_os() later.
     */
    drakvuf_init_os(drakvuf);

    if ( drakvuf->pm == VMI_PM_UNKNOWN )
    {
        fprintf(stderr, "Failed to determine paging mode\n");
        goto err;
    }

    PRINT_DEBUG("libdrakvuf initialized\n");

    *out_drakvuf = drakvuf;
    return 1;

err:
    /* drakvuf_close() frees drakvuf->ignored_processes, so don't free it here */
    drakvuf_close(drakvuf, 1);

    PRINT_DEBUG("libdrakvuf initialization failed\n");

    return 0;
}

static bool _drakvuf_init_os(drakvuf_t drakvuf)
{
    /*
     * We want to make sure paging is initialized with the actual state. LibVMI
     * only auto-detects paging during vmi_init_os the first time its called.
     * In case the OS not yet booted then paging mode might change, so we force a
     * refresh here.
     */
    if ( VMI_PM_UNKNOWN == (drakvuf->pm = vmi_init_paging(drakvuf->vmi, 0)) )
        return false;

    drakvuf->address_width = vmi_get_address_width(drakvuf->vmi);

    if (drakvuf->libvmi_conf)
        drakvuf->os = vmi_init_os(drakvuf->vmi, VMI_CONFIG_GLOBAL_FILE_ENTRY, NULL, NULL);
    else if ( drakvuf->json_kernel_path )
    {
        GHashTable* config = g_hash_table_new(g_str_hash, g_str_equal);
        g_hash_table_insert(config, "volatility_ist", drakvuf->json_kernel_path);
        if (drakvuf->kpgd)
            g_hash_table_insert(config, "kpgd", &drakvuf->kpgd);
        drakvuf->os = vmi_init_os(drakvuf->vmi, VMI_CONFIG_GHASHTABLE, config, NULL);
        g_hash_table_destroy(config);
    }

    switch (drakvuf->os)
    {
        case VMI_OS_WINDOWS:
            if ( !set_os_windows(drakvuf) )
                drakvuf->os = VMI_OS_UNKNOWN;
            else
                drakvuf->pm = vmi_init_paging(drakvuf->vmi, VMI_PM_INITFLAG_TRANSITION_PAGES);
            break;
        case VMI_OS_LINUX:
            if ( !set_os_linux(drakvuf) )
                drakvuf->os = VMI_OS_UNKNOWN;
            break;
        case VMI_OS_OSX:
            if ( !set_os_macos(drakvuf) )
                drakvuf->os = VMI_OS_UNKNOWN;
            break;
        case VMI_OS_UNKNOWN: /* fall-through */
        case VMI_OS_FREEBSD: /* fall-through */
        default:
            break;
    }

    return drakvuf->os != VMI_OS_UNKNOWN;
}

bool drakvuf_init_os(drakvuf_t drakvuf)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    bool ret = _drakvuf_init_os(drakvuf);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

void drakvuf_interrupt(drakvuf_t drakvuf, int sig)
{
    drakvuf->interrupted = sig;
}

int drakvuf_is_interrupted(drakvuf_t drakvuf)
{
    return drakvuf->interrupted;
}

/* The Windows System process special case: a pid 0 / pid 4 breakpoint
   targets System under LOOKUP_PID, and a breakpoint registered under the
   name "System" targets it under LOOKUP_NAME. Only the union member
   selected by lookup_type is valid (bug #20), so test exactly that one:
   reading both members interprets the proc pointer as a pid and vice
   versa, running strcmp() on garbage. */
static bool inject_trap_targets_system(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if (VMI_OS_WINDOWS != drakvuf->os)
        return false;

    if (trap->breakpoint.lookup_type == LOOKUP_PID)
        return trap->breakpoint.pid == 0 || trap->breakpoint.pid == 4;

    if (trap->breakpoint.lookup_type == LOOKUP_NAME)
        return trap->breakpoint.proc && !strcmp(trap->breakpoint.proc, "System");

    return false;
}

static bool resolve_breakpoint_pid(drakvuf_t drakvuf, const drakvuf_trap_t* trap, vmi_pid_t* out_pid)
{
    if (trap->breakpoint.lookup_type == LOOKUP_PID)
    {
        *out_pid = trap->breakpoint.pid;
        return true;
    }
    addr_t process_base = 0;
    if (!drakvuf_find_process(drakvuf, -1, trap->breakpoint.proc, &process_base))
        return false;
    return drakvuf_get_process_pid(drakvuf, process_base, out_pid);
}

static bool inject_trap_breakpoint_va(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    vmi_pid_t pid = -1;
    if (!resolve_breakpoint_pid(drakvuf, trap, &pid))
        return false;
    addr_t dtb;
    addr_t trap_pa;
    if (VMI_FAILURE == vmi_pid_to_dtb(drakvuf->vmi, pid, &dtb))
    {
        PRINT_DEBUG("No DTB found for pid %i\n", pid);
        return false;
    }
    if (VMI_FAILURE == vmi_pagetable_lookup(drakvuf->vmi, dtb, trap->breakpoint.addr, &trap_pa))
    {
        PRINT_DEBUG("Failed to find PA for breakpoint VA addr 0x%lx in DTB 0x%lx\n", trap->breakpoint.addr, dtb);
        return false;
    }
    return inject_trap_pa(drakvuf, trap, trap_pa);
}

static bool inject_trap_breakpoint(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if (trap->breakpoint.lookup_type == LOOKUP_NONE)
    {
        return inject_trap_pa(drakvuf, trap, trap->breakpoint.addr);
    }

    if ( trap->breakpoint.lookup_type == LOOKUP_KERNEL )
    {
        addr_t pa;
        addr_t va = 0;

        if ( trap->breakpoint.addr_type == ADDR_RVA )
            va = drakvuf->kernbase + trap->breakpoint.rva;
        else if ( trap->breakpoint.addr_type == ADDR_VA )
            va = trap->breakpoint.addr;
        else if ( trap->breakpoint.addr_type == ADDR_SYMBOL )
        {
            if ( !drakvuf_get_kernel_symbol_rva(drakvuf, trap->breakpoint.symbol, &va) )
                return 0;
            va += drakvuf->kernbase;
        }

        if ( !va )
        {
            PRINT_DEBUG("Invalid setting when using LOOKUP_KERNEL trap type, needs ADDR_RVA or ADDR_VA\n");
            return 0;
        }

        if ( VMI_FAILURE == vmi_pagetable_lookup(drakvuf->vmi, drakvuf->kpgd, va, &pa) )
        {
            PRINT_DEBUG("Failed to find PA for breakpoint VA addr 0x%lx in the kernel using kpgd 0x%lx\n", va, drakvuf->kpgd);
            return 0;
        }

        return inject_trap_pa(drakvuf, trap, pa);
    }

    if (trap->breakpoint.lookup_type == LOOKUP_PID || trap->breakpoint.lookup_type == LOOKUP_NAME)
    {
        if (trap->breakpoint.addr_type == ADDR_RVA && trap->breakpoint.module)
        {

            vmi_pid_t pid = -1;
            const char* name = NULL;
            addr_t module_list = 0;

            if (inject_trap_targets_system(drakvuf, trap))
            {

                pid = 0;
                if (VMI_FAILURE == vmi_read_addr_ksym(drakvuf->vmi, "PsLoadedModuleList", &module_list))
                    return 0;

            }
            else
            {

                /* Process library */
                addr_t process_base;

                if (trap->breakpoint.lookup_type == LOOKUP_PID)
                    pid = trap->breakpoint.pid;
                if (trap->breakpoint.lookup_type == LOOKUP_NAME)
                    name = trap->breakpoint.proc;

                if ( !drakvuf_find_process(drakvuf, pid, name, &process_base) )
                    return 0;

                if ( pid == -1 && !drakvuf_get_process_pid(drakvuf, process_base, &pid) )
                    return 0;

                if ( !drakvuf_get_module_list(drakvuf, process_base, &module_list) )
                    return 0;
            }

            return inject_traps_modules(drakvuf, trap, module_list, pid);
        }

        if (trap->breakpoint.addr_type == ADDR_VA)
            return inject_trap_breakpoint_va(drakvuf, trap);

        if (trap->breakpoint.addr_type == ADDR_PA)
        {
            fprintf(stderr, "DRAKVUF Trap misconfiguration: PID lookup specified for PA location\n");
            return 0;
        }
    }

    if (trap->breakpoint.lookup_type == LOOKUP_DTB)
    {
        if (trap->breakpoint.addr_type == ADDR_VA)
        {
            addr_t trap_pa;
            if ( VMI_FAILURE == vmi_pagetable_lookup(drakvuf->vmi, trap->breakpoint.dtb, trap->breakpoint.addr, &trap_pa) )
            {
                PRINT_DEBUG("Breakpoint VA 0x%" PRIx64" not found in pagetable at 0x%" PRIx64 "\n", trap->breakpoint.addr, trap->breakpoint.dtb);
                return 0;
            }

            PRINT_DEBUG("Breakpoint VA 0x%" PRIx64" -> PA 0x%" PRIx64 "\n", trap->breakpoint.addr, trap_pa);

            return inject_trap_pa(drakvuf, trap, trap_pa);
        }

        //TODO: ADDR_RVA
    }

    return 0;
}

static bool inject_trap_reg(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if (CR3 == trap->regaccess.type)
    {
        if ( !drakvuf->cr3 && !is_cr3_intercepted(drakvuf) && !control_cr3_trap(drakvuf, 1) )
            return 0;

        drakvuf->cr3 = g_slist_prepend(drakvuf->cr3, trap);
        return 1;
    }
    else if (CR4 == trap->regaccess.type)
    {
        if ( !drakvuf->cr4 && !control_cr4_trap(drakvuf, 1) )
            return 0;

        drakvuf->cr4 = g_slist_prepend(drakvuf->cr4, trap);
        return 1;
    }
    else if (MSR_ALL == trap->regaccess.type)
    {
        if ( !drakvuf->msr && !control_msr_trap(drakvuf, 1) )
            return 0;

        drakvuf->msr = g_slist_prepend(drakvuf->msr, trap);
        return 1;
    }
    else if (MSR_ANY == trap->regaccess.type)
    {
        if ( !drakvuf->msr && !control_msr_trap_any(drakvuf, 1, trap->regaccess.msr) )
            return 0;

        drakvuf->msr = g_slist_prepend(drakvuf->msr, trap);
        return 1;
    }
    else
        fprintf(stderr, "Support for trapping requested register is not (yet) implemented!\n");

    return 0;
}

static bool inject_trap_catchall_breakpoint(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    drakvuf->catchall_breakpoint = g_slist_prepend(drakvuf->catchall_breakpoint, trap);
    return 1;
}

static bool inject_trap_debug(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if ( !drakvuf->debug && !control_debug_trap(drakvuf, 1) )
        return 0;

    drakvuf->debug = g_slist_prepend(drakvuf->debug, trap);
    return 1;
}

static bool inject_trap_cpuid(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if ( !drakvuf->cpuid && !control_cpuid_trap(drakvuf, 1) )
        return 0;

    drakvuf->cpuid = g_slist_prepend(drakvuf->cpuid, trap);
    return 1;
}

static bool inject_trap_io(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    if ( !drakvuf->io && !control_io_trap(drakvuf, 1) )
        return 0;

    drakvuf->io = g_slist_prepend(drakvuf->io, trap);
    return 1;
}

static bool _drakvuf_add_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    bool ret;

    if (!trap || !trap->cb)
        return 0;

    if (!trap->ah_cb)
        trap->ah_cb = drakvuf_unhook_trap;

    if (g_hash_table_lookup(drakvuf->remove_traps, trap))
    {
        g_hash_table_remove(drakvuf->remove_traps, trap);
        return 1;
    }

    drakvuf_pause(drakvuf);

    switch (trap->type)
    {
        case BREAKPOINT:
            ret = inject_trap_breakpoint(drakvuf, trap);
            break;
        case MEMACCESS:
            ret = inject_trap_mem(drakvuf, trap, 0);
            break;
        case REGISTER:
            ret = inject_trap_reg(drakvuf, trap);
            break;
        case DEBUG:
            ret = inject_trap_debug(drakvuf, trap);
            break;
        case CPUID:
            ret = inject_trap_cpuid(drakvuf, trap);
            break;
        case IO:
            ret = inject_trap_io(drakvuf, trap);
            break;
        case CATCHALL_BREAKPOINT:
            ret = inject_trap_catchall_breakpoint(drakvuf, trap);
            break;
        case __INVALID_TRAP_TYPE: /* fall-through */
        default:
            ret = 0;
            break;
    }

    drakvuf_resume(drakvuf);
    return ret;
}

bool drakvuf_add_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    bool ret = _drakvuf_add_trap(drakvuf, trap);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static void _drakvuf_remove_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap, drakvuf_trap_free_t free_routine)
{
    if ( drakvuf->in_callback)
    {
        struct free_trap_wrapper* free_wrapper = (struct free_trap_wrapper*)g_hash_table_lookup(drakvuf->remove_traps, trap);

        if (!free_wrapper)
        {
            free_wrapper = (struct free_trap_wrapper*)g_slice_alloc0(sizeof(struct free_trap_wrapper));
            free_wrapper->free_routine = free_routine;
            free_wrapper->trap = trap;
            g_hash_table_insert(drakvuf->remove_traps, trap, free_wrapper);
        }

        free_wrapper->counter++;
    }
    else
    {
        remove_trap(drakvuf, trap);
        if (free_routine)
            free_routine(trap);
    }
}

void drakvuf_remove_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap, drakvuf_trap_free_t free_routine)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    _drakvuf_remove_trap(drakvuf, trap, free_routine);
    drakvuf_release_vmi(drakvuf);
}

void drakvuf_unhook_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap)
{
    drakvuf_remove_trap(drakvuf, trap, NULL);
}

vmi_instance_t drakvuf_lock_and_get_vmi(drakvuf_t drakvuf)
{
#ifdef ENABLE_THREADSAFETY
    g_rec_mutex_lock(&drakvuf->vmi_lock);
#endif
    return drakvuf->vmi;
}

void drakvuf_release_vmi(drakvuf_t drakvuf)
{
#ifdef ENABLE_THREADSAFETY
    g_rec_mutex_unlock(&drakvuf->vmi_lock);
#else
    UNUSED(drakvuf);
#endif
}

bool drakvuf_pause (drakvuf_t drakvuf)
{
    return vmi_pause_vm(drakvuf->vmi) == VMI_SUCCESS;
}

bool drakvuf_resume (drakvuf_t drakvuf)
{
    return vmi_resume_vm(drakvuf->vmi) == VMI_SUCCESS;
}

void drakvuf_force_resume (drakvuf_t drakvuf)
{
    xen_force_resume(drakvuf->xen, drakvuf->domID);
}

int drakvuf_send_qemu_monitor_command(drakvuf_t drakvuf, const char* in, char** out)
{
    return xen_send_qemu_monitor_command(drakvuf->xen, drakvuf->domID, in, out);
}

bool json_get_struct_members_array_rva(
    drakvuf_t drakvuf,
    json_object* json,
    const char* struct_name_symbol_array[][2],
    size_t array_size,
    addr_t* rva)
{
    return json_lookup_array(
            drakvuf,
            json,
            struct_name_symbol_array,
            array_size,
            rva,
            NULL);
}

const char* drakvuf_get_json_wow_path(drakvuf_t drakvuf)
{
    return drakvuf->json_wow_path;
}

json_object* drakvuf_get_json_wow(drakvuf_t drakvuf)
{
    return drakvuf->json_wow;
}

uint16_t drakvuf_get_dom_id(drakvuf_t drakvuf)
{
    return drakvuf->domID;
}

addr_t drakvuf_get_kernel_base(drakvuf_t drakvuf)
{
    return drakvuf->kernbase;
}

os_t drakvuf_get_os_type(drakvuf_t drakvuf)
{
    return drakvuf->os;
}

page_mode_t drakvuf_get_page_mode(drakvuf_t drakvuf)
{
    return drakvuf->pm;
}

size_t drakvuf_get_address_width(drakvuf_t drakvuf)
{
    return drakvuf->address_width;
}

uint64_t drakvuf_get_init_memsize(drakvuf_t drakvuf)
{
    return drakvuf->init_memsize;
}

bool drakvuf_process_is32bit(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return (drakvuf_get_address_width(drakvuf) == 4) || drakvuf_is_wow64(drakvuf, info);
}

size_t drakvuf_get_process_address_width(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return drakvuf_process_is32bit(drakvuf, info) ? 4 : 8;
}

static int _drakvuf_read_addr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const access_context_t* ctx, addr_t* value)
{
    if (value)
        *value = 0;
    bool is32bit = drakvuf_process_is32bit(drakvuf, info);
    if (is32bit)
    {
        uint32_t value32 = 0;
        int status = vmi_read_32(drakvuf->vmi, ctx, &value32);
        if (value)
            *value = value32;
        return status;
    }
    else
        return vmi_read_64(drakvuf->vmi, ctx, value);
}

int drakvuf_read_addr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const access_context_t* ctx, addr_t* value)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    int ret = _drakvuf_read_addr(drakvuf, info, ctx, value);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

bool drakvuf_get_current_process_data(drakvuf_t drakvuf, drakvuf_trap_info_t* info, proc_data_priv_t* proc_data)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    addr_t process_base = drakvuf_get_current_process(drakvuf, info);
    // TODO - Windows version of get process tid needed.
    bool ret = drakvuf_get_process_data_priv(drakvuf, process_base, proc_data);
    if (ret && !drakvuf_get_current_thread_id(drakvuf, info, (uint32_t*)&proc_data->tid))
    {
        g_free((gpointer)proc_data->name);
        memset(proc_data, 0, sizeof(*proc_data));
        ret = false;
    }
    drakvuf_release_vmi(drakvuf);
    return ret;
}

bool drakvuf_get_process_data(drakvuf_t drakvuf, addr_t process_base, proc_data_t* proc_data)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    memset(proc_data, 0, sizeof(*proc_data));
    proc_data_priv_t proc_data_priv = { 0 };
    bool success = drakvuf_get_process_data_priv(drakvuf, process_base, &proc_data_priv);
    if (success)
    {
        proc_data->name = proc_data_priv.name;
        proc_data->pid = proc_data_priv.pid;
        proc_data->ppid = proc_data_priv.ppid;
        proc_data->base_addr = proc_data_priv.base_addr;
        proc_data->userid = proc_data_priv.userid;
        proc_data->tid = proc_data_priv.tid;
        proc_data->bitness = proc_data_priv.bitness;
    }
    drakvuf_release_vmi(drakvuf);
    return success;
}

/*
 * A string of the guest, cut at max characters. vmi_read_str() goes on until it finds a NUL, and
 * the guest decides where that is: a process can put gigabytes behind the path it gives to open().
 */
char* read_str_bounded(vmi_instance_t vmi, const access_context_t* ctx, size_t max)
{
    access_context_t _ctx = *ctx;
    char buffer[VMI_PS_4KB];
    GString* str = NULL;

    // Page by page: the string may end right before a page that is not mapped
    while ( !str || str->len < max )
    {
        size_t chunk = MIN(VMI_PS_4KB - (_ctx.addr & (VMI_PS_4KB - 1)), max - (str ? str->len : 0));
        if ( VMI_FAILURE == vmi_read(vmi, &_ctx, chunk, buffer, NULL) )
            break;

        size_t len = strnlen(buffer, chunk);
        str = str ?: g_string_new(NULL);
        g_string_append_len(str, buffer, len);
        if ( len < chunk )
            break;
        _ctx.addr += len;
    }

    return str ? g_string_free(str, FALSE) : NULL;
}

char* drakvuf_read_ascii_str(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    drakvuf_lock_and_get_vmi(drakvuf);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    char* ret = read_str_bounded(drakvuf->vmi, &ctx, DRAKVUF_MAX_STRING);

    drakvuf_release_vmi(drakvuf);

    return ret;
}

static unicode_string_t* _drakvuf_read_unicode_common(drakvuf_t drakvuf, const access_context_t* ctx)
{
    vmi_instance_t vmi = drakvuf->vmi;

    unicode_string_t* us = vmi_read_unicode_str(vmi, ctx);
    if ( !us )
        return NULL;

    unicode_string_t* out = (unicode_string_t*)g_try_malloc0(sizeof(unicode_string_t));

    if ( !out )
    {
        vmi_free_unicode_str(us);
        return NULL;
    }

    status_t rc = vmi_convert_str_encoding(us, out, "UTF-8");
    vmi_free_unicode_str(us);

    if (VMI_SUCCESS == rc)
        return out;

    g_free(out);
    return NULL;
}

unicode_string_t* drakvuf_read_unicode_common(drakvuf_t drakvuf, const access_context_t* ctx)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    unicode_string_t* ret = _drakvuf_read_unicode_common(drakvuf, ctx);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

unicode_string_t* drakvuf_read_unicode(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    if ( !addr )
        return NULL;

    ACCESS_CONTEXT(ctx,
        .addr = addr,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );

    return drakvuf_read_unicode_common(drakvuf, &ctx);
}

unicode_string_t* drakvuf_read_unicode_va(drakvuf_t drakvuf, addr_t vaddr, vmi_pid_t pid)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .addr = vaddr,
        .pid = pid
    );

    return drakvuf_read_unicode_common(drakvuf, &ctx);
}

static unicode_string_t* _drakvuf_read_unicode32_common(drakvuf_t drakvuf, const access_context_t* ctx)
{
    vmi_instance_t vmi = drakvuf->vmi;

    unicode_string_t* us = vmi_read_unicode_str_pm( vmi, ctx, VMI_PM_LEGACY );
    if ( !us )
        return NULL;

    unicode_string_t* out = (unicode_string_t*)g_try_malloc0(sizeof(unicode_string_t));

    if ( !out )
    {
        vmi_free_unicode_str(us);
        return NULL;
    }

    status_t rc = vmi_convert_str_encoding(us, out, "UTF-8");
    vmi_free_unicode_str(us);

    if (VMI_SUCCESS == rc)
        return out;

    g_free(out);
    return NULL;
}

unicode_string_t* drakvuf_read_unicode32_common(drakvuf_t drakvuf, const access_context_t* ctx)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    unicode_string_t* ret = _drakvuf_read_unicode32_common(drakvuf, ctx);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

unicode_string_t* drakvuf_read_unicode32(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    if ( !addr )
        return NULL;

    ACCESS_CONTEXT(ctx,
        .addr = addr,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );

    return drakvuf_read_unicode32_common(drakvuf, &ctx);
}

unicode_string_t* drakvuf_read_unicode32_va(drakvuf_t drakvuf, addr_t vaddr, vmi_pid_t pid)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .addr = vaddr,
        .pid = pid
    );

    return drakvuf_read_unicode32_common(drakvuf, &ctx);
}

size_t drakvuf_wchar_string_length(drakvuf_t drakvuf, const access_context_t* ctx)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    vmi_instance_t vmi = drakvuf->vmi;
    access_context_t mutable_ctx = *ctx;

    size_t str_len = 0;
    uint16_t wchar = 1;
    for ( ; wchar ; str_len += 2 )
    {
        mutable_ctx.addr = ctx->addr + str_len;
        if ( VMI_FAILURE == vmi_read_16(vmi, &mutable_ctx, &wchar) )
        {
            str_len = 0;
            goto end;
        }
    }

end:
    drakvuf_release_vmi(drakvuf);
    return (str_len / 2);
}

static unicode_string_t* _drakvuf_read_wchar_array(drakvuf_t drakvuf, const access_context_t* ctx, size_t length)
{
    vmi_instance_t vmi = drakvuf->vmi;

    unicode_string_t us;

    us.length = length * 2;
    us.contents = (uint8_t*)g_try_malloc0(sizeof(uint8_t) * (length * 2 + 2));

    if ( !us.contents )
        return NULL;

    if ( VMI_FAILURE == vmi_read(vmi, ctx, us.length, us.contents, NULL) )
    {
        g_free(us.contents);
        return NULL;
    }

    // end with NUL symbol
    us.contents[us.length] = 0;
    us.contents[us.length + 1] = 0;
    us.encoding = "UTF-16";

    unicode_string_t* out = (unicode_string_t*)g_try_malloc0(sizeof(unicode_string_t));

    if ( !out )
    {
        g_free(us.contents);
        return NULL;
    }

    status_t rc = vmi_convert_str_encoding(&us, out, "UTF-8");
    g_free(us.contents);

    if (VMI_SUCCESS != rc)
    {
        if (out->contents)
            free(out->contents);
        memset((void*) out, 0, sizeof(*out));
        free(out);
        return NULL;
    }

    return out;
}

unicode_string_t* drakvuf_read_wchar_array(drakvuf_t drakvuf, const access_context_t* ctx, size_t length)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    unicode_string_t* ret = _drakvuf_read_wchar_array(drakvuf, ctx, length);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

unicode_string_t* drakvuf_read_wchar_string(drakvuf_t drakvuf, const access_context_t* ctx)
{
    size_t strlen = drakvuf_wchar_string_length(drakvuf, ctx);
    return drakvuf_read_wchar_array(drakvuf, ctx, strlen);
}

// Returns JSON-compliant copy of input string
gchar* drakvuf_escape_str(const char* input)
{
    char* result = NULL;
    struct json_object* obj = NULL;

    if (NULL == input)
    {
        // give caller result that can be freed
        result = g_strdup("\"(null)\"");
        goto exit;
    }

    obj = json_object_new_string(input);
    if (NULL == obj)
    {
        fprintf(stderr, "json_object_new_string() failed!\n");
        goto exit;
    }

#ifdef JSON_C_TO_STRING_NOSLASHESCAPE
    const char* escaped = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_NOSLASHESCAPE);
#else
    const char* escaped = json_object_to_json_string(obj);
#endif
    if (NULL == escaped)
    {
        fprintf(stderr, "json_object_to_json_string() failed!\n");
        goto exit;
    }

    result = g_strdup(escaped);
    if (NULL == result)
    {
        fprintf(stderr, "g_strdup() failed!\n");
    }

exit:
    json_object_put(obj); // passing NULL is OK
    return result;
}

static void drakvuf_event_fd_generate(drakvuf_t drakvuf)
{
    /* event_fds and fd_info_lookup are both generated based off of
       drakvuf->event_fd_info */
    if (drakvuf->event_fds != NULL)
    {
        PRINT_DEBUG("freeing existing event_fds\n");
        g_free(drakvuf->event_fds);
    }
    if (drakvuf->fd_info_lookup != NULL)
    {
        PRINT_DEBUG("freeing existing fd_info_lookup\n");
        g_free(drakvuf->fd_info_lookup);
    }

    /* allocate and populate new pollfd array and new fd_info_lookup array */
    drakvuf->event_fds = (struct pollfd*) g_try_malloc0(sizeof(struct pollfd) * \
            (g_slist_length(drakvuf->event_fd_info)));

    drakvuf->fd_info_lookup = (fd_info_t) g_try_malloc0(sizeof(struct fd_info) * \
            (g_slist_length(drakvuf->event_fd_info)));

    int i = 0;
    GSList* loop = drakvuf->event_fd_info;
    while (loop)
    {
        fd_info_t fd_info = (fd_info_t) loop->data;
        drakvuf->event_fds[i].fd = fd_info->fd;
        drakvuf->event_fds[i].events = POLLIN | POLLERR;
        PRINT_DEBUG("new event_fd i=%d for fd=%d\n", i, fd_info->fd);

        drakvuf->fd_info_lookup[i].fd = fd_info->fd;
        drakvuf->fd_info_lookup[i].event_cb = fd_info->event_cb;
        drakvuf->fd_info_lookup[i].data = fd_info->data;
        PRINT_DEBUG("new fd_info_lookup i=%d for fd=%d\n", i, fd_info->fd);

        loop = loop->next;
        i++;
    }

    return;
}

int drakvuf_event_fd_remove(drakvuf_t drakvuf, int fd)
{
    PRINT_DEBUG("drakvuf_event_fd_remove fd=%d\n", fd);
#ifdef DRAKVUF_DEBUG
    int i = 0;
#endif
    GSList* loop = drakvuf->event_fd_info;
    while (loop)
    {
        fd_info_t fd_info = (fd_info_t) loop->data;
        if (fd_info->fd == fd)
        {
            PRINT_DEBUG("found match at index=%d\n", i);
            drakvuf->event_fd_info = g_slist_remove(drakvuf->event_fd_info, fd_info);
            g_free(fd_info);

            drakvuf->event_fd_cnt = g_slist_length(drakvuf->event_fd_info);
            PRINT_DEBUG("regenerating event_fds and fd_info_lookup...\n");

            drakvuf_event_fd_generate(drakvuf);
            return 1;
        }
        loop = loop->next;
#ifdef DRAKVUF_DEBUG
        i++;
#endif
    }
    PRINT_DEBUG("drakvuf_event_fd_remove could not find fd!\n");
    return 0;
}

int drakvuf_event_fd_add(drakvuf_t drakvuf, int fd, event_cb_t event_cb, void* data)
{
    PRINT_DEBUG("drakvuf_event_fd_add fd=%d\n", fd);

    /* add new fd_info */
    fd_info_t new_fd_info = (fd_info_t) g_try_malloc0(sizeof(struct fd_info));
    if (!new_fd_info)
        return 0;
    new_fd_info->fd = fd;
    new_fd_info->event_cb = event_cb;
    new_fd_info->data = data;
    /* the event_fd_info list is the authoritive data source used to
       create the event_fds and fd_info_lookup data structures */
    drakvuf->event_fd_info = g_slist_append(drakvuf->event_fd_info, new_fd_info);
    drakvuf->event_fd_cnt = g_slist_length(drakvuf->event_fd_info);
    PRINT_DEBUG("size of list=%d\n", drakvuf->event_fd_cnt);
    PRINT_DEBUG("regenerating event_fds and fd_info_lookup...\n");
    drakvuf_event_fd_generate(drakvuf);
    return 1;
}

bool drakvuf_set_vcpu_gprs(drakvuf_t drakvuf, unsigned int vcpu, registers_t* regs)
{
    vcpu_guest_context_any_t ctx;

    if ( !xen_get_vcpu_ctx(drakvuf->xen, drakvuf->domID, vcpu, &ctx) )
        return false;

    // HVM guests are always treated as x64 by Xen
    ctx.x64.user_regs.rip = regs->x86.rip;
    ctx.x64.user_regs.rax = regs->x86.rax;
    ctx.x64.user_regs.rbx = regs->x86.rbx;
    ctx.x64.user_regs.rcx = regs->x86.rcx;
    ctx.x64.user_regs.rdx = regs->x86.rdx;
    ctx.x64.user_regs.rbp = regs->x86.rbp;
    ctx.x64.user_regs.rsp = regs->x86.rsp;
    ctx.x64.user_regs.rsi = regs->x86.rsi;
    ctx.x64.user_regs.rdi = regs->x86.rdi;
    ctx.x64.user_regs.r8 = regs->x86.r8;
    ctx.x64.user_regs.r9 = regs->x86.r9;
    ctx.x64.user_regs.r10 = regs->x86.r10;
    ctx.x64.user_regs.r11 = regs->x86.r11;
    ctx.x64.user_regs.r12 = regs->x86.r12;
    ctx.x64.user_regs.r13 = regs->x86.r13;
    ctx.x64.user_regs.r14 = regs->x86.r14;
    ctx.x64.user_regs.r15 = regs->x86.r15;

    return xen_set_vcpu_ctx(drakvuf->xen, drakvuf->domID, vcpu, &ctx);
}

// One could not restore all registers at once like this:
//   memcpy(info->regs, &injector->saved_regs, sizeof(x86_registers_t)),
// because thus kernel structures could be affected.
// For example on Windows 7 x64 GS BASE stores pointer to KPCR. If save
// GS BASE on vCPU0 and start injections Windows scheduler could switch
// thread to other vCPU1. After restoring all registers vCPU1's GS BASE
// would point to KPCR of vCPU0.
void drakvuf_copy_gpr_registers(x86_registers_t* dst, const x86_registers_t* src)
{
    dst->rax = src->rax;
    dst->rcx = src->rcx;
    dst->rdx = src->rdx;
    dst->rbx = src->rbx;
    dst->rbp = src->rbp;
    dst->rsp = src->rsp;
    dst->rdi = src->rdi;
    dst->rsi = src->rsi;
    dst->r8  = src->r8;
    dst->r9  = src->r9;
    dst->r10 = src->r10;
    dst->r11 = src->r11;
    dst->r12 = src->r12;
    dst->r13 = src->r13;
    dst->r14 = src->r14;
    dst->r15 = src->r15;
    dst->rip = src->rip;
}

void drakvuf_keep_event_registers(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    if (info->vcpu < MAX_DRAKVUF_VCPU && !drakvuf->event_regs_kept[info->vcpu])
    {
        drakvuf->event_regs[info->vcpu] = *info->regs;
        drakvuf->event_regs_kept[info->vcpu] = true;
    }
    drakvuf_release_vmi(drakvuf);
}

/*
 * The callback's change is refused because another callback of the event changed the thread first. The callbacks of
 * an event run in the order of their traps, so the same one would lose at every hit: the first trap that loses is
 * remembered, and after a breakpoint hit it goes to the front of the breakpoint's traps.
 */
static void event_change_refused(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (info->vcpu < MAX_DRAKVUF_VCPU && !drakvuf->refused_trap[info->vcpu])
        drakvuf->refused_trap[info->vcpu] = info->trap;
}

drakvuf_mutate_status_t drakvuf_set_registers(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const x86_registers_t* regs)
{
    drakvuf_mutate_status_t res = DRAKVUF_MUTATE_BUSY;

    drakvuf_lock_and_get_vmi(drakvuf);
    if (info->vcpu < MAX_DRAKVUF_VCPU)
        drakvuf->set_registers_called[info->vcpu] = true;

    if (info->vcpu >= MAX_DRAKVUF_VCPU)
        res = DRAKVUF_MUTATE_FAILED;
    else if (drakvuf_is_foreign_callback(drakvuf, info))
        // The thread belongs to an exclusive injection (the sample's injector): no other changes
        drakvuf_foreign_change_refused(drakvuf, info, "register change");
    else if (drakvuf->vmi_response_set_registers[info->vcpu])
    {
        drakvuf->register_collisions++;
        event_change_refused(drakvuf, info);
        PRINT_DEBUG("[LIBDRAKVUF] [%ld] Registers not changed: another callback of this event changes them\n",
            info->event_uid);
    }
    else
    {
        drakvuf->vmi_response_set_registers[info->vcpu] = true;
        drakvuf_copy_gpr_registers(&drakvuf->regs_modified[info->vcpu], regs);
        // The rest of the callback sees the change (undone for the other callbacks when it returns)
        drakvuf_keep_event_registers(drakvuf, info);
        drakvuf_copy_gpr_registers(info->regs, regs);
        res = DRAKVUF_MUTATE_OK;
    }
    drakvuf_release_vmi(drakvuf);

    return res;
}

drakvuf_mutate_status_t drakvuf_set_registers_now(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const x86_registers_t* regs)
{
    drakvuf_mutate_status_t res = DRAKVUF_MUTATE_BUSY;

    drakvuf_lock_and_get_vmi(drakvuf);
    if (info->vcpu < MAX_DRAKVUF_VCPU)
        drakvuf->set_registers_called[info->vcpu] = true;

    registers_t gprs = { 0 };
    drakvuf_copy_gpr_registers(&gprs.x86, regs);
    if (info->vcpu >= MAX_DRAKVUF_VCPU)
        res = DRAKVUF_MUTATE_FAILED;
    else if (drakvuf_is_foreign_callback(drakvuf, info))
        drakvuf_foreign_change_refused(drakvuf, info, "register change");
    else if (drakvuf->vmi_response_set_registers[info->vcpu])
    {
        drakvuf->register_collisions++;
        event_change_refused(drakvuf, info);
        PRINT_DEBUG("[LIBDRAKVUF] [%ld] Registers not changed: another callback of this event changes them\n",
            info->event_uid);
    }
    else if (!drakvuf_set_vcpu_gprs(drakvuf, info->vcpu, &gprs))
        res = DRAKVUF_MUTATE_FAILED;
    else
    {
        // The rest of the callback sees the change (undone for the other callbacks when it returns)
        drakvuf_keep_event_registers(drakvuf, info);
        drakvuf_copy_gpr_registers(info->regs, regs);
        res = DRAKVUF_MUTATE_OK;
    }
    drakvuf_release_vmi(drakvuf);

    return res;
}

bool drakvuf_registers_busy(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (info->vcpu >= MAX_DRAKVUF_VCPU)
        return true;
    drakvuf_lock_and_get_vmi(drakvuf);
    bool busy = drakvuf_is_foreign_callback(drakvuf, info);
    if (!busy && drakvuf->vmi_response_set_registers[info->vcpu])
    {
        event_change_refused(drakvuf, info);
        busy = true;
    }
    drakvuf_release_vmi(drakvuf);
    return busy;
}

/* A thread's key in the injection table */
static gpointer injection_key(drakvuf_trap_info_t* info)
{
    uint64_t pid = info->proc_data.pid;
    uint64_t tid = info->proc_data.tid;
    return GSIZE_TO_POINTER(pid << 32 | tid);
}

/* the owner of the exclusive injection of this thread, NULL if there is none */
static void* exclusive_owner(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    void* owner = NULL;
    drakvuf_lock_and_get_vmi(drakvuf);
    // No exclusive injection is running: the common case, checked for every breakpoint callback
    if (g_hash_table_size(drakvuf->exclusive_injections))
        owner = g_hash_table_lookup(drakvuf->exclusive_injections, injection_key(info));
    drakvuf_release_vmi(drakvuf);
    return owner;
}

bool drakvuf_is_active_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (info->trap->cb_force)
        return true;

    drakvuf_lock_and_get_vmi(drakvuf);
    void const* const injection_trap = drakvuf_lookup_injection(drakvuf, info);

    bool res = false;
    if (!drakvuf->enable_active_callback_check)
        // Active callback check disabled. Run any callback.
        res = true;
    else if (injection_trap == NULL)
        // No callback found for the "info". Thus no injection. Run any callback.
        res = true;
    else if ( injection_trap == info->trap )
        // Callback is found. Thus this is injection. Run only a callback for
        // the injection.
        res = true;
    else if ( exclusive_owner(drakvuf, info) == info->trap->data )
        // Another trap of the exclusive injection that owns the thread.
        res = true;
    drakvuf_release_vmi(drakvuf);

    return res;
}

void* drakvuf_lookup_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    gpointer value = g_hash_table_lookup(drakvuf->injections_in_progress, injection_key(info));
    drakvuf_release_vmi(drakvuf);
    return value;
}

/*
 * Somebody else asks for the thread of a chain whose owner set up no call for DRAKVUF_CHAIN_TTL_SEC: the chain is
 * taken for abandoned (its plugin left it without drakvuf_chain_end, or the thread is gone and another one got its
 * id) and dropped.
 */
static bool stack_call_chain_expired(drakvuf_t drakvuf, drakvuf_trap_info_t* info, struct stack_call_chain* chain)
{
    if (g_get_monotonic_time() - chain->last_call < DRAKVUF_CHAIN_TTL_SEC * G_USEC_PER_SEC)
        return false;
    drakvuf->chains_expired++;
    PRINT_DEBUG("[LIBDRAKVUF] the chain of calls in thread %d:%u was not ended within %d s of its last call:"
        " dropped\n", info->proc_data.pid, info->proc_data.tid, DRAKVUF_CHAIN_TTL_SEC);
    g_hash_table_remove(drakvuf->stack_call_chains, injection_key(info));
    return true;
}

bool drakvuf_stack_call_refused(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner)
{
    bool refused = true;
    drakvuf_lock_and_get_vmi(drakvuf);
    struct stack_call_chain* chain = g_hash_table_lookup(drakvuf->stack_call_chains, injection_key(info));
    if (owner)
        refused = chain && chain->owner != owner && !stack_call_chain_expired(drakvuf, info, chain);
    drakvuf_release_vmi(drakvuf);
    return refused;
}

void drakvuf_stack_call_set_up(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    struct stack_call_chain* chain = g_hash_table_lookup(drakvuf->stack_call_chains, injection_key(info));
    if (!chain)
    {
        chain = g_malloc0(sizeof(struct stack_call_chain));
        g_hash_table_insert(drakvuf->stack_call_chains, injection_key(info), chain);
    }
    chain->owner = owner;
    chain->last_call = g_get_monotonic_time();
    drakvuf_release_vmi(drakvuf);
}

static gboolean chain_of_owner(gpointer key, gpointer value, gpointer owner)
{
    UNUSED(key);
    return ((struct stack_call_chain*)value)->owner == owner;
}

void drakvuf_chain_end(drakvuf_t drakvuf, void* owner)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    g_hash_table_foreach_remove(drakvuf->stack_call_chains, chain_of_owner, owner);
    drakvuf_release_vmi(drakvuf);
}

void drakvuf_insert_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    g_assert(g_hash_table_insert(drakvuf->injections_in_progress, injection_key(info), info->trap));
    drakvuf_release_vmi(drakvuf);
}

/* A callback of the current event already changed the thread: its registers (applied when the event returns) or a
 * page fault. The injection that comes too late for the thread is refused like any other change. */
static bool event_change_pending(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if (info->vcpu >= MAX_DRAKVUF_VCPU ||
        (!drakvuf->vmi_response_set_registers[info->vcpu] && !drakvuf->page_fault_pending[info->vcpu]))
        return false;
    event_change_refused(drakvuf, info);
    return true;
}

/*
 * A plugin runs a chain of calls in the thread that it set up with inject_setup_stack (they are not in the injection
 * table): the exclusive injection waits until the chain ends
 */
static bool stack_call_chain_open(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    struct stack_call_chain* chain = g_hash_table_lookup(drakvuf->stack_call_chains, injection_key(info));
    if (!chain || stack_call_chain_expired(drakvuf, info, chain))
        return false;
    drakvuf->chain_waits++;
    return true;
}

/*
 * The thread belongs to an injection (the sample's injector) until drakvuf_remove_exclusive_injection. owner is the
 * data of the injection's traps: any of its traps is the owner, also one created later. It takes the thread only
 * when no other injection is in progress there and no other callback of this event changed it (false: try again
 * later, e.g. on the next hit).
 */
bool drakvuf_insert_exclusive_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner)
{
    bool res = false;
    drakvuf_lock_and_get_vmi(drakvuf);
    gpointer current = g_hash_table_lookup(drakvuf->exclusive_injections, injection_key(info));
    if (current == owner)
        res = true;
    else if (!current && !g_hash_table_lookup(drakvuf->injections_in_progress, injection_key(info)) &&
        !event_change_pending(drakvuf, info) && !stack_call_chain_open(drakvuf, info))
    {
        g_hash_table_insert(drakvuf->injections_in_progress, injection_key(info), info->trap);
        g_hash_table_insert(drakvuf->exclusive_injections, injection_key(info), owner);
        res = true;
    }
    drakvuf_release_vmi(drakvuf);
    return res;
}

void drakvuf_remove_exclusive_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info, void* owner)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    if (g_hash_table_lookup(drakvuf->exclusive_injections, injection_key(info)) == owner)
    {
        g_hash_table_remove(drakvuf->exclusive_injections, injection_key(info));
        g_hash_table_remove(drakvuf->injections_in_progress, injection_key(info));
    }
    drakvuf_release_vmi(drakvuf);
}

void drakvuf_remove_injection(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    drakvuf_lock_and_get_vmi(drakvuf);

    // Only the owner removes the entry, and not the one of an exclusive injection: that one goes together with its
    // entry in exclusive_injections (drakvuf_remove_exclusive_injection)
    if (drakvuf_lookup_injection(drakvuf, info) == info->trap &&
        !g_hash_table_lookup(drakvuf->exclusive_injections, injection_key(info)))
    {
        if (!g_hash_table_remove(drakvuf->injections_in_progress, injection_key(info)))
            PRINT_DEBUG("drakvuf_remove_injection: failed to remove from hash table\n");
    }

    drakvuf_release_vmi(drakvuf);
}

void drakvuf_foreign_change_refused(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* what)
{
    drakvuf->refused_changes++;
    PRINT_DEBUG("[LIBDRAKVUF] trap %s: %s refused, the thread (PID %d, TID %u) belongs to an injection\n",
        info->trap->name ?: "?", what, info->proc_data.pid, info->proc_data.tid);
}

bool drakvuf_is_foreign_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    void* owner = exclusive_owner(drakvuf, info);
    return owner && info->trap->data != owner;
}

drakvuf_mutate_status_t drakvuf_request_page_fault(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t va,
    uint32_t error_code)
{
    drakvuf_mutate_status_t res;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if (drakvuf_is_foreign_callback(drakvuf, info))
    {
        drakvuf_foreign_change_refused(drakvuf, info, "page fault");
        res = DRAKVUF_MUTATE_BUSY;
    }
    else if (info->vcpu >= MAX_DRAKVUF_VCPU)
        res = DRAKVUF_MUTATE_FAILED;
    else if (drakvuf->page_fault_pending[info->vcpu])
    {
        // Xen holds one pending event per vCPU: another callback of this event asked first
        event_change_refused(drakvuf, info);
        PRINT_DEBUG("[LIBDRAKVUF] trap %s: a page fault is already pending on vCPU %u in this event\n",
            info->trap->name ?: "?", info->vcpu);
        res = DRAKVUF_MUTATE_BUSY;
    }
    else if (VMI_SUCCESS == vmi_request_page_fault(vmi, info->vcpu, va, error_code))
    {
        drakvuf->page_fault_pending[info->vcpu] = true;
        res = DRAKVUF_MUTATE_OK;
    }
    else
        res = DRAKVUF_MUTATE_FAILED;
    drakvuf_release_vmi(drakvuf);
    return res;
}

/*
 * A plugin wrote without its callback's info inside a callback: the write cannot be checked, so it is refused. It is
 * a bug of the plugin: a debug build also ends the loop (an orderly exit; the guest goes on).
 */
static bool write_without_info(drakvuf_t drakvuf, const char* what)
{
    if (!drakvuf->in_callback)
        return false;
    fprintf(stderr, "[LIBDRAKVUF] ERROR: %s called inside a trap callback without the callback's info, refused:"
        " plugins must pass it, so that libdrakvuf can check who owns the thread\n", what);
#ifdef DRAKVUF_DEBUG
    drakvuf_interrupt(drakvuf, SIGDRAKVUFERROR);
#endif
    return true;
}

drakvuf_mutate_status_t drakvuf_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const access_context_t* ctx,
    size_t count, const void* buf)
{
    drakvuf_mutate_status_t res;
    // One lock for the owner check and the write: the owner cannot change in between
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if (!info && write_without_info(drakvuf, "drakvuf_write"))
        res = DRAKVUF_MUTATE_FAILED;
    else if (info && drakvuf_is_foreign_callback(drakvuf, info))
    {
        drakvuf_foreign_change_refused(drakvuf, info, "memory write");
        res = DRAKVUF_MUTATE_BUSY;
    }
    else if (VMI_SUCCESS == vmi_write(vmi, ctx, count, (void*)buf, NULL))
        res = DRAKVUF_MUTATE_OK;
    else
        res = DRAKVUF_MUTATE_FAILED;
    drakvuf_release_vmi(drakvuf);
    return res;
}

drakvuf_mutate_status_t drakvuf_set_vcpu_reg(drakvuf_t drakvuf, drakvuf_trap_info_t* info, reg_t reg, uint64_t value)
{
    drakvuf_mutate_status_t res;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if (drakvuf_is_foreign_callback(drakvuf, info))
    {
        drakvuf_foreign_change_refused(drakvuf, info, "vCPU register write");
        res = DRAKVUF_MUTATE_BUSY;
    }
    else if (VMI_SUCCESS == vmi_set_vcpureg(vmi, value, reg, info->vcpu))
        res = DRAKVUF_MUTATE_OK;
    else
        res = DRAKVUF_MUTATE_FAILED;
    drakvuf_release_vmi(drakvuf);
    return res;
}

bool drakvuf_first_deprecated_inject(drakvuf_t drakvuf)
{
    drakvuf_lock_and_get_vmi(drakvuf);
    bool first = !drakvuf->deprecated_inject_warned;
    drakvuf->deprecated_inject_warned = true;
    drakvuf_release_vmi(drakvuf);
    return first;
}

status_t drakvuf_mmap_guest_ro(drakvuf_t drakvuf, const access_context_t* ctx, size_t num_pages, void** access_ptrs)
{
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    status_t rc = vmi_mmap_guest(vmi, ctx, num_pages, PROT_READ, access_ptrs);
    drakvuf_release_vmi(drakvuf);
    return rc;
}

static bool is_valid_vcpu(drakvuf_t drakvuf, unsigned int vcpu)
{
    // VMs with more than MAX_DRAKVUF_VCPU vCPUs are not
    // supported for usage with IPT, this limit is DRAKVUF specific
    return vcpu < MAX_DRAKVUF_VCPU && drakvuf->vcpus > vcpu;
}

bool drakvuf_enable_ipt(drakvuf_t drakvuf, unsigned int vcpu, uint8_t** buf, uint64_t* size, uint64_t flags)
{
    if ( !is_valid_vcpu(drakvuf, vcpu) )
        return false;

    uint64_t rtit_flags = 0;
    rtit_flags |= (flags & DRAKVUF_IPT_BRANCH_EN) ? RTIT_CTL_BRANCH_EN : 0;
    rtit_flags |= (flags & DRAKVUF_IPT_TRACE_OS) ? RTIT_CTL_OS : 0;
    rtit_flags |= (flags & DRAKVUF_IPT_TRACE_USR) ? RTIT_CTL_USR : 0;
    rtit_flags |= (flags & DRAKVUF_IPT_DIS_RETC) ? RTIT_CTL_DIS_RETC : 0;
    xen_set_ipt_option(drakvuf->xen, drakvuf->domID, vcpu, MSR_RTIT_CTL, rtit_flags);

    if ( !xen_enable_ipt(drakvuf->xen, drakvuf->domID, vcpu, &drakvuf->ipt_state[vcpu]) )
        return false;

    *buf = drakvuf->ipt_state[vcpu].buf;
    *size = drakvuf->ipt_state[vcpu].size;

    return true;
}

bool drakvuf_get_ipt_offset(drakvuf_t drakvuf, unsigned int vcpu, uint64_t* offset, uint64_t* last_offset)
{
    if ( !is_valid_vcpu(drakvuf, vcpu) )
        return false;

    if ( !xen_get_ipt_offset(drakvuf->xen, drakvuf->domID, vcpu, &drakvuf->ipt_state[vcpu]) )
        return false;

    *offset = drakvuf->ipt_state[vcpu].offset;
    *last_offset = drakvuf->ipt_state[vcpu].last_offset;

    return true;
}

bool drakvuf_disable_ipt(drakvuf_t drakvuf, unsigned int vcpu)
{
    if ( !is_valid_vcpu(drakvuf, vcpu) )
        return false;

    return xen_disable_ipt(drakvuf->xen, drakvuf->domID, vcpu, &drakvuf->ipt_state[vcpu]);
}

void drakvuf_intercept_process_add(drakvuf_t drakvuf, char* process_name, vmi_pid_t pid, context_match_t strict)
{
    intercept_process_t* process = (intercept_process_t*) g_try_malloc0(sizeof(intercept_process_t));
    if (!process)
        return;

    if (process_name != NULL)
        process->name = g_strdup(process_name);

    process->pid = pid;
    process->strict = strict;
    drakvuf->context_switch_intercept_processes = g_slist_prepend(drakvuf->context_switch_intercept_processes, process);
}

bool drakvuf_is_ignored_process(drakvuf_t drakvuf, vmi_pid_t pid)
{
    if ( drakvuf->context_filter_only && !g_hash_table_contains(drakvuf->context_followed, GINT_TO_POINTER(pid)) )
        return true;

    return g_slist_find(drakvuf->ignored_processes, GUINT_TO_POINTER(pid)) != NULL;
}

/*
 * With the list of processes used as a filter, a process is followed when the list selects
 * it, by name (its path or the last part of it) or by PID, or when its parent is followed:
 * what a traced program starts is traced too. Returns whether the process is followed.
 */
bool drakvuf_context_filter_update(drakvuf_t drakvuf, const proc_data_priv_t* proc_data)
{
    if ( !drakvuf->context_filter_only || proc_data->pid <= 0 )
        return false;

    // The PID alone may be that of a followed process that has ended, and the parent may have ended before
    uint64_t id = 0;
    uint64_t parent_id = 0;
    if ( !macos_get_process_unique_ids(drakvuf, proc_data->base_addr, &id, &parent_id) )
        return g_hash_table_contains(drakvuf->context_followed, GINT_TO_POINTER(proc_data->pid));

    if ( id && g_hash_table_lookup(drakvuf->context_followed, GINT_TO_POINTER(proc_data->pid)) == GSIZE_TO_POINTER(id) )
        return true;

    bool followed = g_hash_table_contains(drakvuf->context_followed_ids, GSIZE_TO_POINTER(parent_id));
    const char* name = proc_data->name ? proc_data->name : "";
    const char* base = strrchr(name, '/');
    base = base ? base + 1 : name;

    for (GSList* loop = drakvuf->context_switch_intercept_processes; loop && !followed; loop = loop->next)
    {
        intercept_process_t* process = (intercept_process_t*)loop->data;
        bool same_name = process->name && (!strcmp(process->name, name) || !strcmp(process->name, base));
        bool same_pid = process->pid == proc_data->pid;

        switch (process->strict)
        {
            case MATCH_NAME:
                followed = same_name;
                break;
            case MATCH_PID:
                followed = same_pid;
                break;
            case MATCH_PID_NAME:
                followed = same_name && same_pid;
                break;
        }
    }

    if ( !followed )
    {
        g_hash_table_remove(drakvuf->context_followed, GINT_TO_POINTER(proc_data->pid));
        return false;
    }

    // Past the bound a process is still followed, and no longer what it starts
    g_hash_table_insert(drakvuf->context_followed, GINT_TO_POINTER(proc_data->pid), GSIZE_TO_POINTER(id));
    if ( g_hash_table_size(drakvuf->context_followed_ids) < MAX_FOLLOWED_PROCESSES )
        g_hash_table_add(drakvuf->context_followed_ids, GSIZE_TO_POINTER(id));

    return followed;
}
