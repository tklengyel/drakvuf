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

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <inttypes.h>
#include <glib.h>
#include <err.h>
#include <errno.h>

#include <libvmi/libvmi.h>
#include <libvmi/peparse.h>
#include <libvmi/slat.h>

#include "../xen_helper/xen_helper.h"

#include <xenctrl.h>
#include "private.h"
#include "libdrakvuf.h"
#include "vmi.h"
#include "macos.h"

static uint8_t bp = TRAP;

static inline void flush_vmi(drakvuf_t drakvuf)
{
    drakvuf->flush_counter++;

    if ( !(drakvuf->flush_counter % VMI_FLUSH_RATE) )
    {
        vmi_v2pcache_flush(drakvuf->vmi, ~0ull);
        vmi_pidcache_flush(drakvuf->vmi);
        vmi_rvacache_flush(drakvuf->vmi);
        vmi_symcache_flush(drakvuf->vmi);
        drakvuf->flush_counter = 0;
    }
}

static void free_proc_data_priv_2(proc_data_priv_t* proc_data, proc_data_priv_t* attached_proc_data)
{
    if (proc_data)
        g_free((gpointer)proc_data->name);
    if (attached_proc_data)
        g_free((gpointer)attached_proc_data->name);
}

static void copy_proc_data_from_priv(proc_data_t* proc_data, proc_data_priv_t* proc_data_priv)
{
    proc_data->base_addr = proc_data_priv->base_addr;
    proc_data->name      = proc_data_priv->name;
    proc_data->pid       = proc_data_priv->pid;
    proc_data->ppid      = proc_data_priv->ppid;
    proc_data->userid    = proc_data_priv->userid;
    proc_data->tid       = proc_data_priv->tid;
    proc_data->bitness   = proc_data_priv->bitness;
}

/*
 * This function gets called from the singlestep event
 * after an int3 or a read event happens.
 */
static event_response_t vmi_reset_trap(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    uint16_t view = drakvuf->altp2m_idx;

    if (drakvuf->enable_cr3_based_interception && !drakvuf->vcpu_monitor[event->vcpu_id])
        view = drakvuf->altp2m_idrx;

    PRINT_DEBUG("reset trap on vCPU %u, switching altp2m %u->%u\n", event->vcpu_id, event->slat_id, view);
    event->slat_id = view;

    return VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP | // Turn off singlestep
        VMI_EVENT_RESPONSE_SLAT_ID;
}

/*
 * Loop through the table, call the free_routine (if any)
 * any free the wrapper.
 */
static inline
void process_free_requests(drakvuf_t drakvuf)
{
    GHashTableIter i;
    addr_t* key = NULL;
    struct free_trap_wrapper* free_wrapper = NULL;

    ghashtable_foreach(drakvuf->remove_traps, i, key, free_wrapper)
    {
        remove_trap(drakvuf, free_wrapper->trap);
        if (free_wrapper->free_routine)
            free_wrapper->free_routine(free_wrapper->trap);
        g_slice_free(struct free_trap_wrapper, free_wrapper);
    }

    g_hash_table_destroy(drakvuf->remove_traps);
    drakvuf->remove_traps = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, NULL);
}

/* Remember the bytes a breakpoint is placed on: the instruction at pa is in there (up to the end of the page) */
static bool read_breakpoint_insn(vmi_instance_t vmi, addr_t pa, struct breakpoint* breakpoint)
{
    breakpoint->insn_len = MIN(BREAKPOINT_INSN_BYTES, VMI_PS_4KB - (pa & VMI_BIT_MASK(0, 11)));

    return VMI_SUCCESS == vmi_read_pa(vmi, pa, breakpoint->insn_len, breakpoint->insn, NULL);
}

/*
 * Re-arm a breakpoint in the refreshed shadow copy of its page. page is the guest's page as it is now.
 */
static bool reapply_breakpoint(vmi_instance_t vmi, struct memcb_pass* pass, addr_t pa, struct wrapper* s, const uint8_t* page)
{
    drakvuf_t drakvuf = pass->drakvuf;
    const uint8_t* insn = page + (pa & VMI_BIT_MASK(0, 11));
    uint8_t test = insn[0];

    /*
     * The breakpoint was placed on the first byte of an instruction. Once the guest has written other bytes
     * there, the address may be anywhere inside whatever is there now (code generated or decrypted at run time
     * reuses its pages), and the breakpoint byte would corrupt it: the guest would run an instruction with that
     * byte as part of its operands. The trap itself stays, monitored through the execute permission below.
     */
    bool rewritten = memcmp(insn, s->breakpoint.insn, s->breakpoint.insn_len) != 0;

    s->breakpoint.doubletrap = (test == bp);

    if ( s->breakpoint.doubletrap && !rewritten )
    {
        PRINT_DEBUG("Double-trap at 0x%lx\n", pa);
        return 1;
    }

    /* Already monitored through the execute permission: there is no breakpoint byte to write */
    if ( s->breakpoint.guard.memaccess.access & VMI_MEMACCESS_X )
        return 1;

    /*
     * If a write was observed near or at a breakpoint, or the instruction under it changed, we automatically
     * fall back to memory access permission based monitoring.
     */
    if ( rewritten || (pass->pa < pa && pass->pa >= pa-14) )
    {
        PRINT_DEBUG("Write happened near a breakpoint at 0x%lx, switching to mem X-based monitoring\n", pa);
        remove_trap(drakvuf, &s->breakpoint.guard);
        s->breakpoint.guard.memaccess.access |= VMI_MEMACCESS_X;
        if ( !inject_trap_mem(drakvuf, &s->breakpoint.guard, 0) )
            drakvuf->interrupted = -1;
    }
    else if ( VMI_FAILURE == vmi_write_8_pa(vmi, (pass->remapped_gfn->r << 12) + (pa & VMI_BIT_MASK(0, 11)), &bp) )
    {
        fprintf(stderr, "Failed to set breakpoint in post_mem_cb!\n");
        drakvuf->interrupted = -1;
        return 0;
    }

    return 1;
}

static bool refresh_shadow_copy(vmi_instance_t vmi, struct memcb_pass* pass)
{
    drakvuf_t drakvuf = pass->drakvuf;

    /*
     * The page may have got its first breakpoint, and so its shadow copy,
     * only after the write was intercepted. That copy was taken after the
     * write and is current; a page without one has nothing to refresh.
     */
    pass->remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns, GSIZE_TO_POINTER(pass->gfn));
    if (!pass->remapped_gfn)
        return 1;

    PRINT_DEBUG("Re-copying remapped gfn\n");

    if (!drakvuf_pause(drakvuf))
        return 0;

    uint8_t backup[VMI_PS_4KB];

    if ( VMI_FAILURE == vmi_read_pa(vmi, pass->remapped_gfn->o<<12, VMI_PS_4KB, &backup, NULL) )
    {
        fprintf(stderr, "Critical error in re-copying remapped gfn\n");
        drakvuf->interrupted = -1;
        return 0;
    }

    if ( VMI_FAILURE == vmi_write_pa(vmi, pass->remapped_gfn->r<<12, VMI_PS_4KB, &backup, NULL) )
    {
        fprintf(stderr, "Critical error in re-copying remapped gfn\n");
        drakvuf->interrupted = -1;
        return 0;
    }

    /*
     * pass->traps was looked up when the write was intercepted. Callbacks and
     * process_free_requests() may have removed breakpoints on this page since,
     * which frees nodes of that list, so walk the current list instead.
     */
    GSList* loop = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(pass->gfn));
    while (loop)
    {
        addr_t pa = GPOINTER_TO_SIZE(loop->data);
        struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, loop->data);

        if ( s && !reapply_breakpoint(vmi, pass, pa, s, backup) )
            return 0;

        loop = loop->next;
    }

    if (!drakvuf_resume(drakvuf))
        return 0;

    return 1;
}

/*
 * xnu does not write a thread pointer that the vCPU has already, so the switch to a thread with the same one is not
 * seen. Those of the threads that are followed are kept: a thread of another program may have one of them.
 */
static bool context_remember_thread(drakvuf_t drakvuf, const x86_registers_t* regs)
{
    if ( g_hash_table_size(drakvuf->context_threads) < MAX_FOLLOWED_PROCESSES )
        g_hash_table_add(drakvuf->context_threads, GSIZE_TO_POINTER(macos_get_thread_pointer(regs)));
    return true;
}

static bool context_next_switch_is_seen(drakvuf_t drakvuf, const x86_registers_t* regs)
{
    return macos_next_switch_is_seen(regs) &&
        !g_hash_table_contains(drakvuf->context_threads, GSIZE_TO_POINTER(macos_get_thread_pointer(regs)));
}

static void fill_event_proc_data(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info,
    proc_data_priv_t* proc_data, proc_data_priv_t* attached_proc_data);

static bool memaccess_has_post_cb(struct wrapper* s, vmi_mem_access_t access)
{
    for (GSList* loop = s->traps; loop; loop = loop->next)
    {
        drakvuf_trap_t* trap = (drakvuf_trap_t*)loop->data;
        if (trap->cb && trap->memaccess.type == POST && (trap->memaccess.access & access))
            return true;
    }

    return false;
}

/* The longest write of one instruction that is not repeated (a 512-bit store) */
#define MAX_WRITE_BYTES 64

/*
 * A write that starts in the last bytes of a page can continue into the next page. The single step that performs
 * it runs in a view without the write guards, so the guard of that page does not see it and its shadow copy would
 * keep the old bytes. Returns the gfn of the next page if it has a shadow copy with breakpoints, else 0.
 */
static uint64_t write_continues_into(drakvuf_t drakvuf, vmi_event_t* event, addr_t pa)
{
    if ( !(event->mem_event.out_access & VMI_MEMACCESS_W) || !event->mem_event.gla_valid ||
        (pa & VMI_BIT_MASK(0, 11)) + MAX_WRITE_BYTES <= VMI_PS_4KB )
        return 0;

    addr_t next_va = (event->mem_event.gla & ~VMI_BIT_MASK(0, 11)) + VMI_PS_4KB;
    addr_t next_pa = 0;
    if ( VMI_FAILURE == vmi_pagetable_lookup(drakvuf->vmi, event->x86_regs->cr3, next_va, &next_pa) )
        return 0;

    uint64_t next_gfn = next_pa >> 12;
    if ( !g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(next_gfn)) )
        return 0;

    return next_gfn;
}

/* Refresh the shadow copy of the page a write continued into (write_continues_into) */
static bool refresh_next_shadow_copy(vmi_instance_t vmi, struct memcb_pass* pass)
{
    if ( !pass->next_gfn )
        return 1;

    /*
     * How far the write went is not known, so no breakpoint counts as written near (pa is past all of them):
     * reapply_breakpoint finds the ones whose instruction changed.
     */
    struct memcb_pass next =
    {
        .drakvuf = pass->drakvuf,
        .gfn = pass->next_gfn,
        .pa = ((pass->next_gfn + 1) << 12) - 1,
    };

    return refresh_shadow_copy(vmi, &next);
}

/* Refresh the shadow copies of the pages a write went to, after the write was done */
static bool refresh_written_shadow_copies(drakvuf_t drakvuf, struct memcb_pass* pass)
{
    /*
     * We need to copy the newly written page to the remapped gfn
     * and reapply all traps. pass->traps is set only for a write to a page
     * that had breakpoints when the write was intercepted. Use it as that
     * flag only: the list itself may have been freed since.
     */
    if ( pass->traps &&
        g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(pass->gfn)) &&
        !refresh_shadow_copy(drakvuf->vmi, pass) )
        return 0;

    return refresh_next_shadow_copy(drakvuf->vmi, pass);
}

#ifdef DRAKVUF_LEGACY_PLUGIN_API
/*
 * Legacy plugin API (the legacy-plugin-api build option): the callback changed info->regs itself and answered with
 * VMI_EVENT_RESPONSE_SET_REGISTERS (a cpuid callback: with any answer, the registers of a cpuid event were always
 * set). The change is asked for as with drakvuf_set_registers, so it is refused in the same cases; the plugin cannot
 * see a refusal, so each one is reported.
 */
static void legacy_set_registers(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info, const x86_registers_t* before)
{
    x86_registers_t asked = *trap_info->regs;
    *trap_info->regs = *before;

    if (!drakvuf->legacy_regs_warned)
    {
        drakvuf->legacy_regs_warned = true;
        fprintf(stderr, "[LIBDRAKVUF] WARNING: trap '%s' changes registers through info->regs (legacy plugin API): it"
            " may collide with other plugins and with the injector, port it to drakvuf_set_registers\n",
            trap_info->trap->name ?: "?");
    }
    if (DRAKVUF_MUTATE_OK != drakvuf_set_registers(drakvuf, trap_info, &asked))
        fprintf(stderr, "[LIBDRAKVUF] WARNING: [%ld] legacy register change of trap '%s' refused\n",
            trap_info->event_uid, trap_info->trap->name ?: "?");
}
#endif

/*
 * Call a trap's callback (every trap type). The other callbacks of the event see the registers of the event: a
 * change the callback asked for with drakvuf_set_registers waits for the end of the event (apply_registers), and
 * info->regs, where the callback saw it, get the values back that drakvuf_set_registers kept (nothing is copied for
 * a callback that changes no registers). With the legacy plugin API a callback may change info->regs itself: that is
 * undone, unless legacy_set_registers takes it for a request.
 */
static void call_trap_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info)
{
    unsigned int vcpu = trap_info->vcpu < MAX_DRAKVUF_VCPU ? trap_info->vcpu : 0;
    drakvuf->set_registers_called[vcpu] = false;
    drakvuf->event_regs_kept[vcpu] = false;

#ifdef DRAKVUF_LEGACY_PLUGIN_API
    /*
     * libdrakvuf cannot refuse what a legacy plugin writes with LibVMI, so in a thread the sample's injector owns
     * the callbacks of the other traps are not called at all (as while the plugins started after the injection)
     */
    if (drakvuf_is_foreign_callback(drakvuf, trap_info))
        return;
    x86_registers_t before = *trap_info->regs;
#endif

    event_response_t rsp = trap_info->trap->cb(drakvuf, trap_info);
#ifdef DRAKVUF_LEGACY_PLUGIN_API
    if (((rsp & VMI_EVENT_RESPONSE_SET_REGISTERS) || trap_info->trap->type == CPUID) &&
        !drakvuf->set_registers_called[vcpu] && memcmp(&before, trap_info->regs, sizeof(before)))
    {
        legacy_set_registers(drakvuf, trap_info, &before);
        rsp = 0;
    }
#endif
    if (rsp)
        PRINT_DEBUG("[LIBDRAKVUF] trap '%s' answered with event response flags 0x%x: setting a response directly is"
            " deprecated and ignored (registers change with drakvuf_set_registers)\n",
            trap_info->trap->name ?: "?", (unsigned int)rsp);

#ifdef DRAKVUF_LEGACY_PLUGIN_API
    if (memcmp(&before, trap_info->regs, sizeof(before)))
    {
        if (!drakvuf->set_registers_called[vcpu])
            PRINT_DEBUG("[LIBDRAKVUF] trap '%s' changed info->regs without asking for the change: undone\n",
                trap_info->trap->name ?: "?");
        *trap_info->regs = before;
    }
#else
    if (drakvuf->event_regs_kept[vcpu])
        *trap_info->regs = drakvuf->event_regs[vcpu];
#endif
}

/*
 * The registers drakvuf_set_registers changed in this event: set them when the event returns, with its answer.
 * Xen keeps an answer's registers aside until the vCPU runs again and drops them when the monitor is closed first.
 * So when the loop is about to end (it was interrupted, e.g. by the injector's last step in this event, which
 * restores the registers of the thread it used; drakvuf_loop pauses the domain right after the event) they are set
 * at once through the vCPU's Xen context instead: the general purpose registers and rip, the rest of its state stays.
 */
static event_response_t apply_registers(drakvuf_t drakvuf, unsigned int vcpu, x86_registers_t* regs)
{
    if (vcpu >= MAX_DRAKVUF_VCPU || !drakvuf->vmi_response_set_registers[vcpu])
        return 0;
    drakvuf->vmi_response_set_registers[vcpu] = false;
    drakvuf_copy_gpr_registers(regs, &drakvuf->regs_modified[vcpu]);
    if (drakvuf->interrupted)
    {
        registers_t gprs = { 0 };
        drakvuf_copy_gpr_registers(&gprs.x86, &drakvuf->regs_modified[vcpu]);
        if (drakvuf_set_vcpu_gprs(drakvuf, vcpu, &gprs))
            return 0;
    }
    return VMI_EVENT_RESPONSE_SET_REGISTERS;
}

/* Here we are in singlestep mode already and this is a singlstep cb */
static event_response_t _post_mem_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;
    struct memcb_pass* pass = (struct memcb_pass*)event->data;

    flush_vmi(drakvuf);
    /* A singlestep event: only registered for vCPUs below MAX_DRAKVUF_VCPU (init_vmi) */
    drakvuf->page_fault_pending[event->vcpu_id] = false;

    /*
     * The trap may have been removed since in another callback,
     * in which case we have nothing to do.
     */
    struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->memaccess_lookup_gfn, GSIZE_TO_POINTER(pass->gfn));
    if (!s)
    {
        PRINT_DEBUG("Post mem cb @ 0x%lx has been cleared\n", pass->gfn);
        goto done;
    }

    PRINT_DEBUG("Post mem cb @ 0x%lx vCPU %u altp2m %u\n", pass->pa, event->vcpu_id, event->slat_id);

    /*
     * _pre_mem_cb found no callback for the access and skipped the data of the process. A trap added since may
     * have one: the vCPU has run one instruction, it is still in the same thread.
     */
    if (!pass->has_proc_data && memaccess_has_post_cb(s, pass->access))
    {
        drakvuf_trap_info_t tmp = { .regs = event->x86_regs, .vcpu = event->vcpu_id };
        fill_event_proc_data(drakvuf, &tmp, &pass->proc_data, &pass->attached_proc_data);
        pass->has_proc_data = true;
    }

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? pass->attached_proc_data.pid : pass->proc_data.pid;
    if (!drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        GSList* loop = s->traps;
        while (loop)
        {
            drakvuf_trap_t* trap = (drakvuf_trap_t*)loop->data;

            if (trap->cb && trap->memaccess.type == POST &&
                (trap->memaccess.access & pass->access))
            {
                drakvuf_trap_info_t trap_info =
                {
                    .trap = trap,
                    .trap_pa = pass->pa,
                    .regs = event->x86_regs,
                    .vcpu = event->vcpu_id,
                    .timestamp = g_get_real_time(),
                };
                copy_proc_data_from_priv(&trap_info.proc_data, &pass->proc_data);
                copy_proc_data_from_priv(&trap_info.attached_proc_data, &pass->attached_proc_data);

                call_trap_cb(drakvuf, &trap_info);
            }

            loop = loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    /*
     * We don't need to pause the VM here because mem events
     * are safely cleared by LibVMI.
     */
    process_free_requests(drakvuf);

    if ( !refresh_written_shadow_copies(drakvuf, pass) )
    {
        fprintf(stderr, "Failed to refresh shadow copy\n");
        drakvuf->interrupted = 1;
        goto done;
    }

done:
    free_proc_data_priv_2(&pass->proc_data, &pass->attached_proc_data);
    g_slice_free(struct memcb_pass, pass);

    uint16_t view = drakvuf->altp2m_idx;

    // Switch to RX view if context based views enabled and the VCPU is excuting a process we are NOT interested in
    if (drakvuf->enable_cr3_based_interception && !drakvuf->vcpu_monitor[event->vcpu_id])
        view = drakvuf->altp2m_idrx;

    /* We switch back to the altp2m view no matter what */
    event->slat_id = view;

    drakvuf->step_event[event->vcpu_id]->callback = vmi_reset_trap;
    drakvuf->step_event[event->vcpu_id]->data = drakvuf;
    return rsp |
        VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP | // Turn off singlestep
        VMI_EVENT_RESPONSE_SLAT_ID;
}

static event_response_t post_mem_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    struct memcb_pass* pass = (struct memcb_pass*)event->data;
    drakvuf_t drakvuf = (drakvuf_t)pass->drakvuf;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _post_mem_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

/*
 * Refresh the shadow copy of a remapped page when in idrx view.
 */
static event_response_t post_mem_idrx_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    struct memcb_pass* pass = (struct memcb_pass*)event->data;
    drakvuf_t drakvuf = pass->drakvuf;
    drakvuf_lock_and_get_vmi(drakvuf);

    if ( !refresh_shadow_copy(vmi, pass) || !refresh_next_shadow_copy(vmi, pass) )
    {
        fprintf(stderr, "Failed to refresh shadow copy in IDRX cb\n");
        drakvuf->interrupted = -1;
    }

    drakvuf_release_vmi(drakvuf);

    g_slice_free(struct memcb_pass, pass);

    event->slat_id = drakvuf->altp2m_idrx;

    drakvuf->step_event[event->vcpu_id]->callback = vmi_reset_trap;
    drakvuf->step_event[event->vcpu_id]->data = drakvuf;

    return VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP | // Turn off singlestep
        VMI_EVENT_RESPONSE_SLAT_ID;
}

/* Start the trap info of a new event: no data of the process yet (fill_event_proc_data) */
static void init_event_trap_info(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info,
    proc_data_priv_t* proc_data, proc_data_priv_t* attached_proc_data,
    vmi_event_t* event)
{
    memset(proc_data, 0, sizeof(proc_data_priv_t));
    memset(attached_proc_data, 0, sizeof(proc_data_priv_t));
    memset(trap_info, 0, sizeof(drakvuf_trap_info_t));

    trap_info->regs = event->x86_regs;
    trap_info->vcpu = event->vcpu_id;
    // A new event: the vCPU has no page fault requested yet (drakvuf_request_page_fault)
    if (event->vcpu_id < MAX_DRAKVUF_VCPU)
        drakvuf->page_fault_pending[event->vcpu_id] = false;
}

/*
 * Read the data of the current process, attached process and thread. It takes a few dozen reads of guest memory,
 * so an event no callback takes skips it.
 */
static void fill_event_proc_data(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info,
    proc_data_priv_t* proc_data, proc_data_priv_t* attached_proc_data)
{
    addr_t process_base = 0;
    addr_t attached_proc = 0;
    uint32_t thread_id = 0;
    bool have_thread_id;

    if (drakvuf->osi.get_current_process_and_thread)
    {
        drakvuf_lock_and_get_vmi(drakvuf);
        have_thread_id = drakvuf->osi.get_current_process_and_thread(drakvuf, trap_info, &process_base, &attached_proc, &thread_id);
        drakvuf_release_vmi(drakvuf);
    }
    else
    {
        process_base = drakvuf_get_current_process(drakvuf, trap_info);
        attached_proc = drakvuf_get_current_attached_process(drakvuf, trap_info);
        have_thread_id = drakvuf_get_current_thread_id(drakvuf, trap_info, &thread_id);
    }

    if (!have_thread_id)
    {
#ifdef DRAKVUF_DEBUG
        if ( drakvuf->json_kernel_path )
            PRINT_DEBUG("[TRAP_INFO] Failed to get TID\n");
#endif
        return;
    }

    drakvuf_get_process_data_priv(drakvuf, process_base, proc_data);
    proc_data->tid = thread_id;

    if (attached_proc && attached_proc == process_base)
    {
        // The thread is not attached to another process (the usual case): the same data, each with its own name
        *attached_proc_data = *proc_data;
        attached_proc_data->name = g_strdup(proc_data->name);
    }
    else if (attached_proc)
    {
        drakvuf_get_process_data_priv(drakvuf, attached_proc, attached_proc_data);
        attached_proc_data->tid = thread_id;
    }

    /*
     * On a macOS guest with a list of processes to follow: this event tells which process the
     * vCPU runs, and so which view it goes back to once the event is handled. A kernel thread
     * (PID 0) tells nothing: it runs between two user threads without the switch being seen.
     * The breakpoints also stay when the switch to the next thread may not be seen.
     */
    if ( drakvuf->context_filter_only && proc_data->pid > 0 && trap_info->vcpu < MAX_DRAKVUF_VCPU )
        drakvuf->vcpu_monitor[trap_info->vcpu] = drakvuf_context_filter_update(drakvuf, proc_data) ?
            context_remember_thread(drakvuf, trap_info->regs) : !context_next_switch_is_seen(drakvuf, trap_info->regs);

    trap_info->timestamp = g_get_real_time();
    copy_proc_data_from_priv(&trap_info->proc_data, proc_data);
    copy_proc_data_from_priv(&trap_info->attached_proc_data, attached_proc_data);
}

static void fill_common_event_trap_info(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info,
    proc_data_priv_t* proc_data, proc_data_priv_t* attached_proc_data,
    vmi_event_t* event)
{
    init_event_trap_info(drakvuf, trap_info, proc_data, attached_proc_data, event);
    fill_event_proc_data(drakvuf, trap_info, proc_data, attached_proc_data);
}

static void breakpoint_release_pa_entry(drakvuf_t drakvuf, struct wrapper* container);

/* Are all breakpoints of a gfn (its breakpoint_lookup_gfn list) lazily armed, with no traps left */
static bool gfn_breakpoints_all_lazy(drakvuf_t drakvuf, GSList* pas)
{
    for (GSList* l = pas; l; l = l->next)
    {
        struct wrapper* c = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, l->data);
        if (!c || c->traps || !c->lazy_armed)
            return false;
    }
    return true;
}

/* Tear down the lazily armed breakpoints of a gfn (gfn_breakpoints_all_lazy) */
static void release_lazy_gfn_breakpoints(drakvuf_t drakvuf, GSList* pas)
{
    flush_vmi(drakvuf);
    GSList* copy = g_slist_copy(pas);
    for (GSList* l = copy; l; l = l->next)
    {
        struct wrapper* c = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, l->data);
        if (c)
            breakpoint_release_pa_entry(drakvuf, c);
    }
    g_slist_free(copy);
}

/*
 * Lazy disarm: a read or write of a page whose breakpoints are all lazily armed (no traps) means the
 * page is used as data, or rewritten. Every further access would cost a guard event while no int3 hit
 * comes to disarm them, so disarm them now; the access is then retried without guards.
 */
static bool lazy_disarm_on_guard(drakvuf_t drakvuf, addr_t gfn)
{
    if (!drakvuf->lazy_disarm_hits)
        return false;
    GSList* pas = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(gfn));
    if (!pas || !gfn_breakpoints_all_lazy(drakvuf, pas))
        return false;
    release_lazy_gfn_breakpoints(drakvuf, pas);
    process_free_requests(drakvuf);
    return true;
}

/*
 * Is there a callback to call for this access: a memaccess trap of the page (PRE or POST), or for an execution
 * the traps of a breakpoint at the address (the simulated INT3)
 */
static bool memaccess_has_cb(drakvuf_t drakvuf, struct wrapper* s, vmi_mem_access_t access, addr_t pa)
{
    for (GSList* loop = s->traps; loop; loop = loop->next)
    {
        drakvuf_trap_t* trap = (drakvuf_trap_t*)loop->data;
        if (trap->cb && (trap->memaccess.access & access))
            return true;
    }

    if (access & VMI_MEMACCESS_X)
    {
        struct wrapper* sbp = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, GSIZE_TO_POINTER(pa));
        if (sbp && sbp->traps)
            return true;
    }

    return false;
}

/*
 * Several callbacks of one breakpoint hit want to change the thread and only the first one that asks can. The trap
 * whose callback was refused first in this hit (event_change_refused) moves to the front of the breakpoint's traps:
 * its callback runs first at the next hit, so the callbacks that collide take turns, whatever the order their traps
 * were added in.
 */
static void refused_trap_goes_first(drakvuf_t drakvuf, struct wrapper* s, unsigned int vcpu)
{
    if (vcpu >= MAX_DRAKVUF_VCPU || !drakvuf->refused_trap[vcpu])
        return;

    drakvuf_trap_t* trap = drakvuf->refused_trap[vcpu];
    drakvuf->refused_trap[vcpu] = NULL;
    if (s->traps && s->traps->data != trap && g_slist_find(s->traps, trap))
    {
        s->traps = g_slist_remove(s->traps, trap);
        s->traps = g_slist_prepend(s->traps, trap);
    }
}

/*
 * Call a breakpoint callback (real or simulated INT3). With the active callback check, only the injection's
 * own traps run in a thread an injection owns.
 */
static void call_active_trap_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* trap_info)
{
    if ( drakvuf_is_active_callback(drakvuf, trap_info) )
        call_trap_cb(drakvuf, trap_info);
}

/* This hits on the first access on a page, so not in singlestep yet */
static event_response_t _pre_mem_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;
    addr_t pa = (event->mem_event.gfn<<12) + event->mem_event.offset;

    flush_vmi(drakvuf);

    if (event->mem_event.gfn == drakvuf->sink_page_gfn)
    {
        PRINT_DEBUG("Somebody try to do something to the empty page, let's emulate it\n");
        return VMI_EVENT_RESPONSE_EMULATE_NOWRITE;
    }

    if (event->slat_id == drakvuf->altp2m_idrx)
    {
        PRINT_DEBUG("Pre mem cb with vCPU %u @ 0x%lx in the IDRX view %u: %c%c%c\n",
            event->vcpu_id, pa, event->slat_id,
            (event->mem_event.out_access & VMI_MEMACCESS_R) ? 'r' : '-',
            (event->mem_event.out_access & VMI_MEMACCESS_W) ? 'w' : '-',
            (event->mem_event.out_access & VMI_MEMACCESS_X) ? 'x' : '-'
        );

        struct memcb_pass* pass = (struct memcb_pass*)g_slice_alloc0(sizeof(struct memcb_pass));
        pass->drakvuf = drakvuf;
        pass->gfn = event->mem_event.gfn;
        pass->pa = pa;
        pass->traps = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(pass->gfn));
        pass->remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns, GSIZE_TO_POINTER(pass->gfn));
        pass->next_gfn = write_continues_into(drakvuf, event, pa);

        event->slat_id = 0;

        drakvuf->step_event[event->vcpu_id]->callback = post_mem_idrx_cb;
        drakvuf->step_event[event->vcpu_id]->data = pass;

        return VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP | // Turn on singlestep
            VMI_EVENT_RESPONSE_SLAT_ID;
    }

    struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->memaccess_lookup_gfn,
            GSIZE_TO_POINTER(event->mem_event.gfn));
    if (!s)
    {
        PRINT_DEBUG("Event has been cleared for GFN 0x%lx but we are still in view %u\n",
            event->mem_event.gfn, event->slat_id);
        return 0;
    }

    PRINT_DEBUG("Pre mem cb with vCPU %u @ 0x%lx in view %u: %c%c%c\n",
        event->vcpu_id, pa, event->slat_id,
        (event->mem_event.out_access & VMI_MEMACCESS_R) ? 'r' : '-',
        (event->mem_event.out_access & VMI_MEMACCESS_W) ? 'w' : '-',
        (event->mem_event.out_access & VMI_MEMACCESS_X) ? 'x' : '-'
    );

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    init_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    /*
     * An access only the guard of a breakpoint page takes (it has no callback) is common and needs no data of the
     * process; _post_mem_cb reads it if a callback for the access has appeared by then.
     */
    bool has_cb = memaccess_has_cb(drakvuf, s, event->mem_event.out_access, pa);
    if (has_cb)
        fill_event_proc_data(drakvuf, &trap_info, &proc_data, &attached_proc_data);
    trap_info.trap_pa = pa;

    if (s->traps)
        trap_info.event_uid = ++drakvuf->event_counter;

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (has_cb && !drakvuf_is_ignored_process(drakvuf, pid))
    {
        GSList* loop = s->traps;
        drakvuf->in_callback = 1;
        while (loop)
        {
            drakvuf_trap_t* trap = (drakvuf_trap_t*)loop->data;

            if (trap->cb && trap->memaccess.type == PRE &&
                (trap->memaccess.access & event->mem_event.out_access))
            {
                trap_info.trap = trap;
                call_trap_cb(drakvuf, &trap_info);
            }

            loop = loop->next;
        }

        /* We need to call breakpoint handlers registered for this physical address */
        if (event->mem_event.out_access & VMI_MEMACCESS_X)
        {
            struct wrapper* sbp = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa,
                    GSIZE_TO_POINTER(pa));
            if (sbp)
            {
                PRINT_DEBUG("Simulated INT3 event vCPU %u altp2m:%u CR3: 0x%"PRIx64" PA=0x%"PRIx64" RIP=0x%"PRIx64"\n",
                    event->vcpu_id, event->slat_id, event->x86_regs->cr3, pa, event->x86_regs->rip);

                if (event->vcpu_id < MAX_DRAKVUF_VCPU)
                    drakvuf->refused_trap[event->vcpu_id] = NULL;
                loop = sbp->traps;
                while (loop)
                {
                    trap_info.trap = (drakvuf_trap_t*)loop->data;

                    loop = loop->next;
                    call_active_trap_cb(drakvuf, &trap_info);
                }
                refused_trap_goes_first(drakvuf, sbp, event->vcpu_id);
            }
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    /*
     * We don't need to pause the VM here because mem events
     * are safely cleared by LibVMI.
     */
    process_free_requests(drakvuf);

    // Check if we have traps still active on this page
    s = (struct wrapper*)g_hash_table_lookup(drakvuf->memaccess_lookup_gfn, GSIZE_TO_POINTER(event->mem_event.gfn));
    if (s)
    {
        /*
         * There seems to be another trap still active
         * but it may already have another event queued that will clear it.
         */
        struct memcb_pass* pass = (struct memcb_pass*)g_slice_alloc0(sizeof(struct memcb_pass));
        pass->drakvuf = drakvuf;
        pass->gfn = event->mem_event.gfn;
        pass->pa = pa;
        pass->access = event->mem_event.out_access;
        pass->proc_data = proc_data;
        pass->attached_proc_data = attached_proc_data;
        pass->has_proc_data = has_cb;

        if (!s->memaccess.guard2)
        {
            event->slat_id = 0;

            /*
             * If this is a remapped gfn and the page is getting written, the remapped copy needs to be updated
             */
            if ( event->mem_event.out_access & VMI_MEMACCESS_W )
            {
                pass->traps = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(pass->gfn));
                if ( pass->traps )
                    pass->remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
                            GSIZE_TO_POINTER(pass->gfn));
                pass->next_gfn = write_continues_into(drakvuf, event, pa);
            }
        }
        else
        {
            event->slat_id = drakvuf->altp2m_idr;
            if (event->mem_event.out_access & VMI_MEMACCESS_W)
            {
                g_slice_free(struct memcb_pass, pass);
                free_proc_data_priv_2(&proc_data, &attached_proc_data);
                PRINT_DEBUG("Somebody try to write to the shadow page, let's emulate it instead\n");
                return rsp | VMI_EVENT_RESPONSE_EMULATE_NOWRITE;
            }
        }

        if ( drakvuf->step_event[event->vcpu_id]->callback == post_mem_cb )
        {
            fprintf(stderr, "Error, post_mem_cb wasn't called when expected!\n");
            drakvuf->interrupted = -1;
            g_slice_free(struct memcb_pass, pass);
            free_proc_data_priv_2(&proc_data, &attached_proc_data);
            return 0;
        }

        PRINT_DEBUG("Switching to altp2m view %u on vCPU %u and waiting for post_mem cb\n",
            event->slat_id, event->vcpu_id);

        drakvuf->step_event[event->vcpu_id]->callback = post_mem_cb;
        drakvuf->step_event[event->vcpu_id]->data = pass;
        return rsp |
            VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP | // Turn on singlestep
            VMI_EVENT_RESPONSE_SLAT_ID;
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);
    return rsp;
}

static event_response_t pre_mem_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    /*
     * A lazily armed breakpoint page accessed as data: its guards and remap are gone, let the vCPU retry
     * the access (another memaccess trap on the page, if any, then gets the event as usual)
     */
    event_response_t ret = lazy_disarm_on_guard(drakvuf, event->mem_event.gfn) ? 0 : _pre_mem_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

/*
 * Lazily armed breakpoint hit with no traps: disarm it after enough such hits. Called after
 * process_free_requests(), which may have freed the wrapper of the hit, so look it up again.
 */
static void lazy_disarm_on_empty_hit(drakvuf_t drakvuf, addr_t pa)
{
    if (!drakvuf->lazy_disarm_hits)
        return;
    struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, GSIZE_TO_POINTER(pa));
    if (!s || !s->lazy_armed || s->traps)
        return;
    if (++s->lazy_empty_hits >= drakvuf->lazy_disarm_hits)
        breakpoint_release_pa_entry(drakvuf, s);
}

static event_response_t apply_int3_rf(vmi_event_t* event)
{
    /*
     * If any hardware breakpoint (DR0-DR3) is enabled in DR7, set EFLAGS.RF so
     * re-executing the original instruction in view 0 does not re-trigger a
     * hardware execution breakpoint in an infinite #DB loop. Guarding on DR7
     * avoids forcing VMI_EVENT_RESPONSE_SET_REGISTERS on normal INT3 hits.
     */
    if ( event->x86_regs->dr7 & 0xff )
    {
        event->x86_regs->rflags |= (1ULL << 16);
        return VMI_EVENT_RESPONSE_SET_REGISTERS;
    }
    return 0;
}

static event_response_t _int3_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;
    addr_t pa = (event->interrupt_event.gfn << 12)
        + event->interrupt_event.offset + event->interrupt_event.insn_length - 1;

    flush_vmi(drakvuf);

#ifdef DRAKVUF_DEBUG
    reg_t cr3 = event->x86_regs->cr3;
    PRINT_DEBUG("INT3 event vCPU %u altp2m:%u CR3: 0x%"PRIx64" PA=0x%"PRIx64" RIP=0x%"PRIx64". Insn_length: %u\n",
        event->vcpu_id, event->slat_id, cr3, pa,
        event->interrupt_event.gla, event->interrupt_event.insn_length);
#endif

    struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa,
            GSIZE_TO_POINTER(pa));
    if (!s)
    {
        /*
         * No trap is currently registered for this location
         * but this event may have been triggered by one we just
         * removed.
         */
        uint8_t test = 0;

        if ( VMI_FAILURE == vmi_read_8_pa(drakvuf->vmi, pa, &test) )
        {
            fprintf(stderr, "Critical error in int3 callback, can't read page\n");
            drakvuf->interrupted = -1;
            return 0;
        }

        if (test == bp)
        {
            // There is a breakpoint instruction in memory here
            // so we need to reinject this to the guest.
            PRINT_DEBUG("Reinjecting breakpoint into the guest\n");
            event->interrupt_event.reinject = 1;
        }
        else
        {
            // This was an event for an old breakpoint no longer set
            PRINT_DEBUG("Ignoring old breakpoint event found in the queue\n");
            event->interrupt_event.reinject = 0;
        }
        return 0;
    }

    if ( s->breakpoint.doubletrap )
        event->interrupt_event.reinject = 1;
    else
        event->interrupt_event.reinject = 0;

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    init_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    // A lazily armed breakpoint has no traps: no callback runs, so nobody needs the data of the process
    if (s->traps)
        fill_event_proc_data(drakvuf, &trap_info, &proc_data, &attached_proc_data);
    trap_info.trap_pa = pa;
    /* Used to optimize "single stepping" during injection.
     *
     * If the execution flow changed from the address trapped then there is no
     * need to perform single stepping because the INT3 at the hooked address
     * would not be executed until injection finish.
     */
    bool avoid_singlestep = false;

    if (s->traps)
        trap_info.event_uid = ++drakvuf->event_counter;

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (s->traps && !drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        if (trap_info.vcpu < MAX_DRAKVUF_VCPU)
            drakvuf->refused_trap[trap_info.vcpu] = NULL;
        GSList* lists[2] = {drakvuf->catchall_breakpoint, s->traps};
        // catchall breakpoint will not be fired
        // if there are no "normal" subscribers for this trap
        for (int i = 0; s->traps && i < 2; i++)
        {
            GSList* loop = lists[i];
            while (loop)
            {
                trap_info.trap = (drakvuf_trap_t*)loop->data;
                call_active_trap_cb(drakvuf, &trap_info);
                loop = loop->next;
            }
        }
        refused_trap_goes_first(drakvuf, s, trap_info.vcpu);

        /* Check that RIP has changed (the registers are set when the event returns, see apply_registers below).
         *
         * During injection this is normal to change the RIP to function other than hooked.
         * Though it is possible that just the same function been injected.
         * In this case the single step is essential to be able to run this function.
         */
        if (trap_info.vcpu < MAX_DRAKVUF_VCPU && drakvuf->vmi_response_set_registers[trap_info.vcpu])
            avoid_singlestep = trap_info.regs->rip != drakvuf->regs_modified[trap_info.vcpu].rip;

        // Iterate over traps updating ttl.
        GSList* update_ttl_loop = s->traps;
        time_t cur_time = time(NULL);
        while (update_ttl_loop)
        {
            drakvuf_trap_t* trap = (drakvuf_trap_t*) update_ttl_loop->data;
            if (trap->ttl == UNLIMITED_TTL)
            {
                update_ttl_loop = update_ttl_loop->next;
                continue;
            }

            if (cur_time - trap->last_ttl_rst >= TRAP_TTL_RESET_INTERVAL_SEC)
            {
                trap->last_ttl_rst = cur_time;
                trap->ttl = drakvuf_get_limited_traps_ttl(drakvuf);
            }

            if (--trap->ttl == 0)
            {
                trap->ttl = drakvuf_get_limited_traps_ttl(drakvuf);
                trap->ah_cb(drakvuf, trap);
            }

            update_ttl_loop = update_ttl_loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    lazy_disarm_on_empty_hit(drakvuf, pa);

    // Check if we have traps still active on this breakpoint (reinjected #BP skips view-0 singlestep)
    if ( !avoid_singlestep && !event->interrupt_event.reinject && g_hash_table_lookup(drakvuf->breakpoint_lookup_pa, GSIZE_TO_POINTER(pa)) )
    {
        PRINT_DEBUG("Switching altp2m and to singlestep on vcpu %u\n", event->vcpu_id);
        event->slat_id = 0;
        event->next_slat_id = drakvuf->altp2m_idx;

        /*
         * If any hardware breakpoint (DR0-DR3) is enabled in DR7, the guest's
         * instruction-breakpoint check already passed to reach our 0xCC (either
         * no match, or #DB fired and returned with EFLAGS.RF=1 which 0xCC then
         * cleared). Set EFLAGS.RF so re-executing the original instruction in
         * view 0 does not re-trigger a hardware execution breakpoint in an
         * infinite #DB loop.
         */
        rsp |= apply_int3_rf(event);

        // TODO: once support for Xen versions before 4.14 is dropped remove these lines
        drakvuf->step_event[event->vcpu_id]->callback = vmi_reset_trap;
        drakvuf->step_event[event->vcpu_id]->data = drakvuf;

        return rsp | drakvuf->int3_response_flags;
    }

    return rsp;
}

static event_response_t int3_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _int3_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static bool intercept_name_matches(const char* pattern, const char* name)
{
    return pattern && name && !strcmp(pattern, name);
}

static event_response_t _cr3_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;

    flush_vmi(drakvuf);

#ifdef DRAKVUF_DEBUG
    /* This is very verbose and always on so we only print debug information
     * when there is a subscriber trap */
    if (drakvuf->cr3)
        PRINT_DEBUG("CR3 cb on vCPU %u: 0x%" PRIx64 "\n", event->vcpu_id, event->reg_event.value);
#endif

    event->x86_regs->cr3 = event->reg_event.value;

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (!drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        GSList* loop = drakvuf->cr3;
        while (loop)
        {
            trap_info.trap = (drakvuf_trap_t*)loop->data;

            call_trap_cb(drakvuf, &trap_info);
            loop = loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    if (is_cr3_intercepted(drakvuf))
    {
        char* process_name = drakvuf_get_current_process_name(drakvuf, &trap_info, false);
        GSList* process = drakvuf->context_switch_intercept_processes;

        drakvuf->vcpu_monitor[event->vcpu_id] = false;
        event->slat_id = drakvuf->altp2m_idrx;
        rsp |= VMI_EVENT_RESPONSE_SLAT_ID;

        while (process != NULL)
        {
            intercept_process_t* process_obj = (intercept_process_t*) process->data;
            bool switch_to_idx = false;
            switch (process_obj->strict)
            {
                case MATCH_NAME:
                    if (intercept_name_matches(process_obj->name, process_name))
                        switch_to_idx = true;
                    break;
                case MATCH_PID:
                    if (process_obj->pid == trap_info.proc_data.pid)
                        switch_to_idx = true;
                    break;
                case MATCH_PID_NAME:
                    if (intercept_name_matches(process_obj->name, process_name) && (process_obj->pid == trap_info.proc_data.pid))
                        switch_to_idx = true;
                    break;
            }

            if (switch_to_idx)
            {
                drakvuf->vcpu_monitor[event->vcpu_id] = true;
                event->slat_id = drakvuf->altp2m_idx;
            }

            process = process->next;
        }

        g_free(process_name);
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    return rsp;
}

static event_response_t cr3_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _cr3_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static event_response_t _cr4_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;

    flush_vmi(drakvuf);
#ifdef DRAKVUF_DEBUG
    if (drakvuf->cr4)
        PRINT_DEBUG("CR4 cb on vCPU %u: 0x%" PRIx64 "\n", event->vcpu_id, event->reg_event.value);
#endif

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    trap_info.reg = &event->reg_event;
    drakvuf->in_callback = 1;
    GSList* loop = drakvuf->cr4;
    while (loop)
    {
        trap_info.trap = (drakvuf_trap_t*)loop->data;
        call_trap_cb(drakvuf, &trap_info);
        loop = loop->next;
    }
    drakvuf->in_callback = 0;
    rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    return rsp;
}

static event_response_t cr4_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _cr4_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static event_response_t _debug_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;

    flush_vmi(drakvuf);

#ifdef DRAKVUF_DEBUG
    addr_t pa = (event->debug_event.gfn << 12) + event->debug_event.offset;
    PRINT_DEBUG("Debug event vCPU %u altp2m:%u CR3: 0x%"PRIx64" PA=0x%"PRIx64" RIP=0x%"PRIx64". Insn_length: %u\n",
        event->vcpu_id, event->slat_id, event->x86_regs->cr3, pa,
        event->debug_event.gla, event->debug_event.insn_length);
#endif

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    trap_info.debug = &event->debug_event;

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (!drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        GSList* loop = drakvuf->debug;
        while (loop)
        {
            trap_info.trap = (drakvuf_trap_t*)loop->data;
            call_trap_cb(drakvuf, &trap_info);
            loop = loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    event->debug_event.reinject = 1;

    return rsp;
}

static event_response_t debug_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _debug_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static event_response_t _msr_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;

    flush_vmi(drakvuf);
#ifdef DRAKVUF_DEBUG
    PRINT_DEBUG("MSR event vCPU %u altp2m:%u MSR=0x%"PRIx32" Value=0x%"PRIx64"\n",
        event->vcpu_id, event->slat_id, event->reg_event.msr, event->reg_event.value);
#endif
    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    trap_info.reg = &event->reg_event;

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (!drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        GSList* loop = drakvuf->msr;
        while (loop)
        {
            trap_info.trap = (drakvuf_trap_t*)loop->data;
            call_trap_cb(drakvuf, &trap_info);
            loop = loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    return rsp;
}

static event_response_t msr_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _msr_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static event_response_t _cpuid_cb(drakvuf_t drakvuf, vmi_event_t* event)
{
    event_response_t rsp = 0;

    flush_vmi(drakvuf);

    PRINT_DEBUG("CPUID event vCPU %u altp2m:%u CR3: 0x%"PRIx64" RIP=0x%"PRIx64". Insn_length: %u\n",
        event->vcpu_id, event->slat_id, event->x86_regs->cr3,
        event->x86_regs->rip, event->cpuid_event.insn_length);

    reg_t rip = event->x86_regs->rip;

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    trap_info.cpuid = &event->cpuid_event;

    vmi_pid_t pid = (drakvuf->os == VMI_OS_WINDOWS) ? attached_proc_data.pid : proc_data.pid;
    if (!drakvuf_is_ignored_process(drakvuf, pid))
    {
        drakvuf->in_callback = 1;
        GSList* loop = drakvuf->cpuid;
        while (loop)
        {
            trap_info.trap = (drakvuf_trap_t*)loop->data;
            call_trap_cb(drakvuf, &trap_info);
            loop = loop->next;
        }
        drakvuf->in_callback = 0;
        rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);
    }

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    if ( event->x86_regs->rip == rip )
        event->x86_regs->rip += event->cpuid_event.insn_length;

    return rsp | VMI_EVENT_RESPONSE_SET_REGISTERS;
}

static event_response_t cpuid_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;
    drakvuf_lock_and_get_vmi(drakvuf);
    event_response_t ret = _cpuid_cb(drakvuf, event);
    drakvuf_release_vmi(drakvuf);
    return ret;
}

static event_response_t io_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    event_response_t rsp = 0;
    drakvuf_t drakvuf = (drakvuf_t)event->data;

    flush_vmi(drakvuf);

    PRINT_DEBUG("I/O event vCPU %u altp2m:%u CR3: 0x%"PRIx64" RIP=0x%"PRIx64". Port: %u\n",
        event->vcpu_id, event->slat_id, event->x86_regs->cr3,
        event->x86_regs->rip, event->io_event.port);

    drakvuf_trap_info_t trap_info;
    proc_data_priv_t proc_data;
    proc_data_priv_t attached_proc_data;
    fill_common_event_trap_info(drakvuf, &trap_info, &proc_data, &attached_proc_data, event);
    trap_info.io = &event->io_event;

    drakvuf->in_callback = 1;
    GSList* loop = drakvuf->io;
    while (loop)
    {
        trap_info.trap = (drakvuf_trap_t*)loop->data;
        call_trap_cb(drakvuf, &trap_info);
        loop = loop->next;
    }
    drakvuf->in_callback = 0;
    rsp |= apply_registers(drakvuf, event->vcpu_id, event->x86_regs);

    free_proc_data_priv_2(&proc_data, &attached_proc_data);

    process_free_requests(drakvuf);

    return rsp;
}

/*
 * The shadow page of a gfn may be free to take back (reclaim_shadow_pages): its last breakpoint was removed, or
 * one was removed or became lazily armed and the rest may be only lazily kept. The record is checked again when
 * it comes out of the queue.
 */
static void queue_shadow_reclaim(drakvuf_t drakvuf, xen_pfn_t gfn)
{
    struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
            GSIZE_TO_POINTER(gfn));
    if ( !remapped_gfn || remapped_gfn->queued )
        return;

    remapped_gfn->queued = true;
    g_queue_push_tail(drakvuf->shadow_reclaim, GSIZE_TO_POINTER(gfn));
}

// Put the original byte back in the guest. A domain that is gone has nothing left to restore,
// only the bookkeeping remains to be dropped
static bool restore_breakpoint_byte(drakvuf_t drakvuf, const struct wrapper* container, const struct remapped_gfn* remapped_gfn)
{
    uint8_t backup;

    if (drakvuf->domain_gone)
        return true;

    if (VMI_FAILURE == vmi_read_8_pa(drakvuf->vmi, container->breakpoint.pa, &backup))
        return false;

    return VMI_SUCCESS == vmi_write_8_pa(drakvuf->vmi,
            (remapped_gfn->r << 12) + (container->breakpoint.pa & VMI_BIT_MASK(0, 11)),
            &backup);
}

/*
 * Drop one PA entry of a breakpoint from its gfn list and, if the breakpoint has no traps left, tear it
 * down (restore the byte, remove guards and remaps). Called when the last trap is removed, or later for
 * a lazily armed breakpoint.
 */
static void breakpoint_release_pa_entry(drakvuf_t drakvuf, struct wrapper* container)
{
    vmi_instance_t vmi = drakvuf->vmi;
    xen_pfn_t current_gfn = container->breakpoint.pa >> 12;

    /* Update list of traps on this gfn */
    GSList* traps_on_gfn = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn));
    traps_on_gfn = g_slist_remove(traps_on_gfn, GSIZE_TO_POINTER(container->breakpoint.pa));
    g_hash_table_remove(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn));

    if ( traps_on_gfn )
    {
        // the list head may change so we force a reinsert
        g_hash_table_insert(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn), traps_on_gfn);
    }

    if (!container->traps)
    {
        struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
                GSIZE_TO_POINTER(current_gfn));
        if ( !remapped_gfn )
        {
            fprintf(stderr, "Critical error in removing int3\n");
            drakvuf->interrupted = -1;
            return;
        }
        if ( !restore_breakpoint_byte(drakvuf, container, remapped_gfn) )
        {
            fprintf(stderr, "Critical error in removing int3\n");
            drakvuf->interrupted = -1;
            return;
        }

        remove_trap(drakvuf, &container->breakpoint.guard);
        remove_trap(drakvuf, &container->breakpoint.guard2);

        /* In the idrx view the only memaccess traps are for guard3 and guard4, so if no breakpoint traps left on the gfn
         * we can just remove the idrx settings directly */
        if ( !traps_on_gfn && !drakvuf->domain_gone )
        {
            if ( VMI_FAILURE == vmi_slat_change_gfn(vmi, drakvuf->altp2m_idrx, container->breakpoint.guard3.memaccess.gfn, ~(addr_t)0))
            {
                fprintf(stderr, "Critical error in removing int3, guard3 wasn't removed\n");
                drakvuf->interrupted = -1;
                return;
            }
            if ( VMI_FAILURE == vmi_slat_change_gfn(vmi, drakvuf->altp2m_idrx, container->breakpoint.guard4.memaccess.gfn, ~(addr_t)0))
            {
                fprintf(stderr, "Critical error in removing int3, guard4 wasn't removed\n");
                drakvuf->interrupted = -1;
                return;
            }
        }

        g_hash_table_remove(drakvuf->breakpoint_lookup_pa, GSIZE_TO_POINTER(container->breakpoint.pa));

        /* The breakpoints left on the gfn may all be lazily armed ones: no trap of theirs goes any more */
        if ( traps_on_gfn )
            queue_shadow_reclaim(drakvuf, current_gfn);
    }
}

/*
 * Disarm the memtrap of the last subscriber on a gfn: undo the altp2m page
 * access restriction and mark the gfn as no longer actively trapped. When the
 * domain is gone or the altp2m update fails the page simply stays trapped; the
 * caller still drops the wrapper either way (see remove_trap()).
 */
static void disarm_memtrap(drakvuf_t drakvuf, struct wrapper* container)
{
    vmi_instance_t vmi = drakvuf->vmi;

    if ( drakvuf->domain_gone || VMI_SUCCESS == vmi_slat_change_gfn(vmi, drakvuf->altp2m_idx, container->memaccess.gfn, ~(addr_t)0))
    {
        PRINT_DEBUG("Removed memtrap for GFN 0x%lx in altp2m view %u\n",
            container->memaccess.gfn, drakvuf->altp2m_idx);

        struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
                GSIZE_TO_POINTER(container->memaccess.gfn));
        if ( remapped_gfn )
        {
            remapped_gfn->active = 0;
            queue_shadow_reclaim(drakvuf, container->memaccess.gfn);
        }
    }
    else
    {
        PRINT_DEBUG("Failed to disarm memtrap for GFN 0x%lx in altp2m view %u\n",
            container->memaccess.gfn, drakvuf->altp2m_idx);
    }
}

void remove_trap(drakvuf_t drakvuf,
    const drakvuf_trap_t* trap)
{
    vmi_instance_t vmi = drakvuf->vmi;

    switch (trap->type)
    {
        case BREAKPOINT:
        {
            struct wrapper* container = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_trap, trap);

            if ( !container )
                return;

            PRINT_DEBUG("Removing breakpoint trap from 0x%lx.\n",
                container->breakpoint.pa);

            g_hash_table_remove(drakvuf->breakpoint_lookup_trap, trap);
            container->traps = g_slist_remove(container->traps, trap);

            /*
             * Lazy disarm: keep the last trap's breakpoint armed (0xCC, remap, guards and its gfn
             * list entry stay). Not for breakpoints guarded through execute access (the X-based
             * fallback), nor when the domain is gone.
             */
            if ( !container->traps && drakvuf->lazy_disarm_hits && !drakvuf->domain_gone &&
                !(container->breakpoint.guard.memaccess.access & VMI_MEMACCESS_X) )
            {
                container->lazy_armed = true;
                container->lazy_empty_hits = 0;
                queue_shadow_reclaim(drakvuf, container->breakpoint.pa >> 12);
                break;
            }

            breakpoint_release_pa_entry(drakvuf, container);

            break;
        }
        case MEMACCESS:
        {
            status_t ret;
            struct wrapper* container = (struct wrapper*)g_hash_table_lookup(drakvuf->memaccess_lookup_trap, trap);
            if ( !container )
                return;

            g_hash_table_remove(drakvuf->memaccess_lookup_trap, trap);
            container->traps = g_slist_remove(container->traps, trap);

            if (!container->traps)
            {
                disarm_memtrap(drakvuf, container);

                /*
                 * Drop the wrapper whichever way the disarm went: keeping it registered with an
                 * empty trap list orphans it (the trap lookup no longer finds it, and a later trap
                 * on the same gfn would dereference its empty list). Removing the gfn entry frees
                 * the wrapper through the table's value destructor. When the disarm failed the page
                 * stays trapped in the altp2m view; such events are ignored by the pre-mem callback
                 * since no wrapper is registered for them anymore.
                 */
                g_hash_table_remove(drakvuf->memaccess_lookup_gfn, GSIZE_TO_POINTER(container->memaccess.gfn));

                return;
            }

            /*
             * If more subscriber are present make sure we only set the required access settings.
             */
            GSList* loop = container->traps;
            vmi_mem_access_t update_access = 0;

            while (loop)
            {
                drakvuf_trap_t* _trap = (drakvuf_trap_t*)loop->data;
                update_access |= _trap->memaccess.access;
                loop=loop->next;
            }

            // No need to update permissions if it hasn't changed
            if ( update_access == container->memaccess.access )
                break;

            ret = vmi_set_mem_event(vmi, container->memaccess.gfn, update_access, drakvuf->altp2m_idx);
            if (VMI_SUCCESS == ret)
            {
                PRINT_DEBUG("Successfully set access to %c%c%c on GFN 0x%lx!\n",
                    (update_access & VMI_MEMACCESS_R) ? 'r' : '-',
                    (update_access & VMI_MEMACCESS_W) ? 'w' : '-',
                    (update_access & VMI_MEMACCESS_X) ? 'x' : '-',
                    container->memaccess.gfn
                );
                container->memaccess.access = update_access;
            }
            else
                PRINT_DEBUG("Failed to update memaccess trap settings on GFN 0x%lx!\n", container->memaccess.gfn);

            break;
        }
        case REGISTER:
        {
            if (CR3 == trap->regaccess.type)
            {
                drakvuf->cr3 = g_slist_remove(drakvuf->cr3, trap);
                if ( !drakvuf->cr3 && !is_cr3_intercepted(drakvuf) )
                    control_cr3_trap(drakvuf, 0);
            }
            else if (CR4 == trap->regaccess.type)
            {
                drakvuf->cr4 = g_slist_remove(drakvuf->cr4, trap);
                if (!drakvuf->cr4)
                    control_cr4_trap(drakvuf, 0);
            }
            else if (MSR_ALL == trap->regaccess.type)
            {
                drakvuf->msr = g_slist_remove(drakvuf->msr, trap);
                if (!drakvuf->msr)
                    control_msr_trap(drakvuf, 0);
            }
            else if (MSR_ANY == trap->regaccess.type)
            {
                uint32_t index = trap->regaccess.msr;
                drakvuf->msr = g_slist_remove(drakvuf->msr, trap);
                if (!drakvuf->msr)
                    control_msr_trap_any(drakvuf, 0, index);
            }
            break;
        }
        case DEBUG:
            drakvuf->debug = g_slist_remove(drakvuf->debug, trap);
            if ( !drakvuf->debug )
                control_debug_trap(drakvuf, 0);
            break;
        case CPUID:
            drakvuf->cpuid = g_slist_remove(drakvuf->cpuid, trap);
            if ( !drakvuf->cpuid )
                control_cpuid_trap(drakvuf, 0);
            break;
        case IO:
            drakvuf->io = g_slist_remove(drakvuf->io, trap);
            if ( !drakvuf->io )
                control_io_trap(drakvuf, 0);
            break;
        case CATCHALL_BREAKPOINT:
            drakvuf->catchall_breakpoint = g_slist_remove(drakvuf->catchall_breakpoint, trap);
        case __INVALID_TRAP_TYPE: /* fall-through */
        default:
            break;
    }
}

bool inject_trap_mem(drakvuf_t drakvuf, drakvuf_trap_t* trap, bool guard2)
{
    struct wrapper* s = (struct wrapper*)g_hash_table_lookup(drakvuf->memaccess_lookup_gfn,
            GSIZE_TO_POINTER(trap->memaccess.gfn));

    // We already have a trap registered on this page
    // check if type matches, if so, add trap to the list
    if (s)
    {
        drakvuf_trap_t* havetrap = (drakvuf_trap_t*)s->traps->data;
        if (havetrap->type != trap->type)
        {
            PRINT_DEBUG("Failed to add memaccess trap as gfn is already trapped!\n");
            return 0;
        }

        /*
         * Guard2 types are protecting remapped gfns, thus when hit
         * these need to be swapped to the altp2m_idr view.
         */
        s->memaccess.guard2 = guard2;

        if ( s->memaccess.access != trap->memaccess.access )
        {

            vmi_mem_access_t update_access = (s->memaccess.access | trap->memaccess.access);
            status_t ret = vmi_set_mem_event(drakvuf->vmi, trap->memaccess.gfn, update_access, drakvuf->altp2m_idx);

            if ( ret == VMI_FAILURE )
            {
                PRINT_DEBUG("*** FAILED TO SET MEMORY TRAP @ PAGE %lu ***\n", trap->memaccess.gfn);
                return 0;
            }

            s->memaccess.access = update_access;
        }

        s->traps = g_slist_prepend(s->traps, trap);
        g_hash_table_insert(drakvuf->memaccess_lookup_trap, trap, s);
        return 1;
    }
    else
    {
        s = (struct wrapper*)g_slice_alloc0(sizeof(struct wrapper));
        s->drakvuf = drakvuf;
        s->traps = g_slist_prepend(s->traps, trap);
        s->memaccess.gfn = trap->memaccess.gfn;
        s->memaccess.access = trap->memaccess.access;

        /*
         * Guard2 types are protecting remapped gfns, thus when hit
         * these need to be swapped to the altp2m_idr view.
         */
        s->memaccess.guard2 = guard2;

        status_t ret = vmi_set_mem_event(drakvuf->vmi, trap->memaccess.gfn, trap->memaccess.access, drakvuf->altp2m_idx);
        if ( ret == VMI_FAILURE )
        {
            PRINT_DEBUG("*** FAILED TO SET MEMORY TRAP @ PAGE %lu ***\n",
                trap->memaccess.gfn);
            g_slist_free(s->traps);
            g_slice_free(struct wrapper, s);
            return 0;
        }

        g_hash_table_insert(drakvuf->memaccess_lookup_gfn, GSIZE_TO_POINTER(s->memaccess.gfn), s);
        g_hash_table_insert(drakvuf->memaccess_lookup_trap, trap, s);
    }

    return 1;
}

/* Add a trap to a breakpoint that is already armed at its address */
static void add_trap_to_breakpoint(drakvuf_t drakvuf, drakvuf_trap_t* trap, struct wrapper* container,
    xen_pfn_t current_gfn)
{
    bool was_lazy_armed = container->lazy_armed && !container->traps;
    container->lazy_armed = false;
    g_hash_table_insert(drakvuf->breakpoint_lookup_trap,
        trap,
        container);
    container->traps = g_slist_prepend(container->traps, trap);

    /* A lazily armed breakpoint kept its gfn list entry: do not add a second one */
    if (was_lazy_armed)
        return;

    GSList* traps = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn));
    traps = g_slist_append(traps, GSIZE_TO_POINTER(container->breakpoint.pa));

    /* this should never happen but at least it makes some static analyzers happy */
    if ( 1 == g_slist_length(traps) )
        g_hash_table_insert(drakvuf->breakpoint_lookup_gfn,
            GSIZE_TO_POINTER(current_gfn), traps);
}

/*
 * The shadow page for gfn, not in remapped_gfns yet: one taken back from another gfn, else a new page of the
 * domain. NULL when the domain already has MAX_SHADOW_PAGES of them, in use and free together.
 */
static bool populate_shadow_gfn(drakvuf_t drakvuf, xen_pfn_t* gfn)
{
    if ( xen_populate_physmap(drakvuf->xen, drakvuf->domID, gfn) )
        return true;

    uint64_t limit_kb = drakvuf->init_memsize + ((uint64_t)(MAX_SHADOW_PAGES + 1) << (XC_PAGE_SHIFT - 10));
    if ( drakvuf->cur_maxmemkb >= limit_kb )
        return false;

    uint64_t next_kb = drakvuf->cur_maxmemkb + SHADOW_MAXMEM_STEP_KB;
    if ( next_kb > limit_kb )
        next_kb = limit_kb;

    if ( !xen_set_maxmemkb(drakvuf->xen, drakvuf->domID, next_kb) )
        return false;

    drakvuf->cur_maxmemkb = next_kb;
    return xen_populate_physmap(drakvuf->xen, drakvuf->domID, gfn);
}

static bool prealloc_shadow_pages(drakvuf_t drakvuf)
{
    GSList* tail = NULL;

    for ( unsigned int i = 0; i < INITIAL_SHADOW_PAGES; i++ )
    {
        struct remapped_gfn* rg = (struct remapped_gfn*)g_slice_alloc0(sizeof(struct remapped_gfn));
        rg->r = ++(drakvuf->max_gpfn);

        if ( !populate_shadow_gfn(drakvuf, &rg->r) )
        {
            g_slice_free(struct remapped_gfn, rg);
            return false;
        }

        if ( VMI_FAILURE == vmi_slat_change_gfn(drakvuf->vmi, drakvuf->altp2m_idr, rg->r, drakvuf->sink_page_gfn) ||
            VMI_FAILURE == vmi_slat_change_gfn(drakvuf->vmi, drakvuf->altp2m_idrx, rg->r, drakvuf->sink_page_gfn) )
        {
            xen_decrease_reservation(drakvuf->xen, drakvuf->domID, &rg->r);
            g_slice_free(struct remapped_gfn, rg);
            return false;
        }

        GSList* node = g_slist_alloc();
        node->data = rg;
        node->next = NULL;
        if ( tail )
            tail->next = node;
        else
            drakvuf->free_shadow_pages = node;
        tail = node;
        drakvuf->free_shadow_count++;
    }

    return true;
}

static struct remapped_gfn* alloc_remapped_gfn(drakvuf_t drakvuf, xen_pfn_t gfn)
{
    struct remapped_gfn* remapped_gfn;

    if ( drakvuf->free_shadow_pages )
    {
        remapped_gfn = (struct remapped_gfn*)drakvuf->free_shadow_pages->data;
        drakvuf->free_shadow_pages = g_slist_delete_link(drakvuf->free_shadow_pages, drakvuf->free_shadow_pages);
        drakvuf->free_shadow_count--;
        // Its remap was undone when it was taken back; an entry of the old gfn may still be in the queue
        remapped_gfn->o = gfn;
        remapped_gfn->active = false;
        remapped_gfn->queued = false;
        return remapped_gfn;
    }

    if ( g_hash_table_size(drakvuf->remapped_gfns) + drakvuf->free_shadow_count >= MAX_SHADOW_PAGES )
    {
        PRINT_DEBUG("The limit of %u shadow pages is reached\n", MAX_SHADOW_PAGES);
        return NULL;
    }

    remapped_gfn = (struct remapped_gfn*)g_slice_alloc0(sizeof(struct remapped_gfn));
    remapped_gfn->o = gfn;
    remapped_gfn->r = ++(drakvuf->max_gpfn);

    int rc = populate_shadow_gfn(drakvuf, &remapped_gfn->r);
    PRINT_DEBUG("Physmap populated? %i\n", rc);
    if (!rc)
    {
        g_slice_free(struct remapped_gfn, remapped_gfn);
        return NULL;
    }

    return remapped_gfn;
}

/*
 * Take back the shadow pages of gfns without breakpoints (their remap undone) or with only lazily armed ones
 * (torn down here), oldest first, once fewer than SHADOW_PAGES_SPARE are left below MAX_SHADOW_PAGES: without
 * this the limit would stay reached for good once that many gfns ever had a breakpoint. Runs between events, so
 * no callback uses a breakpoint torn down here. A gfn's page that could not be unmapped stays where it is.
 */
static void reclaim_shadow_pages(drakvuf_t drakvuf)
{
    while ( g_hash_table_size(drakvuf->remapped_gfns) > MAX_SHADOW_PAGES - SHADOW_PAGES_SPARE &&
        !g_queue_is_empty(drakvuf->shadow_reclaim) && !drakvuf->domain_gone )
    {
        xen_pfn_t gfn = GPOINTER_TO_SIZE(g_queue_pop_head(drakvuf->shadow_reclaim));
        struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
                GSIZE_TO_POINTER(gfn));
        if ( !remapped_gfn )
            continue;
        remapped_gfn->queued = false;

        GSList* pas = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(gfn));
        if ( pas )
        {
            // Queued again when a breakpoint of it is torn down or becomes lazily armed
            if ( !gfn_breakpoints_all_lazy(drakvuf, pas) )
                continue;
            release_lazy_gfn_breakpoints(drakvuf, pas);
        }

        if ( remapped_gfn->active || g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(gfn)) )
            continue;

        g_hash_table_steal(drakvuf->remapped_gfns, GSIZE_TO_POINTER(gfn));
        drakvuf->free_shadow_pages = g_slist_prepend(drakvuf->free_shadow_pages, remapped_gfn);
        drakvuf->free_shadow_count++;
        PRINT_DEBUG("Shadow page 0x%lx of gfn 0x%lx taken back\n", remapped_gfn->r, gfn);
    }
}

bool inject_trap_pa(drakvuf_t drakvuf,
    drakvuf_trap_t* trap,
    addr_t pa)
{
    trap->last_ttl_rst = time(NULL);

    // check if already marked
    vmi_instance_t vmi = drakvuf->vmi;
    xen_pfn_t current_gfn = pa >> 12;
    struct wrapper* container = (struct wrapper*)g_hash_table_lookup(drakvuf->breakpoint_lookup_pa,
            GSIZE_TO_POINTER(pa));

    if (container)
    {
        add_trap_to_breakpoint(drakvuf, trap, container, current_gfn);
        return 1;
    }

    container = (struct wrapper*)g_slice_alloc0(sizeof(struct wrapper));
    if ( !container )
        return 0;

    container->drakvuf = drakvuf;
    container->traps = g_slist_prepend(container->traps, trap);
    container->breakpoint.pa = pa;

    /* Let's see if we have already created the shadow copy of this page */
    struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)g_hash_table_lookup(drakvuf->remapped_gfns,
            GSIZE_TO_POINTER(current_gfn));

    if ( !remapped_gfn )
    {
        remapped_gfn = alloc_remapped_gfn(drakvuf, current_gfn);
        if ( !remapped_gfn )
            goto err_exit;

        g_hash_table_insert(drakvuf->remapped_gfns,
            GSIZE_TO_POINTER(remapped_gfn->o),
            remapped_gfn);
    }

    /*
     * The page may have been remapped previously but if it has no active traps
     * then the contents may be stale, so we copy it in that case just to make sure
     */
    if (!g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(remapped_gfn->o)) )
    {
        uint8_t backup[VMI_PS_4KB];
        if ( VMI_FAILURE == vmi_read_pa(drakvuf->vmi, current_gfn<<12, VMI_PS_4KB, &backup, NULL) )
        {
            fprintf(stderr, "Reading original page contents before remapping failed\n");
            goto err_exit;
        }

        if ( VMI_SUCCESS == vmi_write_pa(drakvuf->vmi, remapped_gfn->r << 12, VMI_PS_4KB, &backup, NULL) )
            PRINT_DEBUG("Copied trapped page to new location\n");
        else
        {
            // TODO cleanup
            fprintf(stderr, "Copying trapped page to new location FAILED\n");
            goto err_exit;
        }
    }

    if ( !remapped_gfn->active )
    {
        PRINT_DEBUG("Activating remapped gfns in the altp2m views!\n");
        remapped_gfn->active = 1;

        if (VMI_FAILURE == vmi_slat_change_gfn(
                drakvuf->vmi, drakvuf->altp2m_idx, current_gfn, remapped_gfn->r))
        {
            PRINT_DEBUG("%s: Failed to change gfn on view %u\n", __FUNCTION__, drakvuf->altp2m_idx);
            goto err_exit;
        }
        if (VMI_FAILURE == vmi_slat_change_gfn(
                drakvuf->vmi, drakvuf->altp2m_idr, remapped_gfn->r, drakvuf->sink_page_gfn))
        {
            PRINT_DEBUG("%s: Failed to change gfn on view %u\n", __FUNCTION__, drakvuf->altp2m_idr);
            goto err_exit;
        }

        if (VMI_FAILURE == vmi_slat_change_gfn(
                drakvuf->vmi, drakvuf->altp2m_idrx, remapped_gfn->r, drakvuf->sink_page_gfn))
        {
            PRINT_DEBUG("%s: Failed to change gfn on view %u\n", __FUNCTION__, drakvuf->altp2m_idrx);
            goto err_exit;
        }

    }

    /*
     * We MUST set guard and guard2 memaccess _after_ remapping as otherwise remapping
     * overwrites the memaccess settings.
     */
    container->breakpoint.guard.type = MEMACCESS;
    /* We need to merge rights of the previous traps on this page (if any) */
    container->breakpoint.guard.memaccess.access = VMI_MEMACCESS_RW;
    container->breakpoint.guard.memaccess.type = PRE;
    container->breakpoint.guard.memaccess.gfn = current_gfn;

    container->breakpoint.guard2.type = MEMACCESS;
    container->breakpoint.guard2.memaccess.access = VMI_MEMACCESS_RWX;
    container->breakpoint.guard2.memaccess.type = PRE;
    container->breakpoint.guard2.memaccess.gfn = remapped_gfn->r;

    container->breakpoint.guard3.type = MEMACCESS;
    container->breakpoint.guard3.memaccess.access = VMI_MEMACCESS_W;
    container->breakpoint.guard3.memaccess.type = PRE;
    container->breakpoint.guard3.memaccess.gfn = current_gfn;

    container->breakpoint.guard4.type = MEMACCESS;
    container->breakpoint.guard4.memaccess.access = VMI_MEMACCESS_RWX;
    container->breakpoint.guard4.memaccess.type = PRE;
    container->breakpoint.guard4.memaccess.gfn = remapped_gfn->r;

    addr_t rpa = (remapped_gfn->r<<12) + (container->breakpoint.pa & VMI_BIT_MASK(0, 11));
    uint8_t test;

    if (!read_breakpoint_insn(vmi, pa, &container->breakpoint))
    {
        PRINT_DEBUG("FAILED TO READ @ 0x%lx !\n", container->breakpoint.pa);
        goto err_exit;
    }
    test = container->breakpoint.insn[0];

    if (test == bp)
    {
        PRINT_DEBUG("Double-trap location @ 0x%lx !\n", container->breakpoint.pa);
        container->breakpoint.doubletrap = 1;
    }
    else
    {
        container->breakpoint.doubletrap = 0;

        if ( VMI_FAILURE == vmi_write_8_pa(vmi, rpa, &bp) )
        {
            PRINT_DEBUG("Using breakpoint instruction @ 0x%lx is not possible. Using fallback.\n", container->breakpoint.pa);
            container->breakpoint.guard.memaccess.access |= VMI_MEMACCESS_X;
        }
    }

    if ( !inject_trap_mem(drakvuf, &container->breakpoint.guard, 0) )
    {
        PRINT_DEBUG("[IDX] Failed to create guard trap for the breakpoint!\n");
        goto err_exit;
    }

    if ( !inject_trap_mem(drakvuf, &container->breakpoint.guard2, 1) )
    {
        PRINT_DEBUG("[IDX] Failed to create guard2 trap for the breakpoint!\n");
        goto err_exit;
    }

    /*
     * We don't use inject_trap_mem for guard3 and guard4 because the settings on them are fixed and no external
     * trap can change the memaccess settings for them.
     */
    if ( VMI_FAILURE == vmi_set_mem_event(drakvuf->vmi, container->breakpoint.guard3.memaccess.gfn, container->breakpoint.guard3.memaccess.access, drakvuf->altp2m_idrx) )
    {
        PRINT_DEBUG("[IDRX] Failed to create guard3 trap for the breakpoint!\n");
        goto err_exit;
    }
    if ( VMI_FAILURE == vmi_set_mem_event(drakvuf->vmi, container->breakpoint.guard4.memaccess.gfn, container->breakpoint.guard4.memaccess.access, drakvuf->altp2m_idrx) )
    {
        PRINT_DEBUG("[IDRX] Failed to create guard4 trap for the breakpoint!\n");
        goto err_exit;
    }

    // list of traps on this page
    GSList* traps = (GSList*)g_hash_table_lookup(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn));
    traps = g_slist_append(traps, GSIZE_TO_POINTER(container->breakpoint.pa));

    // save trap location into lookup tree
    g_hash_table_insert(drakvuf->breakpoint_lookup_gfn, GSIZE_TO_POINTER(current_gfn), traps);
    g_hash_table_insert(drakvuf->breakpoint_lookup_pa, GSIZE_TO_POINTER(container->breakpoint.pa), container);
    g_hash_table_insert(drakvuf->breakpoint_lookup_trap, trap, container);

    PRINT_DEBUG("\t\tTrap added @ PA 0x%" PRIx64 " RPA 0x%" PRIx64 " Page %" PRIu64 " for %s.\n",
        container->breakpoint.pa, rpa, pa >> 12, trap->name);
    return 1;

err_exit:
    if ( container->traps )
        g_slist_free(container->traps);
    if ( remapped_gfn )
        g_hash_table_remove(drakvuf->remapped_gfns, GSIZE_TO_POINTER(remapped_gfn->o));
    g_slice_free(struct wrapper, container);
    return 0;
}

bool inject_trap(drakvuf_t drakvuf,
    drakvuf_trap_t* trap,
    addr_t vaddr,
    vmi_pid_t pid)
{

    vmi_instance_t vmi = drakvuf->vmi;
    addr_t dtb;
    addr_t pa = 0;
    status_t status;

    if ( VMI_FAILURE == vmi_pid_to_dtb(vmi, pid, &dtb) )
        return 0;

    if ( trap->breakpoint.addr_type == ADDR_VA )
        status = vmi_pagetable_lookup(vmi, dtb, trap->breakpoint.addr, &pa);
    else
        status = vmi_pagetable_lookup(vmi, dtb, vaddr + trap->breakpoint.rva, &pa);

    if ( VMI_FAILURE == status )
        return 0;

    return inject_trap_pa(drakvuf, trap, pa);
}

bool control_debug_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->debug_event.version = VMI_EVENTS_VERSION;
    drakvuf->debug_event.type = VMI_EVENT_DEBUG_EXCEPTION;
    drakvuf->debug_event.data = drakvuf;
    drakvuf->debug_event.callback = debug_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->debug_event))
        {
            fprintf(stderr, "Failed to register DEBUG event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->debug_event, NULL))
        {
            fprintf(stderr, "Failed to clear DEBUG event\n");
            return 0;
        }
    }

    return 1;
}

bool control_cr3_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->cr3_event.version = VMI_EVENTS_VERSION;
    drakvuf->cr3_event.type = VMI_EVENT_REGISTER;
    drakvuf->cr3_event.reg_event.reg = CR3;
    drakvuf->cr3_event.reg_event.in_access = VMI_REGACCESS_W;
    drakvuf->cr3_event.data = drakvuf;
    drakvuf->cr3_event.callback = cr3_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->cr3_event))
        {
            fprintf(stderr, "Failed to register CR3 event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->cr3_event, NULL))
        {
            fprintf(stderr, "Failed to clear CR3 event\n");
            return 0;
        }
    }

    return 1;
}

bool control_cr4_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->cr4_event.version = VMI_EVENTS_VERSION;
    drakvuf->cr4_event.type = VMI_EVENT_REGISTER;
    drakvuf->cr4_event.reg_event.reg = CR4;
    drakvuf->cr4_event.reg_event.in_access = VMI_REGACCESS_W;
    drakvuf->cr4_event.data = drakvuf;
    drakvuf->cr4_event.callback = cr4_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->cr4_event))
        {
            fprintf(stderr, "Failed to register CR4 event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->cr4_event, NULL))
        {
            fprintf(stderr, "Failed to clear CR4 event\n");
            return 0;
        }
    }

    return 1;
}

bool control_cpuid_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->cpuid_event.version = VMI_EVENTS_VERSION;
    drakvuf->cpuid_event.type = VMI_EVENT_CPUID;
    drakvuf->cpuid_event.data = drakvuf;
    drakvuf->cpuid_event.callback = cpuid_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->cpuid_event))
        {
            fprintf(stderr, "Failed to register CPUID event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->cpuid_event, NULL))
        {
            fprintf(stderr, "Failed to clear CPUID event\n");
            return 0;
        }
    }

    return 1;
}

bool control_io_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->io_event.version = VMI_EVENTS_VERSION;
    drakvuf->io_event.type = VMI_EVENT_IO;
    drakvuf->io_event.data = drakvuf;
    drakvuf->io_event.callback = io_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->io_event))
        {
            fprintf(stderr, "Failed to register I/O event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->io_event, NULL))
        {
            fprintf(stderr, "Failed to clear I/O event\n");
            return 0;
        }
    }

    return 1;
}

bool control_msr_trap(drakvuf_t drakvuf, bool toggle)
{
    drakvuf->msr_event.version = VMI_EVENTS_VERSION;
    drakvuf->msr_event.type = VMI_EVENT_REGISTER;
    drakvuf->msr_event.reg_event.reg = MSR_ALL;
    drakvuf->msr_event.reg_event.in_access = VMI_REGACCESS_W;
    drakvuf->msr_event.data = drakvuf;
    drakvuf->msr_event.callback = msr_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->msr_event))
        {
            fprintf(stderr, "Failed to register MSR event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->msr_event, NULL))
        {
            fprintf(stderr, "Failed to clear MSR event\n");
            return 0;
        }
    }

    return 1;
}

bool control_msr_trap_any(drakvuf_t drakvuf, bool toggle, uint32_t index)
{
    drakvuf->msr_event.version = VMI_EVENTS_VERSION;
    drakvuf->msr_event.type = VMI_EVENT_REGISTER;
    drakvuf->msr_event.reg_event.reg = MSR_ANY;
    drakvuf->msr_event.reg_event.in_access = VMI_REGACCESS_W;
    drakvuf->msr_event.reg_event.msr = index;
    drakvuf->msr_event.data = drakvuf;
    drakvuf->msr_event.callback = msr_cb;

    if ( toggle )
    {
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->msr_event))
        {
            fprintf(stderr, "Failed to register MSR event\n");
            return 0;
        }
    }
    else
    {
        if (VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->msr_event, NULL))
        {
            fprintf(stderr, "Failed to clear MSR event\n");
            return 0;
        }
    }

    return 1;
}

/*
 * Ask the toolstack whether the guest is still there, the same way xl learns about a guest-initiated reboot or
 * power off. Returns true when it is not: the loop is interrupted with the matching exit reason and guest memory
 * is not touched any more (the traps cannot be removed from a domain that no longer exists).
 */
static bool check_domain_gone(drakvuf_t drakvuf)
{
    static const char* reasons[] = { "poweroff", "reboot", "suspend", "crash", "watchdog", "soft reset" };
    int reason = -1;

    switch (xen_get_domain_state(drakvuf->xen, drakvuf->domID, &reason))
    {
        case XEN_DOMAIN_RUNNING:
            return false;
        case XEN_DOMAIN_SHUTDOWN:
            // A suspended (xl save -c, migration) or soft-reset domain can run again: keep going, the traps still have to be removed
            if (reason == SHUTDOWN_suspend || reason == SHUTDOWN_soft_reset)
                return false;
            fprintf(stderr, "Guest %s (domid %u) has shut down: %s\n", drakvuf->dom_name, drakvuf->domID,
                (reason >= 0 && reason < 6) ? reasons[reason] : "unknown reason");
            break;
        case XEN_DOMAIN_GONE:
            fprintf(stderr, "Guest %s (domid %u) is no longer running\n", drakvuf->dom_name, drakvuf->domID);
            break;
    }

    drakvuf->domain_gone = true;
    drakvuf->interrupted = (reason == SHUTDOWN_crash) ? SIGDRAKVUFKERNELPANIC : SIGDRAKVUFPOWEROFF;
    return true;
}

void drakvuf_vmi_event_callback (int fd, void* data)
{
    UNUSED(fd);
    drakvuf_t drakvuf = (drakvuf_t)data;
    status_t status = vmi_events_listen(drakvuf->vmi, drakvuf->poll_rc);
    if (VMI_SUCCESS != status && !check_domain_gone(drakvuf))
    {
        PRINT_DEBUG("Error waiting for events or timeout, quitting...\n");
        drakvuf->interrupted = -1;
    }
    // Like the event callbacks: it changes the trap tables and, for lazily armed breakpoints, uses the VMI
    drakvuf_lock_and_get_vmi(drakvuf);
    reclaim_shadow_pages(drakvuf);
    drakvuf_release_vmi(drakvuf);
}

static void drakvuf_poll(drakvuf_t drakvuf, unsigned int timeout)
{
    int rc = poll(drakvuf->event_fds, drakvuf->event_fd_cnt, timeout);
    drakvuf->poll_rc = rc;

    if (!rc && timeout)
    {
        // Nothing happened for a whole poll period: a guest that shut itself down produces no event at all
        check_domain_gone(drakvuf);
        return;
    }

    else if (rc < 0)
    {
        PRINT_DEBUG("DRAKVUF loop broke unexpectedly: [Errno: %d] %s\n", errno, strerror(errno));
        if (errno != EINTR)
        {
            drakvuf->interrupted = -1;
        }
        return;
    }

    /* check and process each fd if it was raised */
    for (int poll_ix=0; poll_ix<drakvuf->event_fd_cnt; poll_ix++)
    {
        if (timeout && !(drakvuf->event_fds[poll_ix].revents & (POLLIN | POLLERR)) )
            continue;

        fd_info_t fd_info = &drakvuf->fd_info_lookup[poll_ix];
        fd_info->event_cb(fd_info->fd, fd_info->data);
    }
}

void drakvuf_loop(drakvuf_t drakvuf, bool (*is_interrupted)(drakvuf_t, void*), void* data)
{

    PRINT_DEBUG("Started DRAKVUF polling loop\n");

    drakvuf->interrupted = 0;
    drakvuf_force_resume(drakvuf);

    while (!is_interrupted(drakvuf, data))
        drakvuf_poll(drakvuf, 1000);

    drakvuf_pause(drakvuf);

    // Ensures all events are processed from the ring
    drakvuf_poll(drakvuf, 0);

    PRINT_DEBUG("DRAKVUF polling loop finished\n");
}

/* xnu is switching this vCPU to another thread: breakpoints are needed until its process is known */
static event_response_t context_switch_cb(vmi_instance_t vmi, vmi_event_t* event)
{
    UNUSED(vmi);
    drakvuf_t drakvuf = (drakvuf_t)event->data;

    if ( event->vcpu_id < MAX_DRAKVUF_VCPU )
        drakvuf->vcpu_monitor[event->vcpu_id] = true;

    event->slat_id = drakvuf->altp2m_idx;
    return VMI_EVENT_RESPONSE_SLAT_ID;
}

/* MSR_KERNEL_GS_BASE: in the kernel, where xnu keeps the user thread pointer of the running thread */
#define MACOS_MSR_KERNEL_GS_BASE 0xC0000102

/*
 * int fork1(proc_t parent_proc, thread_t *child_threadp, int kind, coalition_t *coalitions)
 * thread_t cloneproc(task_t parent_task, coalition_t *parent_coalitions, proc_t parent_proc, cloneproc_flags_t clone_flags)
 *
 * fork(), vfork() and posix_spawn() go through the first, and every exec through the second. The event alone is
 * enough: it makes the filter look at the process before it has a child, and before an exec makes it the child of
 * the parent it has at that time, which is launchd when its own has ended. One that does nothing else that is
 * watched would not be known as a descendant of a followed process, nor would what it starts.
 */
static const char* const context_fork_functions[CONTEXT_FORK_TRAPS] = { "fork1", "cloneproc" };

static event_response_t context_fork_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    UNUSED(drakvuf);
    UNUSED(info);
    return VMI_EVENT_RESPONSE_NONE;
}

static void watch_forks(drakvuf_t drakvuf)
{
    for ( unsigned int i = 0; i < CONTEXT_FORK_TRAPS; i++ )
    {
        drakvuf_trap_t* trap = &drakvuf->context_fork_traps[i];
        addr_t function = 0;

        memset(trap, 0, sizeof(*trap));
        trap->type = BREAKPOINT;
        trap->cb = context_fork_cb;
        trap->name = context_fork_functions[i];
        trap->breakpoint.lookup_type = LOOKUP_KERNEL;
        trap->breakpoint.addr_type = ADDR_VA;

        // Not ADDR_SYMBOL: there is no single base to add on macOS
        if ( drakvuf_get_kernel_symbol_va(drakvuf, trap->name, &function) )
            trap->breakpoint.addr = function;

        if ( !function || !drakvuf_add_trap(drakvuf, trap) )
            fprintf(stderr, "Failed to watch %s(): some descendants of the followed processes may be missed\n", trap->name);
    }
}

static void unwatch_forks(drakvuf_t drakvuf)
{
    for ( unsigned int i = 0; i < CONTEXT_FORK_TRAPS; i++ )
        drakvuf_remove_trap(drakvuf, &drakvuf->context_fork_traps[i], NULL);
}

static void context_look_at_process(drakvuf_t drakvuf, addr_t process, void* ctx)
{
    UNUSED(ctx);
    proc_data_priv_t proc_data = { 0 };

    if ( drakvuf_get_process_data_priv(drakvuf, process, &proc_data) )
        drakvuf_context_filter_update(drakvuf, &proc_data);
    g_free((char*)proc_data.name);
}

/*
 * The processes that run already, the guest being paused: one that waits for its child makes no event, and the child
 * would not be known as its descendant. The list does not put a parent before its children.
 */
static void follow_running_processes(drakvuf_t drakvuf)
{
    guint known;
    do
    {
        known = g_hash_table_size(drakvuf->context_followed_ids);
        drakvuf_enumerate_processes(drakvuf, context_look_at_process, NULL);
    } while ( g_hash_table_size(drakvuf->context_followed_ids) > known );
}

/* The guest is paused */
static void unwatch_context_switches(drakvuf_t drakvuf)
{
    if ( drakvuf->os != VMI_OS_OSX || !drakvuf->enable_cr3_based_interception )
        return;

    /* LibVMI does not answer an event it no longer knows, and the vCPU would wait for good */
    vmi_events_listen(drakvuf->vmi, 0);

    if ( VMI_FAILURE == vmi_clear_event(drakvuf->vmi, &drakvuf->context_switch_event, NULL) )
        fprintf(stderr, "Failed to stop watching thread switches\n");
    drakvuf->enable_cr3_based_interception = false;
}

static void toggle_context_based_interception_macos(drakvuf_t drakvuf)
{
    bool toggle = !drakvuf->context_filter_only;

    if ( toggle )
        watch_forks(drakvuf);
    else
        unwatch_forks(drakvuf);

    drakvuf_pause(drakvuf);

    if ( toggle )
    {
        if ( !drakvuf->context_followed )
            drakvuf->context_followed = g_hash_table_new(g_direct_hash, g_direct_equal);
        if ( !drakvuf->context_followed_ids )
            drakvuf->context_followed_ids = g_hash_table_new(g_direct_hash, g_direct_equal);
        if ( !drakvuf->context_threads )
            drakvuf->context_threads = g_hash_table_new(g_direct_hash, g_direct_equal);

        drakvuf->context_switch_event.version = VMI_EVENTS_VERSION;
        drakvuf->context_switch_event.type = VMI_EVENT_REGISTER;
        drakvuf->context_switch_event.reg_event.reg = MSR_ANY;
        drakvuf->context_switch_event.reg_event.msr = MACOS_MSR_KERNEL_GS_BASE;
        drakvuf->context_switch_event.reg_event.in_access = VMI_REGACCESS_W;
        drakvuf->context_switch_event.data = drakvuf;
        drakvuf->context_switch_event.callback = context_switch_cb;

        drakvuf->context_filter_only = true;
        follow_running_processes(drakvuf);

        /*
         * Without the event the processes are still filtered, every vCPU staying on the view
         * with breakpoints. With it a vCPU loses its breakpoints at the first event of a
         * process that is not followed, and gets them back at the next thread switch;
         * enable_cr3_based_interception is what makes the handlers put a vCPU back on the
         * view its vcpu_monitor flag asks for.
         */
        for ( unsigned int i = 0; i < MAX_DRAKVUF_VCPU; i++ )
            drakvuf->vcpu_monitor[i] = true;

        if ( VMI_SUCCESS == vmi_register_event(drakvuf->vmi, &drakvuf->context_switch_event) )
            drakvuf->enable_cr3_based_interception = true;
        else
            PRINT_DEBUG("Failed to watch thread switches: processes are filtered, not skipped\n");
    }
    else
    {
        if ( drakvuf->enable_cr3_based_interception )
        {
            unwatch_context_switches(drakvuf);
            vmi_slat_switch(drakvuf->vmi, drakvuf->altp2m_idx);
        }
        g_hash_table_remove_all(drakvuf->context_followed);
        g_hash_table_remove_all(drakvuf->context_followed_ids);
        g_hash_table_remove_all(drakvuf->context_threads);
        drakvuf->context_filter_only = false;
    }

    drakvuf_resume(drakvuf);
}

void drakvuf_toggle_context_based_interception(drakvuf_t drakvuf)
{
    if ( drakvuf->os == VMI_OS_OSX )
    {
        toggle_context_based_interception_macos(drakvuf);
        return;
    }

    bool toggle = !drakvuf->enable_cr3_based_interception;
    status_t status;
    drakvuf_pause(drakvuf);

    if (toggle)
    {
        status = vmi_slat_switch(drakvuf->vmi, drakvuf->altp2m_idrx);
        if (VMI_FAILURE == status)
            PRINT_DEBUG("Enabling context based interception failed. \n");

        if ( !drakvuf->cr3 && !control_cr3_trap(drakvuf, 1) )
            PRINT_DEBUG("Failed to enable CR3 trap for context based interception. \n");


        drakvuf->enable_cr3_based_interception = true;
    }
    else
    {
        status = vmi_slat_switch(drakvuf->vmi, drakvuf->altp2m_idx);
        if (VMI_FAILURE == status)
            PRINT_DEBUG("Disabling context based interception failed. \n");

        if ( !drakvuf->cr3 )
            control_cr3_trap(drakvuf, 0);

        drakvuf->enable_cr3_based_interception = false;
    }

    drakvuf_resume(drakvuf);
}

static bool setup_sink_page(drakvuf_t drakvuf)
{
    if ( drakvuf->init_memsize )
        xen_set_maxmemkb(drakvuf->xen, drakvuf->domID, drakvuf->init_memsize);

    drakvuf->cur_maxmemkb = drakvuf->init_memsize;
    drakvuf->sink_page_gfn = ++(drakvuf->max_gpfn);

    int rc = populate_shadow_gfn(drakvuf, &drakvuf->sink_page_gfn);
    PRINT_DEBUG("Physmap populated? %i\n", rc);
    if (!rc)
        return false;

    uint8_t fmask[VMI_PS_4KB] = {[0 ... VMI_PS_4KB-1] = 0xFF};
    if (VMI_FAILURE == vmi_write_pa(drakvuf->vmi, drakvuf->sink_page_gfn<<12, VMI_PS_4KB, &fmask, NULL))
    {
        PRINT_DEBUG("Failed to mask FF to the empty page\n");
        return false;
    }

    return true;
}

bool init_vmi(drakvuf_t drakvuf, bool fast_singlestep)
{

    /* Capture original maxmem before vmi_init() (LibVMI raises it to ~0). */
    drakvuf->init_memsize = xen_get_maxmemkb(drakvuf->xen, drakvuf->domID);

    vmi_init_data_t* init_data = (vmi_init_data_t*)g_try_malloc0(sizeof(vmi_init_data_t) + sizeof(vmi_init_data_entry_t));
    if ( !init_data )
        return 0;

    init_data->count = 1;
    init_data->entry[0].type = VMI_INIT_DATA_XEN_EVTCHN;
    init_data->entry[0].data = (void*) xen_get_evtchn(drakvuf->xen);

    PRINT_DEBUG("init_vmi on domID %u -> %s\n", drakvuf->domID, drakvuf->dom_name);

    /* initialize the libvmi library */
    status_t status = vmi_init(&drakvuf->vmi,
            VMI_XEN,
            &drakvuf->domID,
            VMI_INIT_DOMAINID | VMI_INIT_EVENTS,
            init_data,
            NULL);
    g_free(init_data);
    if ( VMI_FAILURE == status )
    {
        fprintf(stderr, "Failed to init LibVMI library.\n");
        return 0;
    }
    PRINT_DEBUG("init_vmi: initializing vmi done\n");

    /* The per-vCPU state (singlestep events, registers, page faults) is sized for MAX_DRAKVUF_VCPU vCPUs.
     * Set drakvuf->vcpus only once the count fits: close_vmi walks step_event up to it. */
    unsigned int vcpus = vmi_get_num_vcpus(drakvuf->vmi);
    if (vcpus > MAX_DRAKVUF_VCPU)
    {
        fprintf(stderr, "The domain has %u vCPUs, DRAKVUF supports at most %u\n", vcpus, MAX_DRAKVUF_VCPU);
        return 0;
    }
    drakvuf->vcpus = vcpus;

    drakvuf->max_gpfn = vmi_get_max_physical_address(drakvuf->vmi) >> XC_PAGE_SHIFT;
    if ( !drakvuf->max_gpfn )
        return 0;

    PRINT_DEBUG("Max GPFN: 0x%lx\n", drakvuf->max_gpfn);

    // Crete tables to lookup breakpoints
    drakvuf->breakpoint_lookup_pa = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, free_wrapper);
    drakvuf->breakpoint_lookup_gfn = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->breakpoint_lookup_trap = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->memaccess_lookup_gfn = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, free_wrapper);
    drakvuf->memaccess_lookup_trap = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->remapped_gfns = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, free_remapped_gfn);
    drakvuf->shadow_reclaim = g_queue_new();
    drakvuf->remove_traps = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->injections_in_progress = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->exclusive_injections = g_hash_table_new(g_direct_hash, g_direct_equal);
    drakvuf->stack_call_chains = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);

    unsigned int i;
    /*
     * Setup singlestep event handlers but don't turn on MTF.
     * Max MAX_DRAKVUF_VCPU CPUs!
     */
    for (i = 0; i < vcpus; i++)
    {
        drakvuf->step_event[i] = (vmi_event_t*)g_try_malloc0(sizeof(vmi_event_t));
        if ( !drakvuf->step_event[i] )
        {
            fprintf(stderr, "Out of memory during initialization\n");
            return 0;
        }

        SETUP_SINGLESTEP_EVENT(drakvuf->step_event[i], 1u << i, vmi_reset_trap, 0);
        drakvuf->step_event[i]->data = drakvuf;
        if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, drakvuf->step_event[i]))
        {
            fprintf(stderr, "Failed to register singlestep for vCPU %u\n", i);
            return 0;
        }
    }

    if ( !setup_sink_page(drakvuf) )
        return 0;

    bool altp2m = xen_set_altp2m_params(drakvuf->xen, drakvuf->domID);
    PRINT_DEBUG("Altp2m params set: %i\n", altp2m);
    if (!altp2m)
        return 0;

    altp2m = vmi_slat_control(drakvuf->vmi, 1) == VMI_SUCCESS;
    PRINT_DEBUG("Altp2m enabled: %i\n", altp2m);
    if (!altp2m)
        return 0;

    /*
     * Create altp2m view
     *
     * The idx view is used primarily during DRAKVUF execution. In this view all breakpointed
     * pages will have their shadow copies activated.
     */
    status = vmi_slat_create(drakvuf->vmi, &drakvuf->altp2m_idx);
    if (VMI_FAILURE == status)
    {
        PRINT_DEBUG("Altp2m view X creation failed\n");
        return 0;
    }
    PRINT_DEBUG("Altp2m view X created with ID %u\n", drakvuf->altp2m_idx);

    /*
     * We will use the idr view to map all shadow pages to the sink page in case
     * something is trying to check the contents of the shadow pages.
     */
    status = vmi_slat_create(drakvuf->vmi, &drakvuf->altp2m_idr);
    if (VMI_FAILURE == status)
    {
        PRINT_DEBUG("Altp2m view R creation failed\n");
        return 0;
    }
    PRINT_DEBUG("Altp2m view R created with ID %u\n", drakvuf->altp2m_idr);

    /*
     * IDRX View is used for context based interception, in order to protect
     * pages that has breakpoints during execution of unmonitored contexts.
     */
    drakvuf->context_switch_intercept_processes = NULL;
    status = vmi_slat_create(drakvuf->vmi, &drakvuf->altp2m_idrx);
    if (VMI_FAILURE == status)
    {
        PRINT_DEBUG("Altp2m view RW creation failed\n");
        return 0;
    }
    PRINT_DEBUG("Altp2m view RW created with ID %u\n", drakvuf->altp2m_idrx);

    SETUP_INTERRUPT_EVENT(&drakvuf->interrupt_event, int3_cb);
    drakvuf->interrupt_event.data = drakvuf;

    if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->interrupt_event))
    {
        fprintf(stderr, "Failed to register interrupt event\n");
        return 0;
    }

    SETUP_MEM_EVENT(&drakvuf->mem_event, ~0ULL, VMI_MEMACCESS_RWX, pre_mem_cb, 1);
    drakvuf->mem_event.data = drakvuf;

    if (VMI_FAILURE == vmi_register_event(drakvuf->vmi, &drakvuf->mem_event))
    {
        fprintf(stderr, "Failed to register generic mem event\n");
        return 0;
    }

    if (VMI_FAILURE == vmi_set_mem_event(drakvuf->vmi, drakvuf->sink_page_gfn, VMI_MEMACCESS_RWX, drakvuf->altp2m_idx))
    {
        PRINT_DEBUG("Sink page protection failed in IDX view\n");
        return 0;
    }

    if (VMI_FAILURE == vmi_set_mem_event(drakvuf->vmi, drakvuf->sink_page_gfn, VMI_MEMACCESS_RWX, drakvuf->altp2m_idrx))
    {
        PRINT_DEBUG("Sink page protection failed in IDRX view\n");
        return 0;
    }

    if ( !prealloc_shadow_pages(drakvuf) )
    {
        PRINT_DEBUG("Initial shadow page preallocation failed\n");
        return 0;
    }

    status = vmi_slat_switch(drakvuf->vmi, drakvuf->altp2m_idx);
    if (VMI_FAILURE == status)
    {
        PRINT_DEBUG("Failed to switch Altp2m view to X\n");
        return 0;
    }

    // TODO: Fast singlestep is disabled by default for now while a bug is being fixed upstream in Xen
    if ( fast_singlestep && xen_version() >= 14 )
        drakvuf->int3_response_flags = VMI_EVENT_RESPONSE_SLAT_ID |     // Switch to this ID immediately
            VMI_EVENT_RESPONSE_NEXT_SLAT_ID; // Switch to next ID after singlestepping a single instruction
    else
        drakvuf->int3_response_flags = VMI_EVENT_RESPONSE_SLAT_ID |     // Switch to this ID immediately
            VMI_EVENT_RESPONSE_TOGGLE_SINGLESTEP; // Turn on singlestep

    PRINT_DEBUG("init_vmi finished\n");
    return 1;
}

// -------------------------- closing

/* Nothing to restore in a guest that is gone: drop the LibVMI instance without touching guest memory. */
static void drop_vmi_of_gone_domain(drakvuf_t drakvuf)
{
    if (drakvuf->vmi && drakvuf->domain_gone)
    {
        // While a generic mem_event is registered, LibVMI resets the access rights of every guest page on destroy: seconds of
        // hypercalls for a domain that is gone, so drop the event first
        vmi_clear_event(drakvuf->vmi, &drakvuf->mem_event, NULL);
        vmi_destroy(drakvuf->vmi);
        drakvuf->vmi = NULL;
    }
}

void close_vmi(drakvuf_t drakvuf)
{
    PRINT_DEBUG("close_vmi starting\n");

    xen_pause(drakvuf->xen, drakvuf->domID);

    drop_vmi_of_gone_domain(drakvuf);

    if (drakvuf->vmi)
    {
        // clear the ring
        vmi_events_listen(drakvuf->vmi, 0);

        unwatch_context_switches(drakvuf);

        if (VMI_FAILURE == vmi_slat_switch(drakvuf->vmi, 0))
            fprintf(stderr, "Failed to switch on default view\n");
        if (drakvuf->altp2m_idx && VMI_FAILURE == vmi_slat_destroy(drakvuf->vmi, drakvuf->altp2m_idx))
            fprintf(stderr, "Altp2m view X %u destruction failed\n", drakvuf->altp2m_idx);
        if (drakvuf->altp2m_idr && VMI_FAILURE == vmi_slat_destroy(drakvuf->vmi, drakvuf->altp2m_idr))
            fprintf(stderr, "Altp2m view R %u destruction failed\n", drakvuf->altp2m_idr);
        if (drakvuf->altp2m_idrx && VMI_FAILURE == vmi_slat_destroy(drakvuf->vmi, drakvuf->altp2m_idrx))
            fprintf(stderr, "Altp2m view RX %u destruction failed\n", drakvuf->altp2m_idrx);
        if (VMI_FAILURE == vmi_slat_control(drakvuf->vmi, false))
            fprintf(stderr, "Failed to disable alternate SLAT\n");

        // clear the generic mem_event to speed up shutdown
        vmi_clear_event(drakvuf->vmi, &drakvuf->mem_event, NULL);
        vmi_destroy(drakvuf->vmi);
        drakvuf->vmi = NULL;
    }

    if (drakvuf->memaccess_lookup_gfn)
    {
        GHashTableIter i;
        gpointer key = NULL;
        struct wrapper* s = NULL;
        ghashtable_foreach(drakvuf->memaccess_lookup_gfn, i, key, s)
        {
            g_slist_free(s->traps);
            s->traps = NULL;
        }
        // gets freed later
    }

    if (drakvuf->breakpoint_lookup_gfn)
    {
        GHashTableIter i;
        gpointer key = NULL;
        GSList* list = NULL;
        ghashtable_foreach(drakvuf->breakpoint_lookup_gfn, i, key, list)
        {
            g_slist_free(list);
        }

        g_hash_table_destroy(drakvuf->breakpoint_lookup_gfn);
        drakvuf->breakpoint_lookup_gfn = NULL;
    }

    if (drakvuf->breakpoint_lookup_pa)
    {
        GHashTableIter i;
        gpointer key = NULL;
        struct wrapper* s = NULL;
        ghashtable_foreach(drakvuf->breakpoint_lookup_pa, i, key, s)
        {
            g_slist_free(s->traps);
        }

        g_hash_table_destroy(drakvuf->breakpoint_lookup_pa);
        drakvuf->breakpoint_lookup_pa = NULL;
    }

    if (drakvuf->remapped_gfns)
    {
        GHashTableIter i;
        gpointer key;
        struct remapped_gfn* remapped_gfn = NULL;
        ghashtable_foreach(drakvuf->remapped_gfns, i, key, remapped_gfn)
        {
            xen_decrease_reservation(drakvuf->xen, drakvuf->domID, &remapped_gfn->r);
        }

        g_hash_table_destroy(drakvuf->remapped_gfns);
        drakvuf->remapped_gfns = NULL;
    }

    for (GSList* l = drakvuf->free_shadow_pages; l; l = l->next)
    {
        struct remapped_gfn* remapped_gfn = (struct remapped_gfn*)l->data;
        xen_decrease_reservation(drakvuf->xen, drakvuf->domID, &remapped_gfn->r);
        free_remapped_gfn(remapped_gfn);
    }
    g_slist_free(drakvuf->free_shadow_pages);
    drakvuf->free_shadow_pages = NULL;
    drakvuf->free_shadow_count = 0;

    if (drakvuf->shadow_reclaim)
    {
        g_queue_free(drakvuf->shadow_reclaim);
        drakvuf->shadow_reclaim = NULL;
    }

    if (drakvuf->debug)
        g_slist_free(drakvuf->debug);
    if (drakvuf->cpuid)
        g_slist_free(drakvuf->cpuid);
    if (drakvuf->io)
        g_slist_free(drakvuf->io);
    if (drakvuf->cr3)
        g_slist_free(drakvuf->cr3);
    if (drakvuf->catchall_breakpoint)
        g_slist_free(drakvuf->catchall_breakpoint);
    if (drakvuf->memaccess_lookup_gfn)
        g_hash_table_destroy(drakvuf->memaccess_lookup_gfn);
    if (drakvuf->memaccess_lookup_trap)
        g_hash_table_destroy(drakvuf->memaccess_lookup_trap);
    if (drakvuf->breakpoint_lookup_trap)
        g_hash_table_destroy(drakvuf->breakpoint_lookup_trap);
    if (drakvuf->remove_traps)
        g_hash_table_destroy(drakvuf->remove_traps);
    if (drakvuf->injections_in_progress)
    {
        g_hash_table_destroy(drakvuf->injections_in_progress);
        g_hash_table_destroy(drakvuf->exclusive_injections); // created together
        g_hash_table_destroy(drakvuf->stack_call_chains);
    }

    drakvuf->debug = NULL;
    drakvuf->cpuid = NULL;
    drakvuf->io = NULL;
    drakvuf->cr3 = NULL;
    drakvuf->memaccess_lookup_gfn = NULL;
    drakvuf->breakpoint_lookup_trap = NULL;
    drakvuf->remove_traps = NULL;

    unsigned int i;
    for (i = 0; i < drakvuf->vcpus; i++)
    {
        if ( !drakvuf->step_event[i] )
            continue;

        if ( drakvuf->step_event[i]->data != drakvuf )
        {
            struct memcb_pass* pass = (struct memcb_pass*)drakvuf->step_event[i]->data;
            free_proc_data_priv_2(&pass->proc_data, &pass->attached_proc_data);
            g_slice_free(struct memcb_pass, pass);
        }

        g_free(drakvuf->step_event[i]);
        drakvuf->step_event[i] = NULL;
    }

    if (drakvuf->sink_page_gfn)
        xen_decrease_reservation(drakvuf->xen, drakvuf->domID, &drakvuf->sink_page_gfn);
    xen_set_maxmemkb(drakvuf->xen, drakvuf->domID, drakvuf->init_memsize);

    drakvuf->altp2m_idx = 0;
    drakvuf->altp2m_idr = 0;
    drakvuf->sink_page_gfn = 0;

    xen_resume(drakvuf->xen, drakvuf->domID);

    PRINT_DEBUG("close_vmi finished\n");
}
