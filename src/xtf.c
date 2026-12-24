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


/*
 * DRAKVUF XTF (Xen Test Framework) Host Harness
 *
 * Attaches to a paused/running XTF microVM (`xtf <domain>`) and drives guest
 * verification via CPUID hypercalls:
 *
 * 1. Core verification protocol (`0xdeadc000..0xdeadc0ff`, tests/drakvuf):
 *    Xen vm_event CPUID notifications reliably deliver `leaf` (EAX) and
 *    `subleaf` (ECX) without requiring full GPR capture on entry. We encode:
 *      - leaf    = 0xdeadc000 | ((cmd & 0xf) << 4) | (slot & 0xf)
 *      - subleaf = 32-bit command argument (PA, GFN, hit count, or failures)
 *    Host-to-guest results are returned in RAX/RBX via drakvuf_set_registers().
 *
 * 2. Legacy CI protocol (`0xdeadbeef`):
 *    Two-step handshake kept intact for backwards compatibility:
 *      - First 0xdeadbeef  -> arm BREAKPOINT at subleaf (guest test function PA)
 *      - Second 0xdeadbeef -> subleaf == 0 indicates pass; non-zero is failure
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <libvmi/libvmi.h>

#include <libdrakvuf/libdrakvuf.h>

#define MAX_BP_SLOTS  8
#define MAX_MEM_SLOTS 4

/* Command IDs encoded in bits [7:4] of CPUID leaf 0xdeadc0XX */
enum vmi_cmd_id
{
    CMD_GET_SHADOW_INFO = 1,  /* -> RAX: sink_page_gfn, RBX: first remapped_gfn */
    CMD_ADD_BP          = 2,  /* slot in leaf[3:0], PA in subleaf */
    CMD_DEL_BP          = 3,  /* slot in leaf[3:0] */
    CMD_GET_HITS        = 4,  /* slot in leaf[3:0] -> RAX: hit count */
    CMD_DONE            = 5,  /* failures in subleaf -> exit drakvuf_loop */
    CMD_SET_LAZY_DISARM = 6,  /* empty-hit threshold in subleaf (0 disables) */
    CMD_ADD_MEM_PRE_W   = 7,  /* slot in leaf[3:0], GFN in subleaf */
    CMD_ADD_MEM_POST_W  = 8,  /* slot in leaf[3:0], GFN in subleaf */
    CMD_DEL_MEM         = 9,  /* slot in leaf[3:0] */
    CMD_GET_MEM_DATA    = 10, /* slot in leaf[3:0] -> RAX: hits, RBX: last 32-bit value */
    CMD_ADD_CATCHALL    = 11, /* register CATCHALL_BREAKPOINT */
    CMD_DEL_CATCHALL    = 12, /* remove CATCHALL_BREAKPOINT */
    CMD_SET_BP_REDIRECT = 13, /* slot in leaf[3:0], target RIP in subleaf (0 clears) */
    CMD_GET_EXTRA_HITS  = 14, /* kind in leaf[3:0] -> RAX: hit count */
    CMD_CTL_EXTRA_TRAP  = 15, /* kind in leaf[3:0], 1=enable / 0=disable in subleaf */
    CMD_SET_BP_TTL      = 16, /* slot in leaf[3:0], (ah_mode << 16) | ttl in subleaf */
    CMD_GET_AH_HITS     = 17, /* slot in leaf[3:0] -> RAX: ah_cb hit count */
    CMD_SUBTEST_START   = 18, /* subtest id in leaf[3:0] */
    CMD_SUBTEST_END     = 19, /* subtest id in leaf[3:0], subtest failures in subleaf */
};

static const char* const subtest_names[] =
{
    "bp_stealth_and_shadow",
    "far_write_and_x_fallback",
    "cross_page_write",
    "doubletrap_and_reinject",
    "multi_bp_and_teardown",
    "lazy_disarm",
    "memaccess_pre_post",
    "reg_modify_and_catchall",
    "non_altp2m_traps",
    "api_hammering",
};
#define NUM_SUBTESTS (sizeof(subtest_names) / sizeof(subtest_names[0]))

enum extra_trap_kind
{
    EXTRA_CATCHALL = 0,
    EXTRA_CR3      = 1,
    EXTRA_CR4      = 2,
    EXTRA_MSR      = 3,
    EXTRA_DEBUG    = 4,
    EXTRA_IO       = 5,
    EXTRA_MAX      = 6,
};

static drakvuf_t drakvuf;
static unsigned int counter;
static int ret;
static bool breakpoint_called;

/* State for the 0xdeadc0XX core verification mode */
static bool core_mode;
static bool core_done;
static uint32_t core_failures;
static drakvuf_trap_t slot_traps[MAX_BP_SLOTS];
static bool slot_active[MAX_BP_SLOTS];
static uint32_t slot_hits[MAX_BP_SLOTS];
static addr_t slot_redirect[MAX_BP_SLOTS];
static uint32_t slot_ah_hits[MAX_BP_SLOTS];
static uint64_t slot_pending_ttl[MAX_BP_SLOTS];
static uint32_t slot_pending_ah_mode[MAX_BP_SLOTS];

static drakvuf_trap_t mem_traps[MAX_MEM_SLOTS];
static bool mem_active[MAX_MEM_SLOTS];
static uint32_t mem_hits[MAX_MEM_SLOTS];
static uint32_t mem_val[MAX_MEM_SLOTS];

static drakvuf_trap_t catchall_trap;
static bool catchall_active;
static uint32_t catchall_hits;

static drakvuf_trap_t extra_traps[EXTRA_MAX];
static bool extra_active[EXTRA_MAX];
static uint32_t extra_hits[EXTRA_MAX];

event_response_t cpuid_callback(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_info_t* info);
event_response_t breakpoint_callback(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_info_t* info);

drakvuf_trap_t cpuid_trap =
{
    .type = CPUID,
    .cb = cpuid_callback,
    .ttl = UNLIMITED_TTL
};

drakvuf_trap_t breakpoint_trap =
{
    .type = BREAKPOINT,
    .cb = breakpoint_callback,
    .ttl = UNLIMITED_TTL,
    .breakpoint.lookup_type = LOOKUP_NONE,
    .breakpoint.addr_type = ADDR_PA
};

static void close_handler(int sig)
{
    drakvuf_interrupt(drakvuf, sig);
}

static bool is_interrupted(drakvuf_t drakvuf, void* data __attribute__((unused)))
{
    return drakvuf_is_interrupted(drakvuf);
}

/* Legacy 0xdeadbeef breakpoint callback */
event_response_t breakpoint_callback(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_info_t* info)
{
    printf("Breakpoint callback @ 0x%lx!\n", info->regs->rip);
    breakpoint_called = true;
    return 0;
}

/*
 * Core breakpoint callback: increments per-slot hit counter and, if a redirect
 * target is configured, rewrites RIP/RAX via drakvuf_set_registers() to exercise
 * the avoid_singlestep path in libdrakvuf.
 */
static event_response_t core_bp_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    size_t slot = (size_t)info->trap->data;
    if ( slot >= MAX_BP_SLOTS )
        return 0;

    slot_hits[slot]++;
    if ( slot_redirect[slot] )
    {
        x86_registers_t regs = *info->regs;
        regs.rip = slot_redirect[slot];
        regs.rax = 0x7777;
        drakvuf_set_registers(drakvuf, info, &regs);
    }
    return 0;
}

static void core_bp_ah_callback(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_t* trap)
{
    size_t slot = (size_t)trap->data;
    if ( slot < MAX_BP_SLOTS )
        slot_ah_hits[slot]++;
}

/*
 * Core MEMACCESS callback (PRE or POST write): records the hit and reads the
 * 32-bit guest value at trap_pa so the guest can verify PRE sees the old value
 * and POST sees the newly written value.
 */
static event_response_t core_mem_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    size_t slot = (size_t)info->trap->data;
    if ( slot >= MAX_MEM_SLOTS )
        return 0;

    mem_hits[slot]++;
    uint32_t val = 0;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if ( VMI_SUCCESS == vmi_read_32_pa(vmi, info->trap_pa, &val) )
        mem_val[slot] = val;
    drakvuf_release_vmi(drakvuf);
    return 0;
}

static event_response_t core_catchall_callback(drakvuf_t drakvuf __attribute__((unused)), drakvuf_trap_info_t* info __attribute__((unused)))
{
    catchall_hits++;
    return 0;
}

static event_response_t core_extra_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    size_t kind = (size_t)info->trap->data;
    if ( kind >= EXTRA_MAX )
        return 0;

    extra_hits[kind]++;
    /* Xen IO monitor events are pre-execution; advance RIP past 2-byte inb/outb. */
    if ( kind == EXTRA_IO )
    {
        x86_registers_t regs = *info->regs;
        regs.rip += 2;
        drakvuf_set_registers(drakvuf, info, &regs);
    }
    return 0;
}

static void cmd_get_shadow_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
     * init_vmi() allocates sink_page_gfn at max_gpfn + 1 and the first
     * remapped shadow page at max_gpfn + 2.
     */
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    addr_t max_gpfn = vmi_get_max_physical_address(vmi) >> 12;
    drakvuf_release_vmi(drakvuf);

    x86_registers_t regs = *info->regs;
    regs.rax = max_gpfn + 1;
    regs.rbx = max_gpfn + 2;
    drakvuf_set_registers(drakvuf, info, &regs);
}

static void cmd_add_bp(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t slot, uint32_t addr)
{
    /*
     * Do not overwrite an active slot_traps[slot] while in_callback:
     * drakvuf_remove_trap() defers freeing until after cpuid_callback returns.
     */
    if ( slot >= MAX_BP_SLOTS || slot_active[slot] )
    {
        fprintf(stderr, "Invalid or active BP slot %u\n", slot);
        ret = 1;
        return;
    }

    uint64_t ttl = slot_pending_ttl[slot];
    uint32_t ah_mode = slot_pending_ah_mode[slot];
    slot_pending_ttl[slot] = UNLIMITED_TTL;
    slot_pending_ah_mode[slot] = 0;

    slot_hits[slot] = 0;
    slot_ah_hits[slot] = 0;
    slot_redirect[slot] = 0;
    slot_traps[slot] = (drakvuf_trap_t)
    {
        .type = BREAKPOINT,
        .cb = core_bp_callback,
        .ttl = ttl,
        .ah_cb = (ah_mode == 1) ? core_bp_ah_callback : NULL,
        .data = (void*)(size_t)slot,
        .breakpoint.lookup_type = LOOKUP_NONE,
        .breakpoint.addr_type = ADDR_PA,
        .breakpoint.dtb = info->regs->cr3,
        .breakpoint.addr = addr,
    };
    if ( drakvuf_add_trap(drakvuf, &slot_traps[slot]) )
        slot_active[slot] = true;
    else
    {
        fprintf(stderr, "Failed to add core BP slot %u at 0x%x\n", slot, addr);
        ret = 1;
    }
}

static void cmd_del_bp(drakvuf_t drakvuf, uint32_t slot)
{
    if ( slot < MAX_BP_SLOTS && slot_active[slot] )
    {
        drakvuf_remove_trap(drakvuf, &slot_traps[slot], NULL);
        slot_active[slot] = false;
    }
}

static void cmd_add_mem(drakvuf_t drakvuf, uint32_t cmd, uint32_t slot, uint32_t gfn)
{
    if ( slot >= MAX_MEM_SLOTS || mem_active[slot] )
    {
        fprintf(stderr, "Invalid/active MEM slot %u\n", slot);
        ret = 1;
        return;
    }

    mem_hits[slot] = 0;
    mem_val[slot] = 0;
    mem_traps[slot] = (drakvuf_trap_t)
    {
        .type = MEMACCESS,
        .cb = core_mem_callback,
        .ttl = UNLIMITED_TTL,
        .data = (void*)(size_t)slot,
        .memaccess.gfn = gfn,
        .memaccess.access = VMI_MEMACCESS_W,
        .memaccess.type = (cmd == CMD_ADD_MEM_PRE_W) ? PRE : POST,
    };
    if ( drakvuf_add_trap(drakvuf, &mem_traps[slot]) )
        mem_active[slot] = true;
    else
    {
        fprintf(stderr, "Failed to add MEM slot %u at gfn 0x%x\n", slot, gfn);
        ret = 1;
    }
}

static void cmd_ctl_catchall(drakvuf_t drakvuf, bool enable)
{
    if ( enable && !catchall_active )
    {
        catchall_hits = 0;
        catchall_trap = (drakvuf_trap_t)
        {
            .type = CATCHALL_BREAKPOINT,
            .cb = core_catchall_callback,
            .ttl = UNLIMITED_TTL,
        };
        if ( drakvuf_add_trap(drakvuf, &catchall_trap) )
            catchall_active = true;
        else
        {
            fprintf(stderr, "Failed to add CATCHALL_BREAKPOINT\n");
            ret = 1;
        }
    }
    else if ( !enable && catchall_active )
    {
        drakvuf_remove_trap(drakvuf, &catchall_trap, NULL);
        catchall_active = false;
    }
}

static bool init_extra_trap(uint32_t kind)
{
    extra_traps[kind] = (drakvuf_trap_t)
    {
        .cb = core_extra_callback,
        .ttl = UNLIMITED_TTL,
        .data = (void*)(size_t)kind,
    };
    switch ( kind )
    {
        case EXTRA_CR3:
            extra_traps[kind].type = REGISTER;
            extra_traps[kind].regaccess.type = CR3;
            return true;
        case EXTRA_CR4:
            extra_traps[kind].type = REGISTER;
            extra_traps[kind].regaccess.type = CR4;
            return true;
        case EXTRA_MSR:
            extra_traps[kind].type = REGISTER;
            extra_traps[kind].regaccess.type = MSR_ANY;
            extra_traps[kind].regaccess.msr = 0x175;
            return true;
        case EXTRA_DEBUG:
            extra_traps[kind].type = DEBUG;
            return true;
        case EXTRA_IO:
            extra_traps[kind].type = IO;
            return true;
        default:
            return false;
    }
}

static void cmd_ctl_extra_trap(drakvuf_t drakvuf, uint32_t kind, bool enable)
{
    if ( kind == EXTRA_CATCHALL || kind >= EXTRA_MAX )
        return;

    if ( enable && !extra_active[kind] )
    {
        extra_hits[kind] = 0;
        if ( init_extra_trap(kind) && drakvuf_add_trap(drakvuf, &extra_traps[kind]) )
            extra_active[kind] = true;
        else
        {
            fprintf(stderr, "Failed to add extra trap kind %u\n", kind);
            ret = 1;
        }
    }
    else if ( !enable && extra_active[kind] )
    {
        drakvuf_remove_trap(drakvuf, &extra_traps[kind], NULL);
        extra_active[kind] = false;
    }
}

static void handle_core_cmd(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    core_mode = true;
    uint32_t cmd = (info->cpuid->leaf >> 4) & 0xffu;
    uint32_t arg1 = info->cpuid->leaf & 0xfu;
    uint32_t arg2 = info->cpuid->subleaf;
    x86_registers_t regs = *info->regs;

    switch ( cmd )
    {
        case CMD_GET_SHADOW_INFO:
            cmd_get_shadow_info(drakvuf, info);
            break;
        case CMD_ADD_BP:
            cmd_add_bp(drakvuf, info, arg1, arg2);
            break;
        case CMD_DEL_BP:
            cmd_del_bp(drakvuf, arg1);
            break;
        case CMD_GET_HITS:
            regs.rax = (arg1 < MAX_BP_SLOTS) ? slot_hits[arg1] : 0;
            drakvuf_set_registers(drakvuf, info, &regs);
            break;
        case CMD_SET_LAZY_DISARM:
            drakvuf_set_lazy_disarm(drakvuf, arg2);
            break;
        case CMD_ADD_MEM_PRE_W:
        case CMD_ADD_MEM_POST_W:
            cmd_add_mem(drakvuf, cmd, arg1, arg2);
            break;
        case CMD_DEL_MEM:
            if ( arg1 < MAX_MEM_SLOTS && mem_active[arg1] )
            {
                drakvuf_remove_trap(drakvuf, &mem_traps[arg1], NULL);
                mem_active[arg1] = false;
            }
            break;
        case CMD_GET_MEM_DATA:
            regs.rax = (arg1 < MAX_MEM_SLOTS) ? mem_hits[arg1] : 0;
            regs.rbx = (arg1 < MAX_MEM_SLOTS) ? mem_val[arg1] : 0;
            drakvuf_set_registers(drakvuf, info, &regs);
            break;
        case CMD_ADD_CATCHALL:
        case CMD_DEL_CATCHALL:
            cmd_ctl_catchall(drakvuf, cmd == CMD_ADD_CATCHALL);
            break;
        case CMD_SET_BP_REDIRECT:
            if ( arg1 < MAX_BP_SLOTS )
                slot_redirect[arg1] = arg2;
            break;
        case CMD_GET_EXTRA_HITS:
            if ( arg1 == EXTRA_CATCHALL )
                regs.rax = catchall_hits;
            else
                regs.rax = (arg1 < EXTRA_MAX) ? extra_hits[arg1] : 0;
            drakvuf_set_registers(drakvuf, info, &regs);
            break;
        case CMD_CTL_EXTRA_TRAP:
            cmd_ctl_extra_trap(drakvuf, arg1, arg2 != 0);
            break;
        case CMD_SET_BP_TTL:
            if ( arg1 < MAX_BP_SLOTS )
            {
                slot_pending_ttl[arg1] = arg2 & 0xffffu;
                slot_pending_ah_mode[arg1] = (arg2 >> 16) & 0xffffu;
            }
            break;
        case CMD_GET_AH_HITS:
            regs.rax = (arg1 < MAX_BP_SLOTS) ? slot_ah_hits[arg1] : 0;
            drakvuf_set_registers(drakvuf, info, &regs);
            break;
        case CMD_SUBTEST_START:
        {
            const char* name = (arg1 < NUM_SUBTESTS) ? subtest_names[arg1] : "unknown";
            printf("[XTF %u/%zu] Running: %s\n", arg1 + 1, NUM_SUBTESTS, name);
            fflush(stdout);
            break;
        }
        case CMD_SUBTEST_END:
        {
            const char* name = (arg1 < NUM_SUBTESTS) ? subtest_names[arg1] : "unknown";
            if ( arg2 == 0 )
                printf("[XTF %u/%zu] PASS: %s\n", arg1 + 1, NUM_SUBTESTS, name);
            else
                printf("[XTF %u/%zu] FAIL: %s (%u failures)\n", arg1 + 1, NUM_SUBTESTS, name, arg2);
            fflush(stdout);
            break;
        }
        case CMD_DONE:
            core_done = true;
            core_failures = arg2;
            if ( core_failures )
            {
                printf("DRAKVUF XTF TEST: FAILURE (%u failures)\n", core_failures);
                ret = 1;
            }
            else
                printf("DRAKVUF XTF TEST: SUCCESS\n");
            drakvuf_remove_trap(drakvuf, info->trap, NULL);
            drakvuf_interrupt(drakvuf, 1);
            break;
        default:
            fprintf(stderr, "Unknown core XTF cmd %u\n", cmd);
            ret = 1;
            break;
    }
}

event_response_t cpuid_callback(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    if ( (info->cpuid->leaf & 0xfffff000u) == 0xdeadc000u )
    {
        handle_core_cmd(drakvuf, info);
        return 0;
    }

    printf("CPUID leaf 0x%x subleaf 0x%x\n", info->cpuid->leaf, info->cpuid->subleaf);

    /* Guard against non-0xdeadbeef CPUID leaves while counter == 1 */
    if ( info->cpuid->leaf != 0xdeadbeef )
        return 0;

    counter = counter + 1;

    if ( counter == 1 )
    {
        breakpoint_trap.breakpoint.dtb = info->regs->cr3;
        breakpoint_trap.breakpoint.addr = info->cpuid->subleaf;

        if ( drakvuf_add_trap(drakvuf, &breakpoint_trap) )
            printf("Breakpoint activated at 0x%x\n", info->cpuid->subleaf);
        else
            printf("Failed to add breakpoint!\n");
    }
    else if ( counter == 2 )
    {
        if ( info->cpuid->subleaf )
        {
            printf("DRAKVUF XTF TEST: FAILURE (legacy test %u)\n", info->cpuid->subleaf);
            ret = 1;
        }
        else
            printf("DRAKVUF XTF TEST: SUCCESS\n");

        drakvuf_remove_trap(drakvuf, info->trap, NULL);
        drakvuf_interrupt(drakvuf, 1);
    }

    return 0;
}

static bool parse_args(int argc, char** argv, bool* fast_singlestep, uint64_t* traps_ttl, const char** domain)
{
    for ( int i = 1; i < argc; i++ )
    {
        if ( strcmp(argv[i], "--fast-singlestep") == 0 )
            *fast_singlestep = true;
        else if ( strcmp(argv[i], "--traps-ttl") == 0 && i + 1 < argc )
            *traps_ttl = strtoull(argv[++i], NULL, 0);
        else if ( !*domain )
            *domain = argv[i];
        else
            return false;
    }
    return *domain != NULL;
}

static void cleanup_core_traps(drakvuf_t drakvuf)
{
    for ( unsigned int i = 0; i < MAX_BP_SLOTS; i++ )
        cmd_del_bp(drakvuf, i);

    for ( unsigned int i = 0; i < MAX_MEM_SLOTS; i++ )
    {
        if ( mem_active[i] )
        {
            drakvuf_remove_trap(drakvuf, &mem_traps[i], NULL);
            mem_active[i] = false;
        }
    }

    cmd_ctl_catchall(drakvuf, false);

    for ( unsigned int i = 0; i < EXTRA_MAX; i++ )
        cmd_ctl_extra_trap(drakvuf, i, false);
}

int main(int argc, char** argv)
{
    bool fast_singlestep = false;
    uint64_t traps_ttl = 5;
    const char* domain = NULL;

    if ( !parse_args(argc, argv, &fast_singlestep, &traps_ttl, &domain) )
    {
        printf("Usage: %s [--fast-singlestep] [--traps-ttl <N>] <domain>\n", argv[0]);
        return 1;
    }

    if ( !drakvuf_init(&drakvuf, domain, NULL, NULL, true, 0, fast_singlestep, traps_ttl, NULL, true, false) )
    {
        fprintf(stderr, "Failed to initialize on domain %s\n", domain);
        return 1;
    }

    /* for a clean exit */
    struct sigaction act;
    act.sa_handler = close_handler;
    act.sa_flags = 0;
    sigemptyset(&act.sa_mask);
    sigaction(SIGHUP, &act, NULL);
    sigaction(SIGTERM, &act, NULL);
    sigaction(SIGINT, &act, NULL);
    sigaction(SIGALRM, &act, NULL);

    printf("DRAKVUF initialized\n");

    if ( drakvuf_add_trap(drakvuf, &cpuid_trap) )
    {
        printf("CPUID trap registered on %s (fast_singlestep=%d)\n", domain, fast_singlestep);
        drakvuf_loop(drakvuf, is_interrupted, NULL);
    }
    else
        printf("CPUID trap NOT registered on %s\n", domain);

    if ( core_mode )
        cleanup_core_traps(drakvuf);
    else
        drakvuf_remove_trap(drakvuf, &breakpoint_trap, NULL);

    drakvuf_resume(drakvuf);
    drakvuf_close(drakvuf, 0);

    if ( core_mode && (!core_done || core_failures) )
    {
        printf("DRAKVUF XTF TEST: FAILURE\n");
        ret = 1;
    }
    else if ( !core_mode && (!breakpoint_called || counter != 2) )
    {
        printf("DRAKVUF XTF TEST: FAILURE\n");
        ret = 1;
    }

    return ret;
}
