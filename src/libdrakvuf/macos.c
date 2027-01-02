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
#include <string.h>
#include <stdio.h>
#include <glib.h>

#include "private.h"
#include "macos.h"
#include "macos-offsets.h"
#include "macos-offsets-map.h"

/* VM_MIN_KERNEL_ADDRESS of x86_64 xnu: every kernel pointer is above it. */
#define MACOS_MIN_KERNEL_ADDRESS 0xffffff8000000000ULL
#define MACOS_MAX_USER_ADDRESS 0x0000800000000000ULL
/* <mach/shared_region.h>: where every process has the system libraries and their variables */
#define MACOS_SHARED_REGION_BASE 0x00007ff800000000ULL
#define MACOS_SHARED_REGION_SIZE 0x00000007fe000000ULL
/* Bound on the walk of allproc, far above what a guest can hold. */
#define MACOS_MAX_PROCESSES 0x10000
/* Bound on the depth of a path. */
#define MACOS_MAX_PATH_DEPTH 256
#define MACOS_MAX_PATH_SIZE 8192
/* PATH_MAX: the longest path, and longer than the name of a file or of a process */
#define MACOS_MAX_STRING 1024
/* vnode v_flag: root of its filesystem; target of a firmlink */
#define MACOS_VROOT 0x000001
#define MACOS_VFMLINKTARGET 0x20000000
/* Bound on the argument and environment strings of a process (the kernel's ARG_MAX) */
#define MACOS_ARG_MAX (1024 * 1024)
/* Bounds on what is read of a Mach-O image */
#define MACOS_MAX_IMAGES 8192
#define MACOS_MAX_NAMESAKES 8
#define MACOS_MAX_LOAD_COMMANDS_SIZE 0x10000
#define MACOS_MAX_EXPORT_TRIE_SIZE (16 * 1024 * 1024)

/*
 * Kernel memory is read through the kernel's own page tables rather than the CR3 of
 * the trap: with a vCPU in userspace that is the task's user page table (pm_ucr3),
 * which maps none of it.
 */
static bool kernel_read_addr(drakvuf_t drakvuf, addr_t addr, addr_t* value)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = drakvuf->kpgd,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read_addr(drakvuf->vmi, &ctx, value);
}

static bool kernel_read_32(drakvuf_t drakvuf, addr_t addr, uint32_t* value)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = drakvuf->kpgd,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read_32(drakvuf->vmi, &ctx, value);
}

static bool kernel_read_64(drakvuf_t drakvuf, addr_t addr, uint64_t* value)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = drakvuf->kpgd,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read_64(drakvuf->vmi, &ctx, value);
}

static char* kernel_read_str(drakvuf_t drakvuf, addr_t addr)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = drakvuf->kpgd,
        .addr = addr
    );

    return read_str_bounded(drakvuf->vmi, &ctx, MACOS_MAX_STRING);
}

addr_t macos_get_current_thread(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
     * The kernel keeps the cpu_data_t of the running CPU at its GS base. In userspace,
     * and in the few kernel instructions that run before swapgs, it is in the shadow
     * GS instead.
     */
    addr_t gs_base = info->regs->gs_base >= MACOS_MIN_KERNEL_ADDRESS ? info->regs->gs_base : info->regs->shadow_gs;
    addr_t thread = 0;

    if ( gs_base < MACOS_MIN_KERNEL_ADDRESS )
        return 0;

    if ( !kernel_read_addr(drakvuf, gs_base + drakvuf->offsets[MACOS_CPU_DATA_CPU_ACTIVE_THREAD], &thread) )
        return 0;

    return thread >= MACOS_MIN_KERNEL_ADDRESS ? thread : 0;
}

addr_t macos_get_thread_pointer(const x86_registers_t* regs)
{
    /* In the kernel the thread pointer of userspace is in the shadow GS */
    return regs->gs_base >= MACOS_MIN_KERNEL_ADDRESS ? regs->shadow_gs : regs->gs_base;
}

bool macos_next_switch_is_seen(const x86_registers_t* regs)
{
    addr_t self = macos_get_thread_pointer(regs);

    return self && (self < MACOS_SHARED_REGION_BASE || self - MACOS_SHARED_REGION_BASE >= MACOS_SHARED_REGION_SIZE);
}

addr_t macos_get_current_process(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /* current_proc(): thread->t_tro->tro_proc */
    addr_t thread = macos_get_current_thread(drakvuf, info);
    addr_t thread_ro = 0;
    addr_t process = 0;

    if ( !thread )
        return 0;

    if ( !kernel_read_addr(drakvuf, thread + drakvuf->offsets[MACOS_THREAD_T_TRO], &thread_ro) || thread_ro < MACOS_MIN_KERNEL_ADDRESS )
        return 0;

    if ( !kernel_read_addr(drakvuf, thread_ro + drakvuf->offsets[MACOS_THREAD_RO_TRO_PROC], &process) )
        return 0;

    if ( process >= MACOS_MIN_KERNEL_ADDRESS )
        return process;

    /*
     * A thread of a process that is exiting no longer points to it, but still has its
     * task, which is allocated right behind the proc.
     */
    addr_t task = 0;
    if ( drakvuf->offsets[MACOS_THREAD_RO_TRO_TASK] &&
        kernel_read_addr(drakvuf, thread_ro + drakvuf->offsets[MACOS_THREAD_RO_TRO_TASK], &task) && task >= MACOS_MIN_KERNEL_ADDRESS )
        return task - drakvuf->sizes[MACOS_SIZE_PROC];

    return 0;
}

/*
 * The path of a vnode, rebuilt as the kernel's build_path() does: the name of each
 * vnode, then of its parent, up to the root of its volume, then on from the directory
 * the volume is mounted on. A firmlink target (/System/Volumes/Data/Users) is named
 * after its firmlink (/Users).
 */
/*
 * Where the walk goes instead of the vnode: the vnode a volume root is mounted on, or the firmlink
 * of a firmlink target. Returns false when the walk must stop, *root telling whether it is at the
 * root, and *next = 0 when the vnode itself is to be named.
 */
static bool macos_vnode_redirect(drakvuf_t drakvuf, addr_t vnode, uint32_t flags, addr_t* next, bool* root)
{
    *next = 0;

    if ( flags & MACOS_VROOT )
    {
        addr_t mount = 0;
        if ( !drakvuf->offsets[MACOS_VNODE_V_MOUNT] ||
            !kernel_read_addr(drakvuf, vnode + drakvuf->offsets[MACOS_VNODE_V_MOUNT], &mount) || mount < MACOS_MIN_KERNEL_ADDRESS )
            return false;
        if ( !kernel_read_addr(drakvuf, mount + drakvuf->offsets[MACOS_MOUNT_MNT_VNODECOVERED], next) )
            return false;
        /* The root of the root volume covers nothing: the walk is over */
        *root = *next < MACOS_MIN_KERNEL_ADDRESS;
        return !*root;
    }

    addr_t link = 0;
    uint32_t link_flags = 0;
    if ( (flags & MACOS_VFMLINKTARGET) && drakvuf->offsets[MACOS_VNODE_V_FMLINK] &&
        kernel_read_addr(drakvuf, vnode + drakvuf->offsets[MACOS_VNODE_V_FMLINK], &link) && link >= MACOS_MIN_KERNEL_ADDRESS &&
        kernel_read_32(drakvuf, link + drakvuf->offsets[MACOS_VNODE_V_FLAG], &link_flags) && !(link_flags & MACOS_VFMLINKTARGET) )
        *next = link;

    return true;
}

/* Puts "/<name of the vnode>" in front of the path. */
static bool macos_prepend_vnode_name(drakvuf_t drakvuf, addr_t vnode, GString* path)
{
    addr_t name_addr = 0;
    if ( !kernel_read_addr(drakvuf, vnode + drakvuf->offsets[MACOS_VNODE_V_NAME], &name_addr) || name_addr < MACOS_MIN_KERNEL_ADDRESS )
        return false;

    char* name = kernel_read_str(drakvuf, name_addr);
    if ( !name )
        return false;

    g_string_prepend(path, name);
    g_string_prepend_c(path, '/');
    g_free(name);
    return true;
}

/*
 * "..." stands for the beginning of a path that could not be read, or that is over the bounds. *unread
 * is set in the first case: the same walk may go further another time.
 */
static char* macos_vnode_path(drakvuf_t drakvuf, addr_t vnode, bool* unread)
{
    bool root = false;
    *unread = false;
    if ( !drakvuf->offsets[MACOS_VNODE_V_NAME] || !drakvuf->offsets[MACOS_VNODE_V_PARENT] )
        return NULL;

    GString* path = g_string_new(NULL);

    for (unsigned int i = 0; !root && !*unread && i < MACOS_MAX_PATH_DEPTH && path->len < MACOS_MAX_PATH_SIZE; i++)
    {
        uint32_t flags = 0;
        addr_t next = 0;

        if ( vnode < MACOS_MIN_KERNEL_ADDRESS ||
            !kernel_read_32(drakvuf, vnode + drakvuf->offsets[MACOS_VNODE_V_FLAG], &flags) ||
            !macos_vnode_redirect(drakvuf, vnode, flags, &next, &root) )
            *unread = !root;
        else if ( next )
            vnode = next;
        else
            *unread = !macos_prepend_vnode_name(drakvuf, vnode, path) ||
                !kernel_read_addr(drakvuf, vnode + drakvuf->offsets[MACOS_VNODE_V_PARENT], &vnode);
    }

    if ( !root )
        g_string_prepend(path, "...");
    else if ( !path->len )
        g_string_assign(path, "/");

    return g_string_free(path, FALSE);
}

char* macos_get_filepath_from_vnode(drakvuf_t drakvuf, addr_t vnode)
{
    bool unread = false;
    return macos_vnode_path(drakvuf, vnode, &unread);
}

/*
 * The path of a process is asked for at every trap, and rebuilding it reads a dozen vnodes.
 * It is kept per proc for as long as the proc has the same PID and the same executable:
 * the proc holds a reference on that vnode, so its address cannot become another file's.
 * A running executable that is renamed, or a directory above it, is the one change this does not see.
 */
#define MACOS_PATH_CACHE_MAX 4096

typedef struct
{
    addr_t vnode;
    vmi_pid_t pid;
    char* path;
} macos_cached_path_t;

static void macos_cached_path_free(gpointer data)
{
    macos_cached_path_t* entry = (macos_cached_path_t*)data;
    g_free(entry->path);
    g_free(entry);
}

static char* macos_get_process_path(drakvuf_t drakvuf, addr_t process_base)
{
    addr_t vnode = 0;
    vmi_pid_t pid = -1;

    if ( !drakvuf->offsets[MACOS_PROC_P_TEXTVP] )
        return NULL;

    if ( !kernel_read_addr(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_TEXTVP], &vnode) || vnode < MACOS_MIN_KERNEL_ADDRESS )
        return NULL;

    if ( !macos_get_process_pid(drakvuf, process_base, &pid) )
        return NULL;

    if ( !drakvuf->macos_path_cache )
        drakvuf->macos_path_cache = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, macos_cached_path_free);

    macos_cached_path_t* entry = (macos_cached_path_t*)g_hash_table_lookup(drakvuf->macos_path_cache, &process_base);
    if ( entry && entry->vnode == vnode && entry->pid == pid )
        return g_strdup(entry->path);

    bool unread = false;
    char* path = macos_vnode_path(drakvuf, vnode, &unread);
    if ( !path || !path[1] || !strcmp(path, "...") )
    {
        g_free(path);
        return NULL;
    }

    if ( unread )
        return path;

    if ( g_hash_table_size(drakvuf->macos_path_cache) >= MACOS_PATH_CACHE_MAX )
        g_hash_table_remove_all(drakvuf->macos_path_cache);

    entry = (macos_cached_path_t*)g_malloc0(sizeof(macos_cached_path_t));
    entry->vnode = vnode;
    entry->pid = pid;
    entry->path = g_strdup(path);
    g_hash_table_replace(drakvuf->macos_path_cache, g_memdup_compat(&process_base, sizeof(process_base)), entry);

    return path;
}

char* macos_get_process_name(drakvuf_t drakvuf, addr_t process_base, bool fullpath)
{
    /* The full path is that of the executable's vnode, p_textvp. */
    if ( fullpath )
    {
        char* path = macos_get_process_path(drakvuf, process_base);
        if ( path )
            return path;
    }

    /* p_name holds up to 32 characters of the executable's name, p_comm only 16. */
    char* name = kernel_read_str(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_NAME]);
    if ( name && name[0] )
        return name;

    g_free(name);
    return kernel_read_str(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_COMM]);
}

char* macos_get_current_process_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, bool fullpath)
{
    addr_t process_base = macos_get_current_process(drakvuf, info);
    if ( !process_base )
        return NULL;

    return macos_get_process_name(drakvuf, process_base, fullpath);
}

bool macos_get_process_pid(drakvuf_t drakvuf, addr_t process_base, vmi_pid_t* pid)
{
    return kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_PID], (uint32_t*)pid);
}

bool macos_get_process_unique_ids(drakvuf_t drakvuf, addr_t process_base, uint64_t* id, uint64_t* parent_id)
{
    addr_t proc_ro = 0;

    return kernel_read_addr(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_PROC_RO], &proc_ro) &&
        proc_ro >= MACOS_MIN_KERNEL_ADDRESS &&
        kernel_read_64(drakvuf, proc_ro + drakvuf->offsets[MACOS_PROC_RO_P_UNIQUEID], id) &&
        kernel_read_64(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_PUNIQUEID], parent_id);
}

bool macos_get_process_ppid(drakvuf_t drakvuf, addr_t process_base, vmi_pid_t* ppid)
{
    return kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_PPID], (uint32_t*)ppid);
}

int64_t macos_get_process_userid(drakvuf_t drakvuf, addr_t process_base)
{
    uint32_t uid;
    if ( !kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_UID], &uid) )
        return -1;

    return uid;
}

int64_t macos_get_current_process_userid(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    addr_t process_base = macos_get_current_process(drakvuf, info);
    if ( !process_base )
        return -1;

    return macos_get_process_userid(drakvuf, process_base);
}

bool macos_get_current_thread_id(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t* thread_id)
{
    /* thread_id is the 64-bit system-wide thread identifier; the low half is what fits here. */
    addr_t thread = macos_get_current_thread(drakvuf, info);
    if ( !thread )
        return false;

    return kernel_read_32(drakvuf, thread + drakvuf->offsets[MACOS_THREAD_THREAD_ID], thread_id);
}

bool macos_get_process_data(drakvuf_t drakvuf, addr_t process_base, proc_data_priv_t* proc_data)
{
    proc_data->base_addr = process_base;

    if ( !process_base )
        return false;

    if ( !macos_get_process_pid(drakvuf, process_base, &proc_data->pid) )
        return false;

    proc_data->name = macos_get_process_name(drakvuf, process_base, true);

    if ( !macos_get_process_ppid(drakvuf, process_base, &proc_data->ppid) )
    {
        PRINT_DEBUG("Failed to gather info for %s:%d\n", proc_data->name ?: "(unknown)", proc_data->pid);
        return false;
    }

    proc_data->userid = drakvuf->get_userid ? macos_get_process_userid(drakvuf, process_base) : 0;
    proc_data->tid = 0;
    return true;
}

bool macos_get_process_tid(drakvuf_t drakvuf, addr_t process_base, uint32_t* tid)
{
    /* The first thread on the task's queue of threads, whose links point to the threads themselves */
    addr_t task = process_base + drakvuf->sizes[MACOS_SIZE_PROC];
    addr_t head = task + drakvuf->offsets[MACOS_TASK_THREADS];
    addr_t first = 0;

    if ( !drakvuf->offsets[MACOS_TASK_THREADS] )
        return false;

    if ( !kernel_read_addr(drakvuf, head, &first) || first < MACOS_MIN_KERNEL_ADDRESS || first == head )
        return false;

    return kernel_read_32(drakvuf, first + drakvuf->offsets[MACOS_THREAD_THREAD_ID], tid);
}

bool macos_get_process_pgid(drakvuf_t drakvuf, addr_t process_base, uint32_t* pgid)
{
    if ( !drakvuf->offsets[MACOS_PROC_P_PGRPID] )
        return false;

    return kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_PGRPID], pgid);
}

bool macos_get_process_dtb(drakvuf_t drakvuf, addr_t process_base, addr_t* dtb)
{
    /*
     * The task is allocated right behind its proc (proc_get_task_raw()), then
     * task->map->pmap->pm_cr3: the page table that maps both the task and the kernel.
     */
    addr_t task = process_base + drakvuf->sizes[MACOS_SIZE_PROC];
    addr_t map = 0;
    addr_t pmap = 0;

    if ( !kernel_read_addr(drakvuf, task + drakvuf->offsets[MACOS_TASK_MAP], &map) || map < MACOS_MIN_KERNEL_ADDRESS )
        return false;

    if ( !kernel_read_addr(drakvuf, map + drakvuf->offsets[MACOS_VM_MAP_PMAP], &pmap) || pmap < MACOS_MIN_KERNEL_ADDRESS )
        return false;

    return kernel_read_addr(drakvuf, pmap + drakvuf->offsets[MACOS_PMAP_PM_CR3], dtb) && *dtb;
}

bool macos_enumerate_processes(drakvuf_t drakvuf, void (*visitor_func)(drakvuf_t drakvuf, addr_t process, void* visitor_ctx), void* visitor_ctx)
{
    /* allproc is a LIST_HEAD of proc, linked through p_list.le_next */
    addr_t allproc = 0;
    addr_t process = 0;

    if ( VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, "allproc", &allproc) )
        return false;

    if ( !kernel_read_addr(drakvuf, allproc, &process) )
        return false;

    for (unsigned int i = 0; process >= MACOS_MIN_KERNEL_ADDRESS && i < MACOS_MAX_PROCESSES; i++)
    {
        visitor_func(drakvuf, process, visitor_ctx);

        if ( !kernel_read_addr(drakvuf, process + drakvuf->offsets[MACOS_PROC_P_LIST], &process) )
            return false;
    }

    return true;
}

bool macos_find_process(drakvuf_t drakvuf, vmi_pid_t find_pid, const char* find_procname, addr_t* process_addr)
{
    addr_t allproc = 0;
    addr_t process = 0;

    if ( VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, "allproc", &allproc) || !kernel_read_addr(drakvuf, allproc, &process) )
        return false;

    for (unsigned int i = 0; process >= MACOS_MIN_KERNEL_ADDRESS && i < MACOS_MAX_PROCESSES; i++)
    {
        vmi_pid_t pid = -1;
        bool found = macos_get_process_pid(drakvuf, process, &pid) && (find_pid == ~0 || pid == find_pid);

        if ( found && find_procname )
        {
            char* name = macos_get_process_name(drakvuf, process, strchr(find_procname, '/') != NULL);
            found = name && !strcmp(name, find_procname);
            g_free(name);
        }

        if ( found )
        {
            *process_addr = process;
            return true;
        }

        if ( !kernel_read_addr(drakvuf, process + drakvuf->offsets[MACOS_PROC_P_LIST], &process) )
            return false;
    }

    return false;
}

/* Memory of a process, page by page: what is not in memory reads as zeroes. */
static size_t user_read(drakvuf_t drakvuf, addr_t dtb, addr_t addr, size_t size, uint8_t* buffer)
{
    size_t done = 0;
    size_t got = 0;

    memset(buffer, 0, size);

    while (done < size)
    {
        size_t chunk = VMI_PS_4KB - ((addr + done) & (VMI_PS_4KB - 1));
        if ( chunk > size - done )
            chunk = size - done;

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = dtb,
            .addr = addr + done
        );

        if ( VMI_SUCCESS == vmi_read(drakvuf->vmi, &ctx, chunk, buffer + done, NULL) )
            got += chunk;

        done += chunk;
    }

    return got;
}

/*
 * The strings the kernel copied to the top of the stack when the program was started,
 * the area sysctl(KERN_PROCARGS2) returns: the path of the executable, padding, the
 * arguments, the environment, then the strings meant for dyld. It ends at user_stack
 * and is p_argslen long. Returns the area, NUL-terminated, and the index of argv[0].
 */
static char* macos_read_process_strings(drakvuf_t drakvuf, addr_t process_base, size_t* size, size_t* args, int* argc)
{
    uint32_t length = 0;
    uint32_t count = 0;
    uint64_t user_stack = 0;
    addr_t dtb = 0;

    if ( !drakvuf->offsets[MACOS_PROC_P_ARGC] || !drakvuf->offsets[MACOS_PROC_USER_STACK] )
        return NULL;

    if ( !kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_ARGSLEN], &length) ||
        !kernel_read_32(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_P_ARGC], &count) ||
        !kernel_read_64(drakvuf, process_base + drakvuf->offsets[MACOS_PROC_USER_STACK], &user_stack) )
        return NULL;

    if ( !length || length > MACOS_ARG_MAX || user_stack <= length || !macos_get_process_dtb(drakvuf, process_base, &dtb) )
        return NULL;

    char* strings = (char*)g_try_malloc0(length + 1);
    if ( !strings )
        return NULL;

    if ( !user_read(drakvuf, dtb, user_stack - length, length, (uint8_t*)strings) )
    {
        g_free(strings);
        return NULL;
    }

    /* Skip the path of the executable and the padding behind it */
    size_t start = strlen(strings);
    while (start < length && !strings[start])
        start++;

    *size = length;
    *args = start;
    *argc = (int)count;
    return strings;
}

char* macos_get_process_commandline(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t process_base)
{
    (void)info;

    size_t size = 0;
    size_t offset = 0;
    int argc = 0;
    char* strings = macos_read_process_strings(drakvuf, process_base, &size, &offset, &argc);
    if ( !strings )
        return NULL;

    GString* cmdline = g_string_new(NULL);
    for (int i = 0; i < argc && offset < size; i++)
    {
        if ( i )
            g_string_append_c(cmdline, ' ');
        g_string_append(cmdline, strings + offset);
        offset += strlen(strings + offset) + 1;
    }

    g_free(strings);
    return g_string_free(cmdline, FALSE);
}

bool macos_get_current_process_environ(drakvuf_t drakvuf, drakvuf_trap_info_t* info, GHashTable** environ)
{
    size_t size = 0;
    size_t offset = 0;
    int argc = 0;
    char* strings = macos_read_process_strings(drakvuf, info->proc_data.base_addr, &size, &offset, &argc);
    if ( !strings )
        return false;

    for (int i = 0; i < argc && offset < size; i++)
        offset += strlen(strings + offset) + 1;

    /*
     * The environment ends where the strings for dyld start, the first of which is pfz=. The padding
     * between the two is there only when it is needed for their alignment.
     */
    *environ = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    while (offset < size && strings[offset] && strncmp(strings + offset, "pfz=0x", 6))
    {
        gchar** var_kv = g_strsplit(strings + offset, "=", 2);
        if ( var_kv[0] )
            g_hash_table_insert(*environ, g_strdup(var_kv[0]), g_strdup(var_kv[1] ? var_kv[1] : ""));
        g_strfreev(var_kv);
        offset += strlen(strings + offset) + 1;
    }

    g_free(strings);
    return true;
}

const kernel_version_t* macos_get_kernel_version(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    (void)info;

    /* xnu's version_major, version_minor and version_revision: the Darwin version, 25.x for macOS 26 */
    if ( !drakvuf->kernel_ver_initialized )
    {
        static const char* names[3] = { "version_major", "version_minor", "version_revision" };
        uint32_t values[3] = { 0 };

        for (int i = 0; i < 3; i++)
        {
            addr_t addr = 0;
            if ( VMI_FAILURE == vmi_translate_ksym2v(drakvuf->vmi, names[i], &addr) || !kernel_read_32(drakvuf, addr, &values[i]) )
                return NULL;
        }

        drakvuf->kernel_ver.major = (int)values[0];
        drakvuf->kernel_ver.minor = (int)values[1];
        drakvuf->kernel_ver.patch = (int)values[2];
        drakvuf->kernel_ver_initialized = true;
    }

    return &drakvuf->kernel_ver;
}

/*
 * User-mode symbols. dyld keeps the list of the images of a process in the
 * dyld_all_image_infos structure, whose address the kernel has in the task:
 *   struct dyld_all_image_infos { uint32_t version; uint32_t infoArrayCount; const struct dyld_image_info* infoArray; ... }
 *   struct dyld_image_info      { const struct mach_header* imageLoadAddress; const char* imageFilePath; uintptr_t imageFileModDate; }
 * An image exports its symbols through a prefix tree in its __LINKEDIT segment.
 */
#define MACHO_MAGIC_64              0xfeedfacf
#define MACHO_LC_SEGMENT_64         0x19
#define MACHO_LC_DYLD_INFO          0x22
#define MACHO_LC_DYLD_INFO_ONLY     0x80000022
#define MACHO_LC_DYLD_EXPORTS_TRIE  0x80000033
#define MACHO_EXPORT_FLAGS_REEXPORT 0x08

static bool read_uleb128(const uint8_t* data, size_t size, size_t* pos, uint64_t* value)
{
    uint64_t result = 0;
    for (unsigned int shift = 0; *pos < size && shift < 64; shift += 7)
    {
        uint8_t byte = data[(*pos)++];
        result |= (uint64_t)(byte & 0x7f) << shift;
        if ( !(byte & 0x80) )
        {
            *value = result;
            return true;
        }
    }
    return false;
}

/*
 * Among the children of a trie node, whose list starts at *pos, the one whose edge is a prefix of
 * *symbol: *symbol moves past the edge and *node becomes the child. False when none matches or the
 * trie is malformed.
 */
static bool macho_trie_descend(const uint8_t* trie, size_t size, size_t pos, const char** symbol, size_t* node)
{
    unsigned int children = trie[pos++];

    for (unsigned int i = 0; i < children; i++)
    {
        const char* edge = (const char*)trie + pos;
        size_t edge_len = strnlen(edge, size - pos);
        uint64_t child = 0;

        if ( edge_len == size - pos )
            return false;

        pos += edge_len + 1;
        if ( !read_uleb128(trie, size, &pos, &child) )
            return false;

        if ( edge_len && !strncmp(*symbol, edge, edge_len) && child < size )
        {
            *symbol += edge_len;
            *node = child;
            return true;
        }
    }

    return false;
}

/* The offset of a symbol from the start of its image, looked up in the image's export trie. */
static bool macho_trie_lookup(const uint8_t* trie, size_t size, const char* symbol, uint64_t* offset)
{
    size_t node = 0;

    /* Each step consumes at least one character of the symbol, which bounds the walk */
    for (;;)
    {
        size_t pos = node;
        uint64_t terminal_size = 0;
        if ( !read_uleb128(trie, size, &pos, &terminal_size) || terminal_size > size - pos )
            return false;

        if ( !*symbol )
        {
            uint64_t flags = 0;
            if ( !terminal_size || !read_uleb128(trie, size, &pos, &flags) || (flags & MACHO_EXPORT_FLAGS_REEXPORT) )
                return false;
            return read_uleb128(trie, size, &pos, offset);
        }

        pos += terminal_size;
        if ( pos >= size || !macho_trie_descend(trie, size, pos, &symbol, &node) )
            return false;
    }
}

/* What an image's load commands say about where its export trie is */
typedef struct
{
    uint64_t text_vmaddr;
    uint64_t linkedit_vmaddr;
    uint64_t linkedit_fileoff;
    uint32_t export_off;
    uint32_t export_size;
    bool has_text;
    bool has_linkedit;
} macho_export_info_t;

/* Takes what matters from one load command, whose size was checked to be at least 8 */
static void macho_parse_load_command(const uint8_t* command, uint32_t cmd, uint32_t cmdsize, macho_export_info_t* info)
{
    /* struct segment_command_64 { cmd, cmdsize, char segname[16], uint64_t vmaddr, vmsize, fileoff, ... } */
    if ( cmd == MACHO_LC_SEGMENT_64 && cmdsize >= 48 )
    {
        const char* segname = (const char*)command + 8;
        if ( !strncmp(segname, "__TEXT", 16) )
        {
            memcpy(&info->text_vmaddr, command + 24, 8);
            info->has_text = true;
        }
        else if ( !strncmp(segname, "__LINKEDIT", 16) )
        {
            memcpy(&info->linkedit_vmaddr, command + 24, 8);
            memcpy(&info->linkedit_fileoff, command + 40, 8);
            info->has_linkedit = true;
        }
    }
    /* struct linkedit_data_command { cmd, cmdsize, uint32_t dataoff, datasize } */
    else if ( cmd == MACHO_LC_DYLD_EXPORTS_TRIE && cmdsize >= 16 )
    {
        memcpy(&info->export_off, command + 8, 4);
        memcpy(&info->export_size, command + 12, 4);
    }
    /* struct dyld_info_command { cmd, cmdsize, rebase, bind, weak_bind, lazy_bind (off, size each), export_off, export_size } */
    else if ( (cmd == MACHO_LC_DYLD_INFO || cmd == MACHO_LC_DYLD_INFO_ONLY) && cmdsize >= 48 )
    {
        memcpy(&info->export_off, command + 40, 4);
        memcpy(&info->export_size, command + 44, 4);
    }
}

/* Reads the Mach-O header and load commands of an image and finds its export trie */
static bool macho_read_export_info(drakvuf_t drakvuf, addr_t dtb, addr_t image, macho_export_info_t* info)
{
    uint32_t header[8] = { 0 };

    if ( sizeof(header) != user_read(drakvuf, dtb, image, sizeof(header), (uint8_t*)header) || header[0] != MACHO_MAGIC_64 )
        return false;

    uint32_t ncmds = header[4];
    uint32_t sizeofcmds = header[5];
    if ( !sizeofcmds || sizeofcmds > MACOS_MAX_LOAD_COMMANDS_SIZE )
        return false;

    uint8_t* commands = (uint8_t*)g_try_malloc0(sizeofcmds);
    if ( !commands )
        return false;

    if ( sizeofcmds != user_read(drakvuf, dtb, image + sizeof(header), sizeofcmds, commands) )
    {
        g_free(commands);
        return false;
    }

    for (uint32_t i = 0, pos = 0; i < ncmds && pos + 8 <= sizeofcmds; i++)
    {
        uint32_t cmd = 0;
        uint32_t cmdsize = 0;
        memcpy(&cmd, commands + pos, 4);
        memcpy(&cmdsize, commands + pos + 4, 4);
        if ( cmdsize < 8 || cmdsize > sizeofcmds - pos )
            break;

        macho_parse_load_command(commands + pos, cmd, cmdsize, info);
        pos += cmdsize;
    }

    g_free(commands);

    return info->has_text && info->has_linkedit && info->export_size &&
        info->export_size <= MACOS_MAX_EXPORT_TRIE_SIZE && info->export_off >= info->linkedit_fileoff;
}

static addr_t macho_export_to_va(drakvuf_t drakvuf, addr_t dtb, addr_t image, const char* symbol)
{
    macho_export_info_t info = { 0 };
    addr_t va = 0;

    if ( !macho_read_export_info(drakvuf, dtb, image, &info) )
        return 0;

    /* Every segment of an image is slid by the same amount, in the shared cache too */
    addr_t trie_addr = info.linkedit_vmaddr + (image - info.text_vmaddr) + (info.export_off - info.linkedit_fileoff);
    uint8_t* trie = (uint8_t*)g_try_malloc0(info.export_size);
    if ( !trie )
        return 0;

    uint64_t offset = 0;
    if ( user_read(drakvuf, dtb, trie_addr, info.export_size, trie) && macho_trie_lookup(trie, info.export_size, symbol, &offset) &&
        offset < MACOS_MAX_USER_ADDRESS && image + offset < MACOS_MAX_USER_ADDRESS )
        va = image + offset;

    g_free(trie);
    return va;
}

addr_t macos_exportsym_to_va(drakvuf_t drakvuf, addr_t process_addr, const char* module, const char* sym)
{
    addr_t task = process_addr + drakvuf->sizes[MACOS_SIZE_PROC];
    addr_t dtb = 0;
    uint64_t infos = 0;
    uint32_t header[4] = { 0 };

    if ( !drakvuf->offsets[MACOS_TASK_ALL_IMAGE_INFO_ADDR] || !macos_get_process_dtb(drakvuf, process_addr, &dtb) )
        return 0;

    if ( !kernel_read_64(drakvuf, task + drakvuf->offsets[MACOS_TASK_ALL_IMAGE_INFO_ADDR], &infos) || !infos )
        return 0;

    if ( sizeof(header) != user_read(drakvuf, dtb, infos, sizeof(header), (uint8_t*)header) )
        return 0;

    uint32_t count = header[1];
    uint64_t array = 0;
    memcpy(&array, &header[2], 8);
    if ( !count || count > MACOS_MAX_IMAGES || !array )
        return 0;

    /* C symbols carry a leading underscore in Mach-O */
    gchar* mangled = g_strconcat("_", sym, NULL);
    const char* module_base = strrchr(module, '/');
    bool by_path = module_base != NULL;
    addr_t va = 0;

    unsigned int matches = 0;
    for (uint32_t i = 0; i < count && !va && matches < MACOS_MAX_NAMESAKES; i++)
    {
        uint64_t image[3] = { 0 };
        if ( sizeof(image) != user_read(drakvuf, dtb, array + i * sizeof(image), sizeof(image), (uint8_t*)image) || !image[0] || !image[1] )
            continue;

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = dtb,
            .addr = image[1]
        );

        char* path = read_str_bounded(drakvuf->vmi, &ctx, MACOS_MAX_STRING);
        if ( !path )
            continue;

        const char* base = strrchr(path, '/');
        if ( !strcmp(by_path ? path : (base ? base + 1 : path), module) )
        {
            // A process names its images as it likes, and each has megabytes of exports to go through
            matches++;
            va = macho_export_to_va(drakvuf, dtb, image[0], mangled);
            if ( !va )
                va = macho_export_to_va(drakvuf, dtb, image[0], sym);
        }

        g_free(path);
    }

    g_free(mangled);
    return va;
}

addr_t macos_get_function_argument(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t narg)
{
    /* System V AMD64 calling convention, as on Linux */
    switch (narg)
    {
        case 1:
            return info->regs->rdi;
        case 2:
            return info->regs->rsi;
        case 3:
            return info->regs->rdx;
        case 4:
            return info->regs->rcx;
        case 5:
            return info->regs->r8;
        case 6:
            return info->regs->r9;
    }

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = info->regs->rsp + (narg - 6) * 8
    );

    uint64_t ret;
    if ( VMI_FAILURE == vmi_read_64(drakvuf->vmi, &ctx, &ret) )
        return 0;

    return ret;
}

addr_t macos_get_function_return_address(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = info->regs->rsp
    );

    addr_t ret_addr;
    if ( VMI_FAILURE == vmi_read_addr(drakvuf->vmi, &ctx, &ret_addr) )
        return 0;

    return ret_addr;
}

void macos_set_return_context(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t* pid, uint32_t* tid, addr_t* rsp)
{
    *pid = info->proc_data.pid;
    *tid = info->proc_data.tid;
    *rsp = macos_get_function_return_address(drakvuf, info);
}

bool macos_check_return_context(drakvuf_trap_info_t* info, vmi_pid_t pid, uint32_t tid, addr_t rsp)
{
    return (info->proc_data.pid == pid)
        && (info->proc_data.tid == tid)
        && (!rsp || info->regs->rip == rsp);
}

bool macos_get_kernel_symbol_rva(drakvuf_t drakvuf, const char* function, addr_t* rva)
{
    /* The address in the kernel binary the profile was made from. */
    return VMI_SUCCESS == vmi_get_symbol_addr_from_json(drakvuf->vmi, vmi_get_kernel_json(drakvuf->vmi), function, rva);
}

bool macos_get_kernel_symbol_va(drakvuf_t drakvuf, const char* function, addr_t* va)
{
    /*
     * Each kernel segment has a slide of its own inside the kernel collection, so there
     * is no single base to add: LibVMI maps the address segment by segment.
     */
    return VMI_SUCCESS == vmi_translate_ksym2v(drakvuf->vmi, function, va);
}

bool set_os_macos(drakvuf_t drakvuf)
{
    if ( VMI_FAILURE == vmi_get_offset(drakvuf->vmi, "kernel_load_address", &drakvuf->kernbase) || !drakvuf->kernbase )
        return 0;

    if ( !drakvuf->kpgd && VMI_FAILURE == vmi_get_offset(drakvuf->vmi, "kpgd", &drakvuf->kpgd) )
        return 0;

    if ( !fill_kernel_offsets(drakvuf, __MACOS_OFFSETS_MAX, macos_offset_names) )
        return 0;

    drakvuf->sizes = (size_t*)g_try_malloc0(sizeof(size_t) * __MACOS_SIZES_MAX);
    if ( !drakvuf->sizes )
        return 0;

    if ( !drakvuf_get_kernel_struct_size(drakvuf, "proc", &drakvuf->sizes[MACOS_SIZE_PROC]) )
        return 0;

    /* These are not at offset 0, so a missing one means the profile lacks it. The others are checked where they are used. */
    static const enum macos_offsets needed[] =
    {
        MACOS_CPU_DATA_CPU_ACTIVE_THREAD, MACOS_THREAD_T_TRO, MACOS_THREAD_THREAD_ID, MACOS_THREAD_RO_TRO_PROC,
        MACOS_PROC_P_PID, MACOS_PROC_P_PPID, MACOS_PROC_P_UID, MACOS_PROC_P_COMM, MACOS_PROC_P_NAME,
        MACOS_PROC_P_ARGSLEN, MACOS_PROC_P_PROC_RO, MACOS_PROC_P_PUNIQUEID, MACOS_PROC_RO_P_UNIQUEID,
        MACOS_TASK_MAP, MACOS_VM_MAP_PMAP, MACOS_PMAP_PM_CR3, MACOS_VNODE_V_FLAG, MACOS_MOUNT_MNT_VNODECOVERED
    };
    for (size_t i = 0; i < G_N_ELEMENTS(needed); i++)
    {
        if ( !drakvuf->offsets[needed[i]] )
        {
            PRINT_DEBUG("The profile lacks %s.%s\n", macos_offset_names[needed[i]][0], macos_offset_names[needed[i]][1]);
            return 0;
        }
    }

    drakvuf->osi.get_current_thread = macos_get_current_thread;
    drakvuf->osi.get_current_process = macos_get_current_process;
    drakvuf->osi.get_process_name = macos_get_process_name;
    drakvuf->osi.get_current_process_name = macos_get_current_process_name;
    drakvuf->osi.get_process_userid = macos_get_process_userid;
    drakvuf->osi.get_current_process_userid = macos_get_current_process_userid;
    drakvuf->osi.get_current_thread_id = macos_get_current_thread_id;
    drakvuf->osi.get_process_pid = macos_get_process_pid;
    drakvuf->osi.get_process_ppid = macos_get_process_ppid;
    drakvuf->osi.get_process_data = macos_get_process_data;
    drakvuf->osi.get_process_dtb = macos_get_process_dtb;
    drakvuf->osi.get_function_argument = macos_get_function_argument;
    drakvuf->osi.get_function_return_address = macos_get_function_return_address;
    drakvuf->osi.set_return_context = macos_set_return_context;
    drakvuf->osi.check_return_context = macos_check_return_context;
    drakvuf->osi.enumerate_processes = macos_enumerate_processes;
    drakvuf->osi.get_kernel_symbol_rva = macos_get_kernel_symbol_rva;
    drakvuf->osi.get_kernel_symbol_va = macos_get_kernel_symbol_va;
    drakvuf->osi.get_process_tid = macos_get_process_tid;
    drakvuf->osi.get_process_pgid = macos_get_process_pgid;
    drakvuf->osi.find_process = macos_find_process;
    drakvuf->osi.get_filepath_from_dentry = macos_get_filepath_from_vnode;
    drakvuf->osi.get_process_commandline = macos_get_process_commandline;
    drakvuf->osi.get_current_process_environ = macos_get_current_process_environ;
    drakvuf->osi.get_kernel_version = macos_get_kernel_version;
    drakvuf->osi.exportsym_to_va = macos_exportsym_to_va;

    PRINT_DEBUG("macOS kernel loaded at 0x%" PRIx64 ", kpgd 0x%" PRIx64 "\n", drakvuf->kernbase, drakvuf->kpgd);

    return 1;
}
