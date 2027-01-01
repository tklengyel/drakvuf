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

#include <inttypes.h>
#include <string>
#include <vector>

#include "plugins/output_format.h"
#include "macos.h"

/* Bound on the length of one component of a path (NAME_MAX is 255) */
#define MACOS_MAX_COMPONENT 1024

/* <sys/file_internal.h>: the read is at the offset of the uio */
#define MACOS_FOF_OFFSET 0x1

/* <sys/fcntl.h>: how a file is opened */
static const std::pair<uint32_t, const char*> macos_open_flags[] =
{
    { 0x00000001, "FREAD" },
    { 0x00000002, "FWRITE" },
    { 0x00000004, "O_NONBLOCK" },
    { 0x00000008, "O_APPEND" },
    { 0x00000010, "O_SHLOCK" },
    { 0x00000020, "O_EXLOCK" },
    { 0x00000100, "O_NOFOLLOW" },
    { 0x00000200, "O_CREAT" },
    { 0x00000400, "O_TRUNC" },
    { 0x00000800, "O_EXCL" },
    { 0x00008000, "O_EVTONLY" },
    { 0x00100000, "O_DIRECTORY" },
    { 0x00200000, "O_SYMLINK" },
    { 0x01000000, "O_CLOEXEC" },
};

/* <sys/vnode.h>: enum vtype */
static const char* const macos_vnode_types[] = { "VNON", "VREG", "VDIR", "VBLK", "VCHR", "VLNK", "VSOCK", "VFIFO", "VBAD", "VSTR", "VCPLX" };

/* <sys/vnode.h>: the bits of vnode_attr.va_active, one per attribute that is set */
#define MACOS_VATTR_DATA_SIZE   (1ULL << 4)
#define MACOS_VATTR_UID         (1ULL << 7)
#define MACOS_VATTR_GID         (1ULL << 8)
#define MACOS_VATTR_MODE        (1ULL << 9)
#define MACOS_VATTR_FLAGS       (1ULL << 10)
#define MACOS_VATTR_ACL         (1ULL << 11)
#define MACOS_VATTR_CREATE_TIME (1ULL << 12)
#define MACOS_VATTR_ACCESS_TIME (1ULL << 13)
#define MACOS_VATTR_MODIFY_TIME (1ULL << 14)
#define MACOS_VATTR_CHANGE_TIME (1ULL << 15)

static std::string to_octal(uint32_t value)
{
    char buffer[16];
    snprintf(buffer, sizeof(buffer), "%o", value);
    return buffer;
}

/* The hooked functions run in the kernel: the page table of the trap maps what they are given. */
bool macos_filetracer::read_kernel(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size)
{
    if (!addr)
        return false;

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, value, nullptr);
}

addr_t macos_filetracer::read_pointer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    addr_t value = 0;
    return this->read_kernel(drakvuf, info, addr, &value, sizeof(value)) ? value : 0;
}

std::string macos_filetracer::vnode_path(drakvuf_t drakvuf, addr_t vnode)
{
    std::string path;
    if (!vnode)
        return path;

    char* tmp = drakvuf_get_filepath_from_dentry(drakvuf, vnode);
    if (tmp)
    {
        path = tmp;
        g_free(tmp);
    }
    return path;
}

/* struct componentname: cn_nameptr points into the path being looked up, cn_namelen bounds the component */
std::string macos_filetracer::component_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t componentname)
{
    std::string name;
    addr_t nameptr = this->read_pointer(drakvuf, info, componentname + this->componentname_cn_nameptr);
    int32_t namelen = 0;

    if (!nameptr || !this->read_kernel(drakvuf, info, componentname + this->componentname_cn_namelen, &namelen, sizeof(namelen)))
        return name;
    if (namelen <= 0 || namelen > MACOS_MAX_COMPONENT)
        return name;

    name.resize(namelen);
    if (!this->read_kernel(drakvuf, info, nameptr, name.data(), namelen))
        name.clear();
    return name;
}

std::string macos_filetracer::child_path(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t dvp, addr_t componentname)
{
    std::string path = this->vnode_path(drakvuf, dvp);
    std::string name = componentname ? this->component_name(drakvuf, info, componentname) : "";

    if (name.empty())
        return path;
    if (path.empty() || path.back() != '/')
        path += "/";
    return path + name;
}

void macos_filetracer::print_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& filename,
    const std::vector<macos_file_field>& fields)
{
    std::vector<std::pair<std::string, fmt::Aarg>> extra_args;
    for (const auto& field : fields)
    {
        if (field.is_name)
            extra_args.emplace_back(keyval(field.key.c_str(), fmt::Estr(field.value)));
        else
            extra_args.emplace_back(keyval(field.key.c_str(), fmt::Rstr(field.value)));
    }

    fmt::print(
        this->m_output_format,
        "filetracer",
        drakvuf,
        info,
        keyval("FileName", fmt::Estr(filename)),
        std::move(extra_args)
    );
}

event_response_t macos_filetracer::open_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vn_open_auth(struct nameidata *ndp, int *fmodep, struct vnode_attr *vap, vnode_t authvp)

    The vnode is only known once the lookup is done: ndp->ni_vp, when the function returns 0.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    auto hook = this->createReturnHook<macos_open_data>(info, &macos_filetracer::open_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = libhook::GetTrapParams<macos_open_data>(hook->trap_);
    params->setResultCallParams(drakvuf, info);
    params->nameidata = drakvuf_get_function_argument(drakvuf, info, 1);
    this->read_kernel(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2), &params->flags, sizeof(params->flags));

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::open_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_open_data>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    if (!(int)info->regs->rax)
    {
        std::string flags;
        for (const auto& flag : macos_open_flags)
        {
            if (params->flags & flag.first)
                flags += (flags.empty() ? "" : "|") + std::string(flag.second);
        }

        addr_t vnode = this->read_pointer(drakvuf, info, params->nameidata + this->nameidata_ni_vp);
        this->print_info(drakvuf, info, this->vnode_path(drakvuf, vnode), {{ "Flag", flags, false }});
    }

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::close_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vn_close(struct vnode *vp, int flags, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, drakvuf_get_function_argument(drakvuf, info, 1)));
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::write_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_WRITE(vnode_t vp, struct uio *uio, int ioflag, vfs_context_t ctx)

    Every write to a file, the kernel's own included. uio->uio_offset is where in the file,
    uio->uio_resid_64 how many bytes.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t uio = drakvuf_get_function_argument(drakvuf, info, 2);
    uint64_t offset = 0;
    uint64_t count = 0;
    this->read_kernel(drakvuf, info, uio + this->uio_uio_offset, &offset, sizeof(offset));
    this->read_kernel(drakvuf, info, uio + this->uio_uio_resid, &count, sizeof(count));

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, drakvuf_get_function_argument(drakvuf, info, 1)),
    {
        { "Offset", std::to_string(offset), false },
        { "Bytes", std::to_string(count), false }
    });
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::create_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vn_create(vnode_t dvp, vnode_t *vpp, struct nameidata *ndp, struct vnode_attr *vap, uint32_t flags, int fmode,
        uint32_t *statusp, vfs_context_t ctx)

    Files (open with O_CREAT), directories (mkdir), devices and fifos (mknod) are all created through it.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t ndp = drakvuf_get_function_argument(drakvuf, info, 3);
    addr_t vap = drakvuf_get_function_argument(drakvuf, info, 4);
    uint32_t type = 0;
    uint16_t mode = 0;
    uint64_t active = 0;
    std::vector<macos_file_field> fields;

    if (this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_type, &type, sizeof(type)) &&
        type < sizeof(macos_vnode_types) / sizeof(macos_vnode_types[0]))
        fields.push_back({ "Type", macos_vnode_types[type], false });
    if (this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_active, &active, sizeof(active)) && (active & MACOS_VATTR_MODE) &&
        this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_mode, &mode, sizeof(mode)))
        fields.push_back({ "Mode", to_octal(mode), false });

    this->print_info(drakvuf, info, this->child_path(drakvuf, info, dvp, ndp ? ndp + this->nameidata_ni_cnd : 0), fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::rmdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t vn_rmdir(vnode_t dvp, vnode_t *vpp, struct nameidata *ndp, struct vnode_attr *vap, vfs_context_t ctx)

    *vpp is the directory to remove, unless the filesystem does the lookup itself: then only its name is known.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t vp = this->read_pointer(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2));
    addr_t ndp = drakvuf_get_function_argument(drakvuf, info, 3);

    std::string path = this->vnode_path(drakvuf, vp);
    if (path.empty())
        path = this->child_path(drakvuf, info, dvp, ndp ? ndp + this->nameidata_ni_cnd : 0);

    this->print_info(drakvuf, info, path);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::unlink_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_REMOVE(vnode_t dvp, vnode_t vp, struct componentname *cnp, int flags, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t vp = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t cnp = drakvuf_get_function_argument(drakvuf, info, 3);

    std::string path = this->vnode_path(drakvuf, vp);
    if (path.empty())
        path = this->child_path(drakvuf, info, dvp, cnp);

    this->print_info(drakvuf, info, path);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::read_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    static int vn_read(struct fileproc *fp, struct uio *uio, int flags, vfs_context_t ctx)

    What read() and its variants call for a file, through the file's table of operations
    (VNOP_READ is inlined in its callers and never runs as a function). fp->fp_glob->fg_data
    is the vnode. Without FOF_OFFSET in flags the read is at the current position, fp->fp_glob->fg_offset,
    and the offset of the uio means nothing.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t glob = this->read_pointer(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 1) + this->fileproc_fp_glob);
    addr_t vnode = glob ? this->read_pointer(drakvuf, info, glob + this->fileglob_fg_data) : 0;
    addr_t uio = drakvuf_get_function_argument(drakvuf, info, 2);
    int64_t offset = 0;
    uint64_t count = 0;
    this->read_kernel(drakvuf, info, uio + this->uio_uio_offset, &offset, sizeof(offset));
    this->read_kernel(drakvuf, info, uio + this->uio_uio_resid, &count, sizeof(count));
    if (!(drakvuf_get_function_argument(drakvuf, info, 3) & MACOS_FOF_OFFSET) && glob)
        this->read_kernel(drakvuf, info, glob + this->fileglob_fg_offset, &offset, sizeof(offset));

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, vnode),
    {
        { "Offset", std::to_string(offset), false },
        { "Bytes", std::to_string(count), false }
    });
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::rename_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t vn_rename(struct vnode *fdvp, struct vnode **fvpp, struct componentname *fcnp, struct vnode_attr *fvap,
        struct vnode *tdvp, struct vnode **tvpp, struct componentname *tcnp, struct vnode_attr *tvap,
        vfs_rename_flags_t flags, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t fdvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t fvp = this->read_pointer(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2));
    addr_t fcnp = drakvuf_get_function_argument(drakvuf, info, 3);
    addr_t tdvp = drakvuf_get_function_argument(drakvuf, info, 5);
    addr_t tcnp = drakvuf_get_function_argument(drakvuf, info, 7);

    std::string from = this->vnode_path(drakvuf, fvp);
    if (from.empty())
        from = this->child_path(drakvuf, info, fdvp, fcnp);

    this->print_info(drakvuf, info, from, {{ "NewFileName", this->child_path(drakvuf, info, tdvp, tcnp), true }});
    return VMI_EVENT_RESPONSE_NONE;
}

/* The attributes set whose value is not printed: which times, the flags, the ACL */
static void add_changed_flags(uint64_t active, std::vector<macos_file_field>& fields)
{
    std::string dates;

    if (active & MACOS_VATTR_CREATE_TIME)
        dates += "create|";
    if (active & MACOS_VATTR_ACCESS_TIME)
        dates += "access|";
    if (active & MACOS_VATTR_MODIFY_TIME)
        dates += "modify|";
    if (active & MACOS_VATTR_CHANGE_TIME)
        dates += "change|";
    if (!dates.empty())
    {
        dates.pop_back();
        fields.push_back({ "Times", dates, false });
    }
    if (active & MACOS_VATTR_FLAGS)
        fields.push_back({ "FileFlags", "1", false });
    if (active & MACOS_VATTR_ACL)
        fields.push_back({ "ACL", "1", false });
}

event_response_t macos_filetracer::setattr_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vnode_setattr(vnode_t vp, struct vnode_attr *vap, vfs_context_t ctx)

    chmod, chown, truncate, utimes and the like: vap->va_active tells which attributes are set.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t vap = drakvuf_get_function_argument(drakvuf, info, 2);
    uint64_t active = 0;
    std::vector<macos_file_field> fields;

    if (this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_active, &active, sizeof(active)))
    {
        uint16_t mode = 0;
        uint32_t id = 0;
        uint64_t size = 0;

        if ((active & MACOS_VATTR_MODE) && this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_mode, &mode, sizeof(mode)))
            fields.push_back({ "Mode", to_octal(mode), false });
        if ((active & MACOS_VATTR_UID) && this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_uid, &id, sizeof(id)))
            fields.push_back({ "UID", std::to_string(id), false });
        if ((active & MACOS_VATTR_GID) && this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_gid, &id, sizeof(id)))
            fields.push_back({ "GID", std::to_string(id), false });
        if ((active & MACOS_VATTR_DATA_SIZE) && this->read_kernel(drakvuf, info, vap + this->vnode_attr_va_data_size, &size, sizeof(size)))
            fields.push_back({ "Size", std::to_string(size), false });

        add_changed_flags(active, fields);
    }

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, drakvuf_get_function_argument(drakvuf, info, 1)), fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::link_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_LINK(vnode_t vp, vnode_t dvp, struct componentname *cnp, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t vp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t cnp = drakvuf_get_function_argument(drakvuf, info, 3);

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, vp), {{ "NewFileName", this->child_path(drakvuf, info, dvp, cnp), true }});
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::symlink_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_SYMLINK(vnode_t dvp, vnode_t *vpp, struct componentname *cnp, struct vnode_attr *vap, char *target, vfs_context_t ctx)

    target is the kernel's copy of what the link points to.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t cnp = drakvuf_get_function_argument(drakvuf, info, 3);
    addr_t target_addr = drakvuf_get_function_argument(drakvuf, info, 5);
    std::string target;

    if (target_addr)
    {
        char* tmp = drakvuf_read_ascii_str(drakvuf, info, target_addr);
        if (tmp)
        {
            target = tmp;
            g_free(tmp);
        }
    }

    this->print_info(drakvuf, info, this->child_path(drakvuf, info, dvp, cnp), {{ "Target", target, true }});
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::readlink_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int mac_vnode_check_readlink(vfs_context_t ctx, struct vnode *vp)

    The check before a link is read, by readlink() or to follow it: VNOP_READLINK is inlined in its callers.
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, drakvuf_get_function_argument(drakvuf, info, 2)));
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::clonefile_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_CLONEFILE(vnode_t fvp, vnode_t dvp, vnode_t *vpp, struct componentname *cnp, struct vnode_attr *vap,
        uint32_t flags, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t fvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t dvp = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t cnp = drakvuf_get_function_argument(drakvuf, info, 4);

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, fvp), {{ "NewFileName", this->child_path(drakvuf, info, dvp, cnp), true }});
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_filetracer::exchange_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    errno_t VNOP_EXCHANGE(vnode_t fvp, vnode_t tvp, int options, vfs_context_t ctx)
    */
    PRINT_DEBUG("[FILETRACER] Callback: %s\n", info->trap->name);

    addr_t fvp = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t tvp = drakvuf_get_function_argument(drakvuf, info, 2);

    this->print_info(drakvuf, info, this->vnode_path(drakvuf, fvp), {{ "NewFileName", this->vnode_path(drakvuf, tvp), true }});
    return VMI_EVENT_RESPONSE_NONE;
}

macos_filetracer::macos_filetracer(drakvuf_t drakvuf, output_format_t output)
    : pluginex(drakvuf, output)
    , nameidata_ni_vp(), nameidata_ni_cnd(), componentname_cn_nameptr(), componentname_cn_namelen()
    , uio_uio_offset(), uio_uio_resid()
    , vnode_attr_va_active(), vnode_attr_va_type(), vnode_attr_va_mode(), vnode_attr_va_uid(), vnode_attr_va_gid()
    , vnode_attr_va_data_size(), fileproc_fp_glob(), fileglob_fg_data(), fileglob_fg_offset()
{
    const struct
    {
        const char* structure;
        const char* member;
        addr_t* offset;
    } members[] =
    {
        { "nameidata", "ni_vp", &this->nameidata_ni_vp },
        { "nameidata", "ni_cnd", &this->nameidata_ni_cnd },
        { "componentname", "cn_nameptr", &this->componentname_cn_nameptr },
        { "componentname", "cn_namelen", &this->componentname_cn_namelen },
        { "uio", "uio_offset", &this->uio_uio_offset },
        { "uio", "uio_resid_64", &this->uio_uio_resid },
        { "vnode_attr", "va_active", &this->vnode_attr_va_active },
        { "vnode_attr", "va_type", &this->vnode_attr_va_type },
        { "vnode_attr", "va_mode", &this->vnode_attr_va_mode },
        { "vnode_attr", "va_uid", &this->vnode_attr_va_uid },
        { "vnode_attr", "va_gid", &this->vnode_attr_va_gid },
        { "vnode_attr", "va_data_size", &this->vnode_attr_va_data_size },
        { "fileproc", "fp_glob", &this->fileproc_fp_glob },
        { "fileglob", "fg_data", &this->fileglob_fg_data },
        { "fileglob", "fg_offset", &this->fileglob_fg_offset },
    };

    for (const auto& member : members)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, member.structure, member.member, member.offset))
        {
            PRINT_DEBUG("[FILETRACER] The profile lacks %s.%s\n", member.structure, member.member);
            throw -1;
        }
    }

    const struct
    {
        std::unique_ptr<libhook::SyscallHook>* hook;
        const char* function;
        event_response_t (macos_filetracer::*callback)(drakvuf_t, drakvuf_trap_info_t*);
    } hooks[] =
    {
        { &this->open_hook, "vn_open_auth", &macos_filetracer::open_cb },
        { &this->close_hook, "vn_close", &macos_filetracer::close_cb },
        { &this->read_hook, "vn_read", &macos_filetracer::read_cb },
        { &this->write_hook, "VNOP_WRITE", &macos_filetracer::write_cb },
        { &this->create_hook, "vn_create", &macos_filetracer::create_cb },
        { &this->remove_hook, "VNOP_REMOVE", &macos_filetracer::unlink_cb },
        { &this->rmdir_hook, "vn_rmdir", &macos_filetracer::rmdir_cb },
        { &this->rename_hook, "vn_rename", &macos_filetracer::rename_cb },
        { &this->setattr_hook, "vnode_setattr", &macos_filetracer::setattr_cb },
        { &this->link_hook, "VNOP_LINK", &macos_filetracer::link_cb },
        { &this->symlink_hook, "VNOP_SYMLINK", &macos_filetracer::symlink_cb },
        { &this->readlink_hook, "mac_vnode_check_readlink", &macos_filetracer::readlink_cb },
        { &this->clonefile_hook, "VNOP_CLONEFILE", &macos_filetracer::clonefile_cb },
        { &this->exchange_hook, "VNOP_EXCHANGE", &macos_filetracer::exchange_cb },
    };

    for (const auto& hook : hooks)
    {
        *hook.hook = createSyscallHook(hook.function, hook.callback);
        if (!*hook.hook)
            PRINT_DEBUG("[FILETRACER] Failed to hook %s\n", hook.function);
    }
}
